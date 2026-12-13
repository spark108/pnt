using System.Security.Cryptography;
using System.Text.Json;
using Pnt.Update;
using Pnt.Web;

namespace Pnt.Storage;

internal sealed record StorageLegacyWebFile(StorageEntry Entry, StorageVersion[] Versions);

internal sealed partial class StorageMetadata
{
    internal StorageDistributionEntry[] LegacyWebArchives() => Read("""
        SELECT path,name,hash,manifest FROM vfs_distribution WHERE name LIKE 'pnt-web-%'
        ORDER BY published DESC,name,hash
        """, row =>
        {
            try
            {
                var supplied = JsonSerializer.Deserialize<CachedComponent>(row.GetString(3), App.Json);
                return supplied is null || supplied.Name != row.GetString(1) || supplied.Sha256 != row.GetString(2)
                    ? null : new StorageDistributionEntry(row.GetString(0), supplied);
            }
            catch (JsonException) { return null; }
        }).OfType<StorageDistributionEntry>().Where(StorageFileSystem.IsLegacyWebArchive).ToArray();

    internal StorageLegacyWebFile? ResolveLegacyWebArchive(StorageDistributionEntry archive)
    {
        if (!StorageFileSystem.IsLegacyWebArchive(archive)) throw new InvalidDataException("Недопустимый путь прежнего архива ACP.");
        var manifest = archive.Manifest;
        var current = Distribution(manifest.Name, manifest.Sha256);
        if (current is null) return null;
        var expected = current.Manifest;
        if (current.Path != archive.Path || expected.Name != manifest.Name || expected.Sha256 != manifest.Sha256 ||
            expected.Publisher != manifest.Publisher || expected.Size != manifest.Size ||
            !expected.Certificate.AsSpan().SequenceEqual(manifest.Certificate) || !expected.Signature.AsSpan().SequenceEqual(manifest.Signature))
            throw new InvalidDataException("Запись прежнего архива ACP изменилась во время миграции.");
        var entry = Resolve(SystemArea, StoragePath.Parse(archive.Path));
        var versions = Versions(entry.Id);
        if (entry.Directory || versions.Length == 0 || versions.Count(version => version.Head) != 1)
            throw new InvalidDataException("Прежний архив ACP не имеет однозначной файловой версии.");
        return new(entry, versions);
    }

    internal void PruneLegacyWebArchive(StorageDistributionEntry archive, StorageLegacyWebFile original)
    {
        var current = ResolveLegacyWebArchive(archive);
        if (current is null || current.Entry.Id != original.Entry.Id ||
            !current.Versions.Select(value => value.Id).SequenceEqual(original.Versions.Select(value => value.Id)))
            throw new IOException("Прежний архив ACP изменился во время миграции.");
        var archiveId = Id(current.Entry.Id);
        Execute("""
            INSERT OR IGNORE INTO vfs_web_archive_reclaim(hash)
              SELECT p.hash FROM vfs_parts p JOIN vfs_versions v ON v.id=p.version WHERE v.entry=$id;
            DELETE FROM vfs_distribution WHERE path=$path AND name=$name AND hash=$hash;
            DELETE FROM vfs_parts WHERE version IN (SELECT id FROM vfs_versions WHERE entry=$id);
            DELETE FROM vfs_versions WHERE entry=$id;
            DELETE FROM vfs_entry_priorities WHERE entry=$id AND area=$system;
            DELETE FROM vfs_entries WHERE id=$id;
            """, ("$id", archiveId), ("$path", archive.Path), ("$name", archive.Manifest.Name), ("$hash", archive.Manifest.Sha256),
            ("$system", Id(SystemArea)));

        var parentId = current.Entry.Parent;
        for (var depth = 0; depth < 2 && parentId is { } id; depth++)
        {
            var parent = Entry(id);
            Execute("""
                DELETE FROM vfs_entries WHERE id=$id AND area=$system AND directory=1
                  AND NOT EXISTS(SELECT 1 FROM vfs_entries WHERE parent=$id)
                  AND NOT EXISTS(SELECT 1 FROM vfs_versions WHERE entry=$id)
                """, ("$id", Id(id)), ("$system", Id(SystemArea)));
            parentId = parent.Parent;
        }
    }

    const string ArchivedBlockUnused = """
        NOT EXISTS(SELECT 1 FROM vfs_parts p JOIN vfs_versions v ON v.id=p.version
            JOIN vfs_entries e ON e.id=v.entry WHERE e.area=$system AND p.hash=r.hash)
        AND NOT EXISTS(SELECT 1 FROM vfs_owned_placements o WHERE o.area=$system AND o.hash=r.hash)
        AND NOT EXISTS(SELECT 1 FROM local_block_pins b WHERE b.domain=$system AND b.hash=r.hash)
        AND NOT EXISTS(SELECT 1 FROM vfs_drafts d WHERE d.area=$system)
        """;

    internal StorageBlockId[] WebArchiveReclaimCandidates(int count) => Read($"""
        SELECT r.hash FROM vfs_web_archive_reclaim r WHERE {ArchivedBlockUnused}
        AND (NOT EXISTS(SELECT 1 FROM local_blocks b WHERE b.domain=$system AND b.hash=r.hash)
            OR EXISTS(SELECT 1 FROM local_blocks b JOIN local_volumes v ON v.id=b.volume
                WHERE b.domain=$system AND b.hash=r.hash AND v.mode IN ($active,$draining)))
        ORDER BY r.hash LIMIT $count
        """, row => new StorageBlockId(SystemArea, row.GetString(0)),
        ("$system", Id(SystemArea)), ("$active", (int)StorageVolumeMode.ReadWrite),
        ("$draining", (int)StorageVolumeMode.Draining), ("$count", count)).ToArray();

    internal bool MayReclaimWebArchiveBlock(StorageBlockId block)
    {
        using var command = Query($"""
            SELECT 1 FROM vfs_web_archive_reclaim r WHERE r.hash=$hash AND {ArchivedBlockUnused}
            """, ("$hash", block.Hash), ("$system", Id(block.Domain)));
        return block.Domain == SystemArea && command.ExecuteScalar() is not null;
    }

    internal void ForgetReclaimedWebArchiveBlock(StorageBlockId block) => Execute("""
        DELETE FROM vfs_web_archive_reclaim WHERE hash=$hash
          AND NOT EXISTS(SELECT 1 FROM local_blocks WHERE domain=$system AND hash=$hash)
        """, ("$hash", block.Hash), ("$system", Id(SystemArea)));
}

internal sealed partial class StorageFileSystem
{
    internal static bool IsLegacyWebArchive(StorageDistributionEntry archive) => WebBundle.IsName(archive.Manifest.Name) &&
        StorageBlockFile.Valid(new(StorageMetadata.SystemArea, archive.Manifest.Sha256)) &&
        archive.Manifest.Size is > 0 and <= WebBundle.Maximum && archive.Path == DistributionPath(archive.Manifest);

    internal StorageDistributionEntry[] LegacyWebArchives() => ReadMetadata(meta => meta.LegacyWebArchives());

    internal async Task MigrateLegacyWebArchive(StorageDistributionEntry archive, IReadOnlyDictionary<string, byte[]> files,
        CancellationToken token)
    {
        if (!IsLegacyWebArchive(archive)) throw new InvalidDataException("Недопустимый путь прежнего архива ACP.");
        ValidateWebRelease(files);
        await webPublication.WaitAsync(token);
        try
        {
            DemandWrite(WriteAccess.User);
            var original = ReadMetadata(meta => meta.ResolveLegacyWebArchive(archive));
            if (original is null) return;
            foreach (var archiveVersion in original.Versions)
            {
                var opened = OpenStoredFile("system", StoragePath.Parse(archive.Path), archiveVersion.Id);
                if (opened.Version.Size != archive.Manifest.Size)
                    throw new InvalidDataException("Размер прежнего архива ACP не совпадает с подписанным манифестом.");
                using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                foreach (var block in Read(opened, 0, null, token)) digest.AppendData(block.Span);
                if (Convert.ToHexStringLower(digest.GetHashAndReset()) != archive.Manifest.Sha256)
                    throw new InvalidDataException("Контрольная сумма прежнего архива ACP не совпадает.");
            }

            var revision = archive.Manifest.Name[8..];
            var (complete, previous) = ReadMetadata(meta => (meta.WebReleaseComplete(revision),
                meta.WebReleaseAssets(revision).ToDictionary(asset => asset.Path, StringComparer.Ordinal)));
            var digests = files.ToDictionary(pair => pair.Key, pair => WebHash(pair.Value), StringComparer.Ordinal);
            var matches = previous.Values.All(asset => digests.GetValueOrDefault(asset.Path) == asset.Sha256);
            var assets = new List<StorageWebAsset>(files.Count);
            foreach (var (path, data) in files.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                token.ThrowIfCancellationRequested();
                DemandWrite(WriteAccess.User);
                var asset = await StoreWebFile(path, data, digests[path], matches ? previous.GetValueOrDefault(path) : null,
                    null, token, () => DemandWrite(WriteAccess.User), preserveCurrent: true);
                if (MatchWebFile(WebAssetPath(path), data, asset.Version, token) is null)
                    throw new IOException("Не удалось проверить сохранённый файл прежней веб-панели ACP: " + path);
                assets.Add(asset);
            }
            token.ThrowIfCancellationRequested();
            Change(meta =>
            {
                if (matches && !complete)
                {
                    var acp = files.ContainsKey("assets/acp.js");
                    meta.CompleteWebRelease(revision, assets.Where(asset => !acp || asset.Path is not
                        ("proxy/index.html" or "assets/proxy.css" or "assets/proxy.js")).ToArray());
                }
                else if (matches)
                {
                    foreach (var asset in assets)
                        if (previous.TryGetValue(asset.Path, out var prior) && prior != asset) meta.WriteWebAsset(revision, asset);
                }
                meta.PruneLegacyWebArchive(archive, original);
                return true;
            });
        }
        finally { webPublication.Release(); }
    }

    internal void ReclaimLegacyWebArchiveBlocks(CancellationToken token)
    {
        DemandWrite(WriteAccess.User);
        foreach (var block in ReadMetadata(meta => meta.WebArchiveReclaimCandidates(128)))
        {
            token.ThrowIfCancellationRequested();
            foreach (var location in blocks.Metadata(index => index.Locations(block)))
                UserMutation(() => blocks.TryEvict(location, index => new StorageMetadata(index).MayReclaimWebArchiveBlock(block), token));
            Change(meta => { meta.ForgetReclaimedWebArchiveBlock(block); return true; });
        }
    }
}

internal sealed partial class StorageControl
{
    internal StorageDistributionEntry[] LegacyWebArchives(CancellationToken token) =>
        UseFiles(files => files.LegacyWebArchives(), token);

    internal Task MigrateLegacyWebArchive(StorageDistributionEntry entry, IReadOnlyDictionary<string, byte[]> files,
        CancellationToken token) => UseFilesAsync(async filesystem =>
    {
        await filesystem.MigrateLegacyWebArchive(entry, files, token);
        return true;
    }, token);

    internal void ReclaimLegacyWebArchiveBlocks(CancellationToken token) =>
        UseFiles(files => { files.ReclaimLegacyWebArchiveBlocks(token); return true; }, token);
}
