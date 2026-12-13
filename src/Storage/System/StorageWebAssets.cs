using System.Security.Cryptography;
using Pnt.Update;
using Pnt.Web;

namespace Pnt.Storage;

internal sealed record StorageWebAsset(string Path, Guid Version, int Size, string Sha256);

internal sealed partial class StorageMetadata
{
    internal void InitializeWebAssets() => Execute("""
        CREATE TABLE IF NOT EXISTS vfs_web_assets(
          revision TEXT NOT NULL, path TEXT NOT NULL, version TEXT NOT NULL, size INTEGER NOT NULL,
          sha256 TEXT NOT NULL, PRIMARY KEY(revision,path));
        CREATE TABLE IF NOT EXISTS vfs_web_releases(revision TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS vfs_web_archive_reclaim(hash TEXT PRIMARY KEY);
        """);

    internal bool WebReleaseComplete(string revision)
    {
        using var command = Query("SELECT 1 FROM vfs_web_releases WHERE revision=$revision", ("$revision", revision));
        return command.ExecuteScalar() is not null;
    }

    internal IReadOnlyList<StorageWebAsset> WebReleaseAssets(string revision) => Read("""
        SELECT path,version,size,sha256 FROM vfs_web_assets WHERE revision=$revision
        """, row => new StorageWebAsset(row.GetString(0), Guid.ParseExact(row.GetString(1), "N"),
        row.GetInt32(2), row.GetString(3)), ("$revision", revision));

    internal StorageWebAsset? WebReleaseAsset(string revision, string path) => Read("""
        SELECT version,size,sha256 FROM vfs_web_assets WHERE revision=$revision AND path=$path
        """, row => new StorageWebAsset(path, Guid.ParseExact(row.GetString(0), "N"), row.GetInt32(1), row.GetString(2)),
        ("$revision", revision), ("$path", path)).SingleOrDefault();

    internal void WriteWebAsset(string revision, StorageWebAsset asset) => Execute("""
        INSERT INTO vfs_web_assets(revision,path,version,size,sha256) VALUES($revision,$path,$version,$size,$sha256)
        ON CONFLICT(revision,path) DO UPDATE SET version=excluded.version,size=excluded.size,sha256=excluded.sha256
        """, ("$revision", revision), ("$path", asset.Path), ("$version", Id(asset.Version)),
        ("$size", asset.Size), ("$sha256", asset.Sha256));

    internal void CompleteWebRelease(string revision, IReadOnlyList<StorageWebAsset> assets)
    {
        Execute("DELETE FROM vfs_web_assets WHERE revision=$revision", ("$revision", revision));
        foreach (var asset in assets) WriteWebAsset(revision, asset);
        Execute("INSERT OR IGNORE INTO vfs_web_releases(revision) VALUES($revision)", ("$revision", revision));
    }
}

internal sealed partial class StorageFileSystem
{
    internal const string ActiveWebRoot = "/var/www/html";
    internal const int MaximumWebAssetSize = 96 * 1024 * 1024;
    const int MaximumWebReleaseSize = 120 * 1024 * 1024;
    const int MaximumWebReleaseFiles = 8192;
    readonly SemaphoreSlim webPublication = new(1);
    readonly Func<string, CancellationToken, Task<byte[]?>>? webAssetReader;

    static void ValidateWebRevision(string revision)
    {
        if (!UpdateRollout.Revision(revision)) throw new ArgumentException("Недопустимая ревизия веб-панели PNT.");
    }

    internal static string WebAssetPath(string path)
    {
        if (path.Length == 0 || !string.Equals(string.Join('/', StoragePath.Parse(path)), path, StringComparison.Ordinal))
            throw new ArgumentException("Недопустимый путь ресурса веб-панели PNT.");
        return ActiveWebRoot + '/' + path;
    }

    static string WebHash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    async Task<bool> FetchMissingWebAsset(string area, string[] parts, CancellationToken token)
    {
        if (!IsSystem(area) || webAssetReader is null) return false;
        var path = LogicalPath(parts);
        const string legacy = "/web/html";
        var root = Within(path, ActiveWebRoot) ? ActiveWebRoot : Within(path, legacy) ? legacy : "";
        if (root.Length == 0 || path.Length <= root.Length + 1) return false;
        var asset = path[(root.Length + 1)..];
        if (!WebBundle.ValidPublishedPath(asset)) return false;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(15));
        return await webAssetReader(asset, budget.Token).ConfigureAwait(false) is not null;
    }

    internal bool IsWebReleaseComplete(string revision)
    {
        ValidateWebRevision(revision);
        return ReadMetadata(meta => meta.WebReleaseComplete(revision));
    }

    static void ValidateWebRelease(IReadOnlyDictionary<string, byte[]> files)
    {
        if (files.Count is 0 or > MaximumWebReleaseFiles || !files.TryGetValue("index.html", out var index) || index.Length == 0 ||
            files.Values.Sum(bytes => (long)bytes.Length) > MaximumWebReleaseSize)
            throw new InvalidDataException("Недопустимый набор файлов веб-панели PNT.");
        var paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (path, bytes) in files)
        {
            var fullPath = WebAssetPath(path);
            if (bytes.Length > MaximumWebAssetSize || !paths.TryAdd(fullPath, ""))
                throw new InvalidDataException("Недопустимый файл веб-панели PNT: " + path);
            for (var parent = fullPath[..fullPath.LastIndexOf('/')]; parent.Length > ActiveWebRoot.Length;
                parent = parent[..parent.LastIndexOf('/')])
                if (!paths.TryAdd(parent, parent) && paths[parent] != parent)
                    throw new InvalidDataException("Конфликт путей веб-панели PNT: " + path);
        }
    }

    internal async Task PublishWebFiles(string revision, IReadOnlyDictionary<string, byte[]> files, CancellationToken token,
        StorageNetwork? network = null, Action? checkAuthority = null)
    {
        ValidateWebRevision(revision);
        ValidateWebRelease(files);
        await webPublication.WaitAsync(token);
        try
        {
            checkAuthority?.Invoke();
            var (complete, previous) = ReadMetadata(meta => (meta.WebReleaseComplete(revision),
                meta.WebReleaseAssets(revision).ToDictionary(asset => asset.Path, StringComparer.Ordinal)));
            var digests = files.ToDictionary(pair => pair.Key, pair => WebHash(pair.Value), StringComparer.Ordinal);
            if ((complete && previous.Count != files.Count) ||
                previous.Values.Any(asset => digests.GetValueOrDefault(asset.Path) != asset.Sha256))
                throw new InvalidDataException("Ревизия веб-панели PNT уже связана с другими файлами.");

            var assets = new List<StorageWebAsset>(files.Count);
            foreach (var (path, bytes) in files.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                assets.Add(await StoreWebFile(path, bytes, digests[path], previous.GetValueOrDefault(path), network, token, checkAuthority));
            Change(meta =>
            {
                checkAuthority?.Invoke();
                meta.CompleteWebRelease(revision, assets);
                return true;
            }, WriteAccess.System);
        }
        finally { webPublication.Release(); }
    }

    internal async Task StoreWebReplica(string revision, string path, byte[] bytes, CancellationToken token)
    {
        ValidateWebRevision(revision);
        WebAssetPath(path);
        if (bytes.Length > MaximumWebAssetSize)
            throw new InvalidDataException("Недопустимый размер файла веб-панели PNT.");
        await webPublication.WaitAsync(token);
        try
        {
            var (complete, previous) = ReadMetadata(meta => (meta.WebReleaseComplete(revision), meta.WebReleaseAsset(revision, path)));
            if (complete && previous is null) throw new FileNotFoundException("Файл не входит в комплект веб-панели PNT.");
            var asset = await StoreWebFile(path, bytes, WebHash(bytes), previous, null, token);
            if (asset != previous) Change(meta => { meta.WriteWebAsset(revision, asset); return true; }, WriteAccess.System);
        }
        finally { webPublication.Release(); }
    }

    async Task<StorageWebAsset> StoreWebFile(string path, byte[] bytes, string sha256, StorageWebAsset? previous,
        StorageNetwork? network, CancellationToken token, Action? checkAuthority = null, bool preserveCurrent = false)
    {
        var storagePath = WebAssetPath(path);
        if (previous is not null && (previous.Sha256 != sha256 || previous.Size != bytes.Length))
            throw new InvalidDataException("Ревизия веб-панели PNT уже связана с другим содержимым файла.");

        if (MatchWebFile(storagePath, bytes, previous?.Version, token) is { } existing)
            return new(path, existing, bytes.Length, sha256);

        if (preserveCurrent)
        {
            StorageVersion[] history;
            try { history = Versions("system", storagePath, deleted: false); }
            catch (FileNotFoundException) { history = []; }
            foreach (var candidate in history.Where(value => value.Size == bytes.Length))
                if (MatchWebFile(storagePath, bytes, candidate.Id, token) is { } reused)
                    return new(path, reused, bytes.Length, sha256);
        }

        using var contents = new MemoryStream(bytes, writable: false);
        var version = await WriteCore("system", storagePath, contents, null, token, network, null, createOnly: false,
            systemOwned: true, systemPriority: true, checkAuthority: checkAuthority, preserveCurrent: preserveCurrent);
        return new(path, version.Id, bytes.Length, sha256);
    }

    Guid? MatchWebFile(string storagePath, byte[] bytes, Guid? version, CancellationToken token)
    {
        try
        {
            var existing = OpenStoredFile("system", StoragePath.Parse(storagePath), version);
            if (existing.Version.Size != bytes.Length) return null;
            var offset = 0;
            foreach (var block in Read(existing, 0, null, token))
            {
                if (!bytes.AsSpan(offset, block.Length).SequenceEqual(block.Span)) return null;
                offset += block.Length;
            }
            return offset == bytes.Length ? existing.Version.Id : null;
        }
        catch (Exception error) when (error is InvalidDataException or IOException) { return null; }
    }

    internal byte[]? ReadWebAsset(string revision, string path, CancellationToken token)
    {
        ValidateWebRevision(revision);
        var storagePath = WebAssetPath(path);
        var (complete, asset) = ReadMetadata(meta => (meta.WebReleaseComplete(revision), meta.WebReleaseAsset(revision, path)));
        if (asset is null)
        {
            if (complete) throw new FileNotFoundException("Файл не входит в комплект веб-панели PNT.");
            return null;
        }
        if (asset.Size is < 0 or > MaximumWebAssetSize) return null;
        try
        {
            var opened = OpenStoredFile("system", StoragePath.Parse(storagePath), asset.Version);
            if (opened.Version.Size != asset.Size) return null;
            var bytes = new byte[asset.Size];
            var offset = 0;
            foreach (var block in Read(opened, 0, null, token))
            {
                block.Span.CopyTo(bytes.AsSpan(offset));
                offset += block.Length;
            }
            return offset == bytes.Length && WebHash(bytes) == asset.Sha256 ? bytes : null;
        }
        catch (Exception error) when (error is IOException or InvalidDataException) { return null; }
    }
}

internal sealed partial class StorageControl
{
    internal Task PublishWebFiles(string revision, IReadOnlyDictionary<string, byte[]> files, CancellationToken token) =>
        UseFilesAsync(async filesystem =>
        {
            await filesystem.PublishWebFiles(revision, files, token, checkAuthority: () =>
            {
                if (CanPublishWebFiles?.Invoke() != true)
                    throw new UnauthorizedAccessException("Веб-панель публикует только главный координатор PNT.");
            });
            return true;
        }, token);

    internal Task StoreWebReplica(string revision, string path, byte[] bytes, CancellationToken token) =>
        UseFilesAsync(async filesystem => { await filesystem.StoreWebReplica(revision, path, bytes, token); return true; }, token);

    internal Task<byte[]?> ReadWebAsset(string revision, string path, CancellationToken token) =>
        Task.FromResult(UseFiles(filesystem => filesystem.ReadWebAsset(revision, path, token), token));

    internal bool IsWebReleaseComplete(string revision, CancellationToken token) =>
        UseFiles(filesystem => filesystem.IsWebReleaseComplete(revision), token);
}
