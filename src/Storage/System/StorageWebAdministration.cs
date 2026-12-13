using System.Globalization;
using System.Text.Json;

namespace Pnt.Storage;

internal sealed record WebStorageRead(string Kind, Guid? Area = null, Guid? Volume = null, string? After = null,
    int Limit = 50, string? Hash = null);

internal sealed record WebStorageMutation(string Kind, Guid? Area = null, Guid? Volume = null, string? Member = null,
    string? Name = null, string? Policy = null, int? Minimum = null, int? Target = null, string? Path = null,
    long? Limit = null, long? Reserve = null, long? SystemReserve = null, int? Priority = null, string? Mode = null,
    int? Percent = null, Guid? TrashItem = null);

internal record WebStorageArea(Guid Id, string Name, bool Fixed, string Policy, int Minimum, int Target, long LogicalBytes,
    long UniqueBytes, long Blocks, long UnderReplicatedBlocks, bool CanRemove, string[]? Members = null);

internal record WebStorageBlock(Guid Area, string? AreaName, string Hash, int Size, Guid[] Volumes, string[] RemoteNodes);
internal record WebStorageBlockFile(Guid Id, string Path, string Priority);
internal record WebStorageBlocks(WebStorageBlock[] Items, string? Next);
internal record WebStorageTrashItem(Guid Id, string Path, bool Directory, long DeletedAt, long Size, string Node);
internal record WebStorageTrashPage(WebStorageTrashItem[] Items, string? Next);

internal sealed partial class StorageControl
{
    // Keep signed coordinator replies below the transport's 64 KiB result limit.
    internal const int WebMaximumReply = 56 * 1024;

    internal JsonElement ReadWebStorage(WebStorageRead request, CancellationToken token)
    {
        var (blocks, fileSystem) = Enter(token);
        try
        {
            object value = request.Kind switch
            {
                "areas" when request.Area is null => fileSystem.WebAreas(),
                "area" when request.Area is { } id => fileSystem.WebAreas(id).Single(),
                "trash" when request.Area is { } trashArea => WebTrash(fileSystem, trashArea, request),
                "volumes" => WebVolumes(blocks),
                "blocks" => fileSystem.WebBlocks(request),
                "block" when request.Area is { } area && ValidWebHash(request.Hash) =>
                    fileSystem.WebBlock(new(area, request.Hash!), request.Volume),
                _ => throw new ArgumentException("Недопустимый запрос просмотра PNT Storage.")
            };
            var result = JsonSerializer.SerializeToElement(value, App.Json);
            if (result.GetRawText().Length > WebMaximumReply)
                throw new IOException("Сведения о PNT Storage превышают допустимый объём ответа.");
            return result;
        }
        finally { Leave(); }
    }

    static object WebVolumes(StorageBlockStore blocks)
    {
        var status = blocks.Status();
        var counts = blocks.Metadata(index => new StorageMetadata(index).WebVolumeBlockCounts());
        return new
        {
            Volumes = status.Volumes.Select(volume => new
            {
                volume.Id, volume.Node, volume.Path, volume.Disk, Mode = WebMode(volume.Mode), State = WebMode(volume.State),
                volume.Limit, volume.Reserve, volume.Priority, volume.Used, volume.Reserved, volume.Total, volume.Free,
                volume.Writable, volume.Error, volume.SystemReserve, volume.Default, volume.Remaining, volume.StateReason,
                BlockCount = counts.GetValueOrDefault(volume.Id)
            }).ToArray(),
            Balance = blocks.BalanceMode(), status.Capacity, status.Free, status.FreeAfterReserve, status.PressureDisabled,
            status.DefaultVolumeError, PoolReservePercent = blocks.PoolReserve()
        };
    }

    static string WebMode(StorageVolumeMode mode) => JsonNamingPolicy.KebabCaseLower.ConvertName(mode.ToString());

    internal static bool ValidWebHash(string? value) =>
        value is { Length: 64 } && value.All(ch => ch is >= '0' and <= '9' or >= 'a' and <= 'f');

    static string TrashAreaName(StorageArea area) => area.Id == StorageMetadata.SystemArea
        ? throw new UnauthorizedAccessException("Корзина недоступна для области system.") : area.Name;

    static WebStorageTrashPage WebTrash(StorageFileSystem files, Guid area, WebStorageRead request)
    {
        if (request.Limit is < 1 or > 50) throw new ArgumentException("Запрашивайте от 1 до 50 записей корзины.");
        var name = TrashAreaName(files.WebArea(area));
        var deletedAfter = long.MaxValue;
        var idAfter = Guid.Empty;
        if (request.After is { } cursor)
        {
            var separator = cursor.IndexOf('.');
            if (separator <= 0 ||
                !long.TryParse(cursor.AsSpan(0, separator), NumberStyles.None, CultureInfo.InvariantCulture, out deletedAfter) ||
                !Guid.TryParseExact(cursor.AsSpan(separator + 1), "N", out idAfter))
                throw new ArgumentException("Некорректная позиция в корзине.");
        }

        var items = new List<WebStorageTrashItem>(request.Limit);
        // Leave room for the envelope and cursor even when the paths need JSON escaping.
        var remaining = WebMaximumReply - 128;
        foreach (var item in files.ListTrash(name)
                     .Where(item => request.After is null || item.DeletedAt < deletedAfter ||
                         (item.DeletedAt == deletedAfter && item.Id.CompareTo(idAfter) < 0))
                     .OrderByDescending(item => item.DeletedAt).ThenByDescending(item => item.Id))
        {
            var entry = new WebStorageTrashItem(item.Id, item.Path, item.Directory, item.DeletedAt, item.Size, item.Node);
            remaining -= JsonSerializer.SerializeToUtf8Bytes(entry, App.Json).Length + 1;
            if (items.Count == request.Limit || remaining < 0)
            {
                if (items.Count == 0) throw new IOException("Запись корзины превышает допустимый объём ответа.");
                var last = items[^1];
                return new(items.ToArray(), last.DeletedAt.ToString(CultureInfo.InvariantCulture) + "." + last.Id.ToString("N"));
            }
            items.Add(entry);
        }
        return new(items.ToArray(), null);
    }

    internal async Task<JsonElement?> ApplyWebStorage(JsonElement? payload, StorageNetwork? network, CancellationToken token)
    {
        if (AuditReadOnly) throw new StorageAuditReadOnlyException();
        var request = payload?.Deserialize<WebStorageMutation>(App.Json) ??
            throw new ArgumentException("Некорректная операция PNT Storage.");
        var (blocks, fileSystem) = Enter(token);
        try
        {
            var area = request.Area is { } areaId ? fileSystem.WebArea(areaId) : null;
            var volume = request.Volume;
            if (volume == Guid.Empty) throw new ArgumentException("Некорректный ID тома PNT Storage.");
            object? result;
            switch (request.Kind)
            {
                case "area-create" when request.Name is { Length: > 0 }:
                    var policy = StoragePolicy.For(request.Policy ?? "balanced", request.Minimum, request.Target);
                    result = fileSystem.CreateArea(request.Name, policy.Mode, policy);
                    break;
                case "area-policy" when area is not null && request.Policy is not null:
                    result = fileSystem.SetPolicy(area.Name, "/", StoragePolicy.For(request.Policy, request.Minimum, request.Target));
                    break;
                case "area-remove" when area is not null:
                    fileSystem.RemoveArea(area.Name);
                    return null;
                case "trash-restore" when area is not null && request.TrashItem is { } restoreId && restoreId != Guid.Empty:
                    fileSystem.RestoreTrash(TrashAreaName(area), restoreId, request.Path);
                    return null;
                case "trash-purge" when area is not null && request.TrashItem is { } purgeId && purgeId != Guid.Empty:
                    fileSystem.PurgeTrash(TrashAreaName(area), purgeId);
                    return null;
                case "trash-empty" when area is not null:
                    result = new { Removed = fileSystem.EmptyTrash(TrashAreaName(area)) };
                    break;
                case "member-admit" or "member-revoke" when area is not null && request.Member is { } member:
                    if (area.Id == StorageMetadata.SystemArea)
                        throw new UnauthorizedAccessException("Доступ к области system задаёт служба PNT.");
                    var admit = request.Kind == "member-admit";
                    fileSystem.AllowPeer(member, area.Name, admit, sync: admit);
                    return null;
                case "volume-add" when request.Path is { Length: > 0 and <= 4096 }:
                    result = fileSystem.UserMutation(() => blocks.Add(request.Path, WebLimit(request.Limit) ?? long.MaxValue,
                        request.Reserve ?? 0, request.Priority ?? 0, request.SystemReserve ?? 0));
                    break;
                case "volume-change" when volume is { } edited:
                    result = await ChangeWebVolume(blocks, fileSystem, edited, request, network, token);
                    break;
                case "volume-remove" when volume is { } removed:
                    fileSystem.UserMutation(() => { blocks.Remove(removed); return true; });
                    return null;
                case "balance" when request.Mode is { } mode:
                    result = fileSystem.UserMutation(() => blocks.SetBalanceMode(mode));
                    break;
                case "reserve" when request.Percent is { } percent:
                    result = fileSystem.UserMutation(() => { blocks.PoolReserve(percent); return blocks.PoolSpace(); });
                    break;
                case "scrub":
                    result = fileSystem.UserMutation(() => blocks.Scrub(volume, token));
                    break;
                default:
                    throw new ArgumentException("Недопустимая операция PNT Storage.");
            }
            return JsonSerializer.SerializeToElement(result, App.Json);
        }
        finally { Leave(); }
    }

    static long? WebLimit(long? limit) => limit == 0 ? long.MaxValue : limit;

    static async Task<StorageVolume> ChangeWebVolume(StorageBlockStore blocks, StorageFileSystem files, Guid volume,
        WebStorageMutation request, StorageNetwork? network, CancellationToken token)
    {
        var mode = request.Mode switch
        {
            null or "offline" => (StorageVolumeMode?)null,
            "read-write" => StorageVolumeMode.ReadWrite,
            "read-only" => StorageVolumeMode.ReadOnly,
            _ => throw new ArgumentException("Укажите допустимый режим тома.")
        };
        var configure = mode is not null || request.Limit is not null || request.Reserve is not null ||
            request.SystemReserve is not null || request.Priority is not null;
        if (request.Mode == "offline")
        {
            if (configure)
                throw new ArgumentException("Сохраните квоту и резерв отдельным действием перед отключением тома.");
            return await files.DetachVolume(volume, network, token);
        }
        if (!configure) throw new ArgumentException("Не задано ни одного изменения тома.");
        return files.UserMutation(() => blocks.Configure(volume, WebLimit(request.Limit), request.Reserve, mode,
            request.SystemReserve, request.Priority));
    }
}

internal sealed partial class StorageFileSystem
{
    internal StorageArea WebArea(Guid id) => ReadMetadata(meta => meta.Areas().SingleOrDefault(area => area.Id == id) ??
        throw new DirectoryNotFoundException("Логическая область PNT Storage не найдена."));

    internal WebStorageArea[] WebAreas(Guid? selected = null) => blocks.MetadataOnReadableVolumes((index, volumes) =>
    {
        var meta = new StorageMetadata(index, members: generalMembers);
        var areas = meta.Areas().Where(area => selected is null || area.Id == selected).ToArray();
        if (selected is not null && areas.Length == 0)
            throw new DirectoryNotFoundException("Логическая область PNT Storage не найдена.");
        var stats = meta.AreaStatus(node, volumes).ToDictionary(item => item.Name, StringComparer.Ordinal);
        return areas.Select(area =>
        {
            var policy = meta.Policy(area, area.Id);
            var usage = stats[area.Name];
            var members = selected is null ? null : meta.Peers(area.Id).Append(node).Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal).ToArray();
            return new WebStorageArea(area.Id, area.Name, area.Fixed, policy.Mode, policy.Minimum, policy.Target,
                usage.LogicalBytes, usage.UniqueBytes, usage.Blocks, usage.UnderReplicatedBlocks,
                !area.Fixed && meta.AreaEmpty(area.Id), members);
        }).ToArray();
    });

    internal WebStorageBlocks WebBlocks(WebStorageRead request)
    {
        if (request.Limit is < 1 or > 50) throw new ArgumentException("Запрашивайте от 1 до 50 блоков.");
        StorageBlockId? after = null;
        if (request.After is { } cursor)
        {
            if (cursor.Length != 97 || cursor[32] != '.' || !Guid.TryParseExact(cursor[..32], "N", out var domain) ||
                !StorageControl.ValidWebHash(cursor[33..]))
                throw new ArgumentException("Некорректная позиция в списке блоков.");
            after = new(domain, cursor[33..]);
        }
        return ReadMetadata(meta =>
        {
            var rows = meta.WebLocalBlocks(request.Area, request.Volume, after, request.Limit + 1);
            var page = new List<WebStorageBlock>();
            var budget = StorageControl.WebMaximumReply - 256;
            foreach (var (id, name, size) in rows.Take(request.Limit))
            {
                var item = meta.WebBlockLocations(id, name, size, node);
                var length = JsonSerializer.Serialize(item, App.Json).Length + 1;
                if (length > budget)
                {
                    if (page.Count == 0) throw new IOException("Размещение блока превышает допустимый объём ответа.");
                    break;
                }
                budget -= length;
                page.Add(item);
            }
            var next = page.Count == rows.Count ? null : $"{page[^1].Area:N}.{page[^1].Hash}";
            return new WebStorageBlocks(page.ToArray(), next);
        });
    }

    internal object WebBlock(StorageBlockId id, Guid? volume) => ReadMetadata(meta =>
    {
        var local = meta.WebLocalBlock(id, volume) ?? throw new FileNotFoundException("Локальный блок PNT Storage не найден.");
        var block = meta.WebBlockLocations(id, local.Name, local.Size, node);
        // System includes local views of sensitive files. Only report placement for system blocks.
        var files = id.Domain == StorageMetadata.SystemArea ? [] : meta.WebBlockFiles(id);
        return new
        {
            block.Area, block.AreaName, block.Hash, block.Size, block.Volumes, block.RemoteNodes,
            Priority = meta.BlockPriority(id).ToString(), Files = files.Take(StorageMetadata.WebFileLimit).ToArray(),
            MoreFiles = files.Length > StorageMetadata.WebFileLimit
        };
    });
}

internal sealed partial class StorageMetadata
{
    internal const int WebFileLimit = 8;

    internal Dictionary<Guid, long> WebVolumeBlockCounts() =>
        Read("SELECT volume,count(*) FROM local_blocks GROUP BY volume", row => (Id(row, 0), row.GetInt64(1)))
            .ToDictionary(row => row.Item1, row => row.Item2);

    internal List<(StorageBlockId Block, string? Name, int Size)> WebLocalBlocks(Guid? area, Guid? volume,
        StorageBlockId? after, int take)
    {
        var volumeFilter = volume is null ? "" : " AND b.volume=$volume";
        var areaFilter = area is null ? "" : " AND b.domain=$area";
        return Read("""
            SELECT b.domain,b.hash,a.name,max(b.length) FROM local_blocks b
            LEFT JOIN vfs_areas a ON a.id=b.domain
            WHERE (b.domain,b.hash)>($afterDomain,$afterHash)
            """ + volumeFilter + areaFilter + " GROUP BY b.domain,b.hash ORDER BY b.domain,b.hash LIMIT $take",
            row => (new StorageBlockId(Id(row, 0), row.GetString(1)), row.IsDBNull(2) ? null : row.GetString(2), row.GetInt32(3)),
            ("$volume", volume is { } volumeId ? Id(volumeId) : ""), ("$area", area is { } areaId ? Id(areaId) : ""),
            ("$afterDomain", after is { } key ? Id(key.Domain) : ""), ("$afterHash", after?.Hash ?? ""), ("$take", take));
    }

    internal (string? Name, int Size)? WebLocalBlock(StorageBlockId id, Guid? volume) => Read("""
        SELECT a.name,max(b.length) FROM local_blocks b LEFT JOIN vfs_areas a ON a.id=b.domain
        WHERE b.domain=$area AND b.hash=$hash AND ($volume='' OR b.volume=$volume)
        GROUP BY b.domain,b.hash
        """, row => ((string? Name, int Size)?)(row.IsDBNull(0) ? null : row.GetString(0), row.GetInt32(1)),
        ("$area", Id(id.Domain)), ("$hash", id.Hash), ("$volume", volume is { } selected ? Id(selected) : "")).SingleOrDefault();

    internal WebStorageBlock WebBlockLocations(StorageBlockId id, string? name, int size, string self) => new(
        id.Domain, name, id.Hash, size, index.Locations(id).Select(item => item.Volume).Order().ToArray(),
        PlacementHolders(id).Where(peer => peer != self).ToArray());

    internal WebStorageBlockFile[] WebBlockFiles(StorageBlockId block) => Read("""
        WITH RECURSIVE files(id, parent, path, priority) AS (
          SELECT DISTINCT e.id,e.parent,'/'||e.name,coalesce(p.priority,$medium)
          FROM vfs_parts b JOIN vfs_versions v ON v.id=b.version JOIN vfs_entries e ON e.id=v.entry
          LEFT JOIN vfs_entry_priorities p ON p.area=e.area AND p.entry=e.id
          WHERE b.hash=$hash AND e.area=$area AND e.deleted=0 ORDER BY e.id LIMIT $limit
        ),
        paths(file,parent,path,priority,depth) AS (
          SELECT id,parent,path,priority,0 FROM files
          UNION ALL
          SELECT c.file,e.parent,CASE WHEN e.parent IS NULL THEN c.path ELSE '/'||e.name||c.path END,c.priority,c.depth+1
          FROM paths c JOIN vfs_entries e ON e.id=c.parent AND e.area=$area WHERE c.depth<64
        )
        SELECT file,substr(path,1,768),priority FROM paths WHERE parent IS NULL OR depth=64 ORDER BY file
        """, row => new WebStorageBlockFile(Id(row, 0), row.GetString(1), ((StoragePriority)row.GetInt32(2)).ToString()),
        ("$area", Id(block.Domain)), ("$hash", block.Hash), ("$medium", (int)StoragePriority.Medium),
        ("$limit", WebFileLimit + 1)).ToArray();
}
