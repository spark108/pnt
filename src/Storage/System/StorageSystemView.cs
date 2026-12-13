using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pnt.Core;
using Pnt.Tap;

namespace Pnt.Storage;

internal sealed class StorageSystemView(string node, Func<Node[]> members, Func<TapStatus[]> tap, Func<int> reserve,
    Func<byte[]?>? ownerNode, StorageSystemLocalFiles? localFiles)
{
    internal const string Root = "/.pnt";
    readonly long created = App.Now;

    internal sealed record Resource(string Path, StorageFileInfo Info, byte[]? Content, StorageSystemLocalFiles.Snapshot? LocalFile = null);

    internal Resource[] Resources(bool includeLocal)
    {
        var nodes = members();
        var result = new List<Resource>
        {
            Directory(Root, StorageMetadata.SystemArea),
            Directory(Root + "/nodes", Id(Root)),
            Json(Root + "/cluster.json", new { Members = nodes.Select(member => member.Id).Order(StringComparer.Ordinal) })
        };
        var adapters = tap().ToDictionary(status => status.Node, StringComparer.Ordinal);
        foreach (var member in nodes)
        {
            var path = Root + "/nodes/" + member.Id;
            result.Add(Directory(path, Id(Root + "/nodes")));
            result.Add(Json(path + "/status.json", new { member.Id, member.Name, member.Platform, member.RelayEnabled, member.Updating }, member.Version));
            if (adapters.TryGetValue(member.Id, out var adapter))
                result.Add(Json(path + "/tap.json", new { Kind = "tap", Owner = member.Id, adapter.Address, adapter.Mac, adapter.State }, adapter.Updated));
        }
        if (includeLocal)
        {
            result.Add(Directory(Root + "/local", Id(Root)));
            result.Add(Json(Root + "/local/settings.json", new { Owner = node, StorageReservePercent = reserve() }));
            try
            {
                if (ownerNode?.Invoke() is { } passport) result.Add(File(Root + "/local/node.json", passport, created));
            }
            catch (Exception error) when (error is IOException or JsonException or UnauthorizedAccessException) { }
        }
        return result.ToArray();
    }

    internal Resource Resolve(string path, bool includeLocal)
    {
        var normalized = "/" + string.Join('/', StoragePath.Parse(path));
        return Resources(includeLocal).SingleOrDefault(resource => resource.Path.Equals(normalized, StringComparison.OrdinalIgnoreCase))
            ?? throw new FileNotFoundException("Виртуальный ресурс PNT не найден.");
    }

    internal Resource Directory(string path, Guid parent) => new(path, new(Entry(path, parent, true), [], created), null);

    internal Resource Json<T>(string path, T data, long? modified = null) => File(path, JsonSerializer.SerializeToUtf8Bytes(data, App.Json), modified ?? created);

    internal Resource[] LocalChildren(string directory)
    {
        var prefix = directory + "/";
        return (localFiles?.Sources ?? []).Where(source => source.VirtualPath.StartsWith(prefix, StringComparison.Ordinal) &&
            source.VirtualPath.LastIndexOf('/') == directory.Length)
            .Select(source => localFiles!.Describe(source)).OfType<StorageSystemLocalFiles.Snapshot>().Select(LocalFile).ToArray();
    }

    Resource LocalFile(StorageSystemLocalFiles.Snapshot file)
    {
        var path = file.Source.VirtualPath;
        var entry = Entry(path, Id(path[..path.LastIndexOf('/')]), false);
        var version = new StorageVersion(Id(FormattableString.Invariant($"{path}:{file.Size}:{file.Modified}")),
            entry.Id, file.Size, "", node, file.Modified, StorageSystemLocalFiles.Profile, [], true);
        return new(path, new(entry, [version], file.Modified), null, file);
    }

    internal Resource File(string path, byte[] bytes, long modified)
    {
        var entry = Entry(path, Id(path[..path.LastIndexOf('/')]), false);
        var digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
        var version = new StorageVersion(Id(path + ":" + digest), entry.Id, bytes.Length, digest, node, modified,
            "pnt-system-view", [], true);
        return new(path, new(entry, [version], created), bytes);
    }

    static StorageEntry Entry(string path, Guid parent, bool directory) =>
        new(Id(path), StorageMetadata.SystemArea, parent, path[(path.LastIndexOf('/') + 1)..], directory, false);

    internal static Guid Id(string path) => new(SHA256.HashData(Encoding.UTF8.GetBytes("PNT System View:" + path)).AsSpan(0, 16));
}
