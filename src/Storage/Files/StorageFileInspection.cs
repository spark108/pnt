using Pnt.Core;
using Pnt.Ftps;

namespace Pnt.Storage;

internal record StorageInspectedBlock(StorageExtent Extent, Guid[] LocalVolumes, string[] RemoteNodes);
internal record StorageFileCoverage(long LocalBytes, decimal? Resilience)
{
    internal int? ToleratedNodeFailures => (int?)Resilience;
}

internal sealed partial class StorageFileSystem
{
    internal StorageFileInfo InspectFile(Guid id) => ReadMetadata(meta => Info(meta, LiveFile(meta, id)));

    internal StorageVersion[] InspectVersions(Guid file, int page, int count) => ReadMetadata(meta =>
    {
        LiveFile(meta, file);
        return meta.Versions(file, page, count);
    });

    internal StorageFileCoverage InspectCoverage(Guid file, Guid version)
    {
        var domains = NodePlacement.FailureDomains(nodePlacements());
        return blocks.MetadataOnReadableVolumes((index, volumes) =>
        {
            var meta = new StorageMetadata(index, members: generalMembers);
            var entry = LiveFile(meta, file);
            if (meta.Version(version).File != entry.Id) throw new FileNotFoundException("Версия относится к другому файлу.");
            return meta.FileCoverage(entry.Area, version, node, volumes, domains);
        });
    }

    internal StorageInspectedBlock[] InspectBlocks(Guid file, Guid version, long offset) => blocks.Metadata(index =>
    {
        var meta = new StorageMetadata(index);
        var entry = LiveFile(meta, file);
        var manifest = meta.Version(version);
        if (manifest.File != entry.Id) throw new FileNotFoundException("Версия относится к другому файлу.");
        if (offset >= manifest.Size) return [];
        return meta.ReadExtents(version, offset, manifest.Size).Select(extent =>
        {
            var block = new StorageBlockId(entry.Area, extent.Hash);
            var local = index.Locations(block).Select(location => location.Volume).ToArray();
            return new StorageInspectedBlock(extent, local, meta.PlacementHolders(block).Where(peer => peer != node).ToArray());
        }).ToArray();
    });

    internal async Task<StorageVersion> RestoreInspected(string name, Guid file, Guid version, StorageNetwork network, CancellationToken token)
    {
        var (source, basis) = ReadMetadata(meta =>
        {
            var area = Writable(meta, name);
            var entry = LiveFile(meta, file);
            var previous = meta.Version(version);
            if (entry.Area != area.Id || previous.File != entry.Id)
                throw new FileNotFoundException("Версия относится к другому файлу.");
            meta.Verify(area.Id, previous);
            return (new StorageRead(area.Id, previous), Select(meta, file, null).Id);
        });
        await using var input = new StorageInput(ReadDistributed(source, 0, null, network, token));
        return await WriteCore(name, "", input, basis, token, network, null, false, file, requireLive: true);
    }

    static StorageEntry LiveFile(StorageMetadata meta, Guid id)
    {
        var entry = meta.Entry(id);
        return entry.Deleted || entry.Directory ? throw new FileNotFoundException("Файл PNT Storage недоступен.") : entry;
    }
}
