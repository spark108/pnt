using System.Text.Json;

namespace Pnt.Storage;

internal sealed record StoragePressure(bool Node, HashSet<string> Disks, long? Available);

internal sealed partial class StorageBlockStore
{
    internal const long DisableBelow = 10L * 1024 * 1024 * 1024;
    internal const long EnableAbove = 12L * 1024 * 1024 * 1024;
    volatile StoragePressure pressure = new(false, [], null);
    volatile bool pressureEnabled;
    long pressureCheckAt;

    bool IsDefault(Volume volume) => volume.Config.Id == defaultVolumeId;

    bool KeepsSystem(Volume volume, Guid domain) => domain == StorageMetadata.SystemArea && IsDefault(volume);

    bool IsPressured(Volume volume) => pressureEnabled && volume.Config.Mode == StorageVolumeMode.ReadWrite &&
        (pressure.Node || pressure.Disks.Contains(volume.Config.Disk));

    bool AcceptsBlocks(Volume volume, Guid domain) => volume.Error is null &&
        (volume.Config.Mode == StorageVolumeMode.ReadWrite && !IsPressured(volume) ||
         KeepsSystem(volume, domain) && volume.Config.Mode is (StorageVolumeMode.ReadWrite or StorageVolumeMode.Draining or StorageVolumeMode.Offline));

    bool CanProvideStable(Volume volume, Guid domain) =>
        volume.Config.Mode == StorageVolumeMode.ReadOnly || AcceptsBlocks(volume, domain);

    // Called with the layout held and accounting serialized. Disabled disks remain in the measurement
    // because their configured mode remains ReadWrite while only their effective state is suspended.
    void RefreshPressure(bool force = false)
    {
        var now = Environment.TickCount64;
        if (!pressureEnabled || !force && now < pressureCheckAt) return;
        pressureCheckAt = now + 1000;
        var reservePercent = index.PoolReserve();
        var spaces = new Dictionary<string, long>(StringComparer.Ordinal);
        var writable = volumes.Values.Where(item => item.Config.Mode == StorageVolumeMode.ReadWrite).ToArray();
        foreach (var group in writable.GroupBy(item => item.Config.Disk))
        {
            // Multiple directory volumes backed by the same filesystem contribute one value.
            foreach (var volume in group)
            {
                try
                {
                    using var disk = Open(volume);
                    var free = disk.Space().Free;
                    spaces.Add(group.Key, Math.Max(0, free - Math.Max(PercentOf(free, reservePercent), group.Max(item => item.Config.Reserve))));
                    break;
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException) { }
            }
        }

        var available = SumCapped(spaces.Values);
        var nodeDisabled = writable.Length > 0 && available < (pressure.Node ? EnableAbove : DisableBelow);
        var disks = new HashSet<string>(StringComparer.Ordinal);
        // Local balancing remains possible when a different filesystem has enough space.
        // If no individual filesystem reaches the threshold, apply the aggregate gate alone.
        if (spaces.Any(item => item.Value >= (pressure.Disks.Contains(item.Key) ? EnableAbove : DisableBelow)))
            foreach (var disk in spaces)
                if (disk.Value < (pressure.Disks.Contains(disk.Key) ? EnableAbove : DisableBelow))
                    disks.Add(disk.Key);
        var next = new StoragePressure(nodeDisabled, disks, available);
        if (next.Node != pressure.Node || !next.Disks.SetEquals(pressure.Disks)) index.RememberPressure(next);
        pressure = next;
    }

    internal bool IsPlacementPinned(StorageBlockId id) => Metadata(state => state.IsPinned(id));

    internal bool PinPlacement(StorageBlockId id, Guid volumeId, CancellationToken token)
    {
        layout.EnterReadLock();
        try
        {
            lock (Stripe(id))
            lock (accounting)
            {
                token.ThrowIfCancellationRequested();
                RefreshPressure();
                if (!volumes.TryGetValue(volumeId, out var volume) || !AcceptsBlocks(volume, id.Domain)) return false;
                var location = index.Locations(id).FirstOrDefault(item => item.Volume == volumeId && !index.IsCached(item));
                if (location is null) return false;
                using var disk = Open(volume, ignoreOffline: KeepsSystem(volume, id.Domain));
                EnsureBlockParents(disk.Root, id);
                StorageBlockFile.Read(StorageBlockFile.Name(disk.Root, id), id);
                index.Pin(id);
                return true;
            }
        }
        finally { layout.ExitReadLock(); }
    }

    internal StorageBlockLocation[] ReclaimLocations(string? updateDisk = null, int offset = 0) => Metadata(state =>
        state.ReclaimLocations(volumes.Values
            .Where(item => item.Error is null && item.Config.Mode is (StorageVolumeMode.ReadWrite or StorageVolumeMode.Draining) &&
                (updateDisk is null || item.Config.Disk == updateDisk))
            .Select(item => item.Config.Id).ToArray(), includeSystem: updateDisk is null, offset: offset));

    internal bool TryEvict(StorageBlockLocation location, Func<StorageIndex, bool> permitted, CancellationToken token,
        string? requiredDisk = null)
    {
        layout.EnterReadLock();
        try
        {
            lock (Stripe(location.Block))
            lock (accounting)
            {
                token.ThrowIfCancellationRequested();
                if (requiredDisk is not null && volumes.GetValueOrDefault(location.Volume)?.Config.Disk != requiredDisk) return false;
                return TryEvictLocked(location, permitted);
            }
        }
        finally { layout.ExitReadLock(); }
    }

    bool TryEvictLocked(StorageBlockLocation location, Func<StorageIndex, bool> permitted)
    {
        if (!volumes.TryGetValue(location.Volume, out var volume) || !CanMaintain(volume) ||
            index.IsPinned(location.Block) || !index.Locations(location.Block).Contains(location) || !permitted(index))
            return false;
        using var disk = Open(volume);
        DeleteBlock(disk, volume, location);
        return true;
    }

    void DeleteBlock(StorageDisk disk, Volume volume, StorageBlockLocation location, bool transferPin = false)
    {
        var file = StorageBlockFile.Name(disk.Root, location.Block);
        EnsureBlockParents(disk.Root, location.Block);
        File.Delete(file);
        StorageDisk.SyncDirectory(Path.GetDirectoryName(file)!);
        index.RemoveBlock(location, transferPin);
        volume.Used -= location.Allocated;
    }
}
