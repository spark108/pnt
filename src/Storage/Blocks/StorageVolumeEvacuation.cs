namespace Pnt.Storage;

internal sealed partial class StorageBlockStore
{
    const int EvacuationBatch = 32;
    Guid drainVolumeCursor;

    internal async Task<StorageVolume> Detach(Guid id, CancellationToken token,
        Func<StorageBlockId, byte[], CancellationToken, Task>? placeRemote = null)
    {
        await detaching.WaitAsync(token);
        try
        {
            auditGate?.EnterReadLock();
            try
            {
                if (auditReadOnly?.Invoke() == true) throw new StorageAuditReadOnlyException();
                layout.EnterWriteLock();
                try
                {
                    var source = Find(id);
                    if (source.Config.Mode == StorageVolumeMode.Offline) return source.Config;
                    if (!source.Config.DetachRequested)
                    {
                        var draining = source.Config with { Mode = StorageVolumeMode.Draining, DetachRequested = true };
                        index.Save(draining);
                        source.Config = draining;
                        source.DrainCursor = null;
                        // Recover any finished block that reached disk before its index commit.
                        TryRecover(source, verify: false, token);
                    }
                }
                finally { layout.ExitWriteLock(); }
            }
            finally { auditGate?.ExitReadLock(); }
            return await EvacuateVolume(id, token, placeRemote);
        }
        finally { detaching.Release(); }
    }

    internal async Task ResumeVolumeDrains(CancellationToken token,
        Func<Guid, StorageBlockId, byte[], CancellationToken, Task>? placeRemote = null)
    {
        auditGate?.EnterReadLock();
        try
        {
            if (auditReadOnly?.Invoke() == true) return;
            RetryRecovery(token);
        }
        finally { auditGate?.ExitReadLock(); }
        await detaching.WaitAsync(token);
        try
        {
            var pending = Metadata(_ =>
            {
                RefreshPressure(force: true);
                return volumes.Values.Where(volume => NeedsEvacuation(volume) &&
                    index.PendingBlocks(volume.Config.Id, IsDefault(volume)) > 0).Select(volume => volume.Config.Id)
                    .OrderBy(id => id.CompareTo(drainVolumeCursor) <= 0).ThenBy(id => id).ToArray();
            });
            foreach (var id in pending)
            {
                token.ThrowIfCancellationRequested();
                drainVolumeCursor = id;
                await EvacuateVolume(id, token, placeRemote is null ? null :
                    (block, bytes, cancellation) => placeRemote(id, block, bytes, cancellation));
            }

            auditGate?.EnterReadLock();
            try
            {
                if (auditReadOnly?.Invoke() == true) return;
                layout.EnterWriteLock();
                try
                {
                    foreach (var volume in volumes.Values.Where(item => item.Config.DetachRequested))
                        FinishEvacuation(volume);
                }
                finally { layout.ExitWriteLock(); }
            }
            finally { auditGate?.ExitReadLock(); }
        }
        finally { detaching.Release(); }
    }

    bool NeedsEvacuation(Volume volume) => volume.Config.DetachRequested || IsPressured(volume);

    async Task<StorageVolume> EvacuateVolume(Guid id, CancellationToken token,
        Func<StorageBlockId, byte[], CancellationToken, Task>? placeRemote)
    {
        StorageBlockLocation[] batch;
        layout.EnterWriteLock();
        try
        {
            var volume = Find(id);
            if (!NeedsEvacuation(volume)) return volume.Config;
            batch = index.DrainLocations(id, IsDefault(volume), volume.DrainCursor, EvacuationBatch);
            if (batch.Length == 0 && volume.DrainCursor is not null)
                batch = index.DrainLocations(id, IsDefault(volume), null, EvacuationBatch);
            volume.Detaching = true;
            volume.DrainError = null;
        }
        finally { layout.ExitWriteLock(); }

        try
        {
            foreach (var location in batch)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    byte[]? bytes;
                    auditGate?.EnterReadLock();
                    try
                    {
                        if (auditReadOnly?.Invoke() == true) break;
                        bytes = EvacuateLocally(location, token);
                    }
                    finally { auditGate?.ExitReadLock(); }
                    if (bytes is null) continue;
                    if (placeRemote is null) throw new IOException("Нет подтверждённой копии блока на другом томе или узле.");
                    await placeRemote(location.Block, bytes, token);
                    auditGate?.EnterReadLock();
                    try
                    {
                        if (auditReadOnly?.Invoke() == true) break;
                        RemoveAfterTransfer(location);
                    }
                    finally { auditGate?.ExitReadLock(); }
                }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
                {
                    layout.EnterWriteLock();
                    try { Find(id).DrainError = error.Message; }
                    finally { layout.ExitWriteLock(); }
                }
            }
        }
        finally
        {
            auditGate?.EnterReadLock();
            try
            {
                var frozen = auditReadOnly?.Invoke() == true;
                layout.EnterWriteLock();
                try
                {
                    var volume = Find(id);
                    volume.Detaching = false;
                    if (!frozen) FinishEvacuation(volume);
                }
                finally { layout.ExitWriteLock(); }
            }
            finally { auditGate?.ExitReadLock(); }
        }
        return Metadata(_ => Find(id).Config);
    }

    byte[]? EvacuateLocally(StorageBlockLocation location, CancellationToken token)
    {
        layout.EnterWriteLock();
        try
        {
            var source = Find(location.Volume);
            source.DrainCursor = location.Block;
            RefreshPressure();
            if (!NeedsEvacuation(source) || !index.Locations(location.Block).Contains(location)) return null;
            using var disk = Open(source);
            EnsureBlockParents(disk.Root, location.Block);
            var bytes = StorageBlockFile.Read(StorageBlockFile.Name(disk.Root, location.Block), location.Block);
            try
            {
                var destination = PutLocked(location.Block, bytes, token, excluded: source.Config.Id, stableOnly: true,
                    requireWritable: true);
                if (TryRead(location.Block, out _, out var verified, token, excluded: source.Config.Id, stableOnly: true,
                    excludeCache: true, requireWritable: true) && verified!.Volume == destination.Volume)
                {
                    DeleteBlock(disk, source, location);
                    return null;
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            return bytes;
        }
        finally { layout.ExitWriteLock(); }
    }

    void RemoveAfterTransfer(StorageBlockLocation location)
    {
        layout.EnterWriteLock();
        try
        {
            var source = Find(location.Volume);
            RefreshPressure();
            if (!NeedsEvacuation(source) || !index.Locations(location.Block).Contains(location)) return;
            using var disk = Open(source);
            // Release local custody only when the only local copy is gone and a receiver already holds its pin.
            DeleteBlock(disk, source, location, transferPin: true);
        }
        finally { layout.ExitWriteLock(); }
    }

    void FinishEvacuation(Volume volume)
    {
        var source = volume.Config;
        if (!source.DetachRequested || volume.Error is not null || index.PendingBlocks(source.Id, IsDefault(volume)) != 0) return;
        try
        {
            using var disk = Open(volume);
            var root = Subdirectory(Subdirectory(disk.Root, "blocks"), "v1");
            if (Files(root, 3).Any(path => StorageBlockFile.TryIdentifyPath(root, path, out var block) && !KeepsSystem(volume, block.Domain)))
            {
                TryRecover(volume, verify: false);
                return;
            }
            var offline = source with { Mode = StorageVolumeMode.Offline, DetachRequested = false };
            index.Save(offline);
            volume.Config = offline;
            volume.DrainError = null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            volume.DrainError = error.Message;
        }
    }
}
