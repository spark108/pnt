using System.Security.Cryptography;
using System.Text;

namespace Pnt.Storage;

internal record StorageReplicaItem(Guid Version, StorageExtent Extent, Guid File, StoragePriority Priority);
internal record StorageReplicaRun(string Area, int Checked, int Saved, int Unavailable, int Insufficient, string? Error);

internal sealed partial class StorageFileSystem
{
    readonly SemaphoreSlim replication = new(1);
    readonly Dictionary<StorageBlockId, long> reads = new();
    const long HotReadWindow = 5 * 60 * 1000;

    bool RecordRead(StorageBlockId block)
    {
        var now = Environment.TickCount64;
        lock (reads)
        {
            if (reads.TryGetValue(block, out var previous))
            {
                reads[block] = now;
                return now - previous < HotReadWindow;
            }
            if (reads.Count >= 8192) reads.Remove(reads.Take(64).MinBy(entry => entry.Value).Key);
            reads.Add(block, now);
            return false;
        }
    }

    async Task CacheHotRead(StorageNetwork network, StorageRead read, StorageBlockId block, string source, byte[] bytes, CancellationToken token)
    {
        try
        {
            if (AuditReadOnly || BlockPriority(block) >= StoragePriority.High || !ReadMetadata(meta => meta.MayCache(block)) ||
                !await network.HasBlock(source, block.Domain, read.Version.Id, block.Hash, token, stable: true)) return;
            UserMutation(() => blocks.Put(block.Domain, bytes, token, cache: (source, read.Version.Id)));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException) { }
    }

    internal Task<StorageVolume> DetachVolume(Guid volume, StorageNetwork? network, CancellationToken token) =>
        blocks.Detach(volume, token, network is null ? null :
            (block, bytes, cancellation) => PlaceRemoteBlock(volume, block, bytes, network, cancellation));

    internal Task ResumeVolumeDrains(StorageNetwork network, CancellationToken token) =>
        blocks.ResumeVolumeDrains(token, (volume, block, bytes, cancellation) =>
            PlaceRemoteBlock(volume, block, bytes, network, cancellation));

    async Task PlaceRemoteBlock(Guid transfer, StorageBlockId block, byte[] bytes, StorageNetwork network, CancellationToken token)
    {
        var peers = ReadMetadata(meta => meta.SyncTargets()).Where(peer => peer.Area == block.Domain && peer.Node != node).ToArray();
        Exception? failure = null;
        foreach (var peer in network.PreferOtherHosts(peers, block.Hash))
        {
            try
            {
                await SaveRemotePlacement(peer, transfer, block, bytes, network, token, retained: true);
                return;
            }
            catch (Exception error) when (PlacementFailure(error, token)) { failure = error; }
        }
        throw new IOException($"Не удалось перенести блок {block.Hash}. Для отключения нужна проверенная копия на другом томе или узле PNT.",
            failure);
    }

    internal async Task<StorageReplicaRun[]> Replicate(StorageNetwork network, string? name, string? path, bool repair,
        CancellationToken token)
    {
        DemandWrite(WriteAccess.User);
        await replication.WaitAsync(token);
        try
        {
            var areas = name is null ? Areas().Where(area => area.Id != StorageMetadata.SystemArea).ToArray() : [Area(name)];
            var results = areas.ToDictionary(area => area.Id, area => new StorageReplicaRun(area.Name, 0, 0, 0, 0, null));
            foreach (var priority in new[] { StoragePriority.High, StoragePriority.Medium, StoragePriority.Low })
                foreach (var area in areas)
                {
                    token.ThrowIfCancellationRequested();
                    var peers = ReadMetadata(meta => meta.SyncTargets()).Where(peer => peer.Area == area.Id && peer.Node != node).ToArray();
                    if (peers.Length == 0 && !repair) continue;
                    var file = path is null ? (Guid?)null :
                        FileEntry(ReadMetadata(meta => meta.Resolve(area.Id, StoragePath.Parse(path)))).Id;
                    var candidates = ReadMetadata(meta => meta.ReplicaBatch(area.Id, file, priority));
                    foreach (var item in candidates)
                    {
                        results[area.Id] = await ReplicateBlock(network, area, peers, item, repair, results[area.Id], token);
                        if (file is null) Change(meta => { meta.ReplicaCursor(area.Id, priority, item); return true; });
                    }
                    if (file is null && candidates.Length < 16)
                        Change(meta => { meta.ReplicaCursor(area.Id, priority, null); return true; });
                }
            return results.Values.ToArray();
        }
        finally { replication.Release(); }
    }

    async Task<StorageReplicaRun> ReplicateBlock(StorageNetwork network, StorageArea area, StorageSyncTarget[] peers,
        StorageReplicaItem item, bool repair, StorageReplicaRun result, CancellationToken token)
    {
        var policy = ReadMetadata(meta => meta.Policy(area, item.File));
        var target = item.Priority switch
        {
            StoragePriority.High => Math.Max(2, policy.Target),
            StoragePriority.Low => policy.Minimum,
            _ => policy.Target
        };
        var block = new StorageBlockId(area.Id, item.Extent.Hash);
        var local = blocks.HasStable(block, token);
        if (local && target == 1 && !repair) return result with { Checked = result.Checked + 1 };

        var found = await Task.WhenAll(peers.Select(async peer => (peer.Node,
            Stable: await network.HasBlock(peer.Node, area.Id, item.Version, block.Hash, token, stable: true))));
        var holders = found.Where(candidate => candidate.Stable).Select(candidate => candidate.Node).ToHashSet();
        var durable = holders.Count + (local ? 1 : 0);
        var saved = 0;
        string? error = null;
        if (durable < target || repair && !local)
        {
            try
            {
                byte[] bytes;
                if (local) bytes = blocks.Read(block, token);
                else
                {
                    var placed = ReadMetadata(meta => meta.PlacementHolders(block));
                    var known = peers.Select(peer => peer.Node).ToHashSet();
                    var sources = holders.Concat(placed.Where(known.Contains)).Concat(known).Distinct().ToArray();
                    bytes = await network.FindBlock(sources, area.Id, item.Version, item.Extent, token, placed);
                    try
                    {
                        await PutWithReclaim(area.Id, bytes, network, token, stableOnly: true, priority: item.Priority);
                        durable++;
                        saved++;
                    }
                    catch (StorageCapacityException) when (!repair) { }
                }
                if (!repair && durable < target)
                {
                    foreach (var peer in network.PreferOtherHosts(peers.Where(peer => !holders.Contains(peer.Node)), block.Hash))
                    {
                        try
                        {
                            await SaveRemotePlacement(peer, item.Version, block, bytes, network, token, priority: item.Priority);
                            durable++;
                            saved++;
                            if (durable >= target) break;
                        }
                        catch (Exception failure) when (PlacementFailure(failure, token)) { error = failure.Message; }
                    }
                }
            }
            catch (Exception failure) when (PlacementFailure(failure, token)) { error = failure.Message; }
        }
        return result with
        {
            Checked = result.Checked + 1,
            Saved = result.Saved + saved,
            Unavailable = result.Unavailable + (durable == 0 ? 1 : 0),
            Insufficient = result.Insufficient + (durable < target ? 1 : 0),
            Error = error ?? result.Error
        };
    }

    internal void CanAcceptPlacement(string peer, Guid area) => UserMutation(() => ReadMetadata(meta =>
    {
        RequireSync(meta, peer, area);
        return true;
    }));

    internal async Task<StorageReceipt> AcceptPlacement(string peer, Guid area, byte[] bytes, CancellationToken token,
        StorageNetwork network, bool retained = false, StoragePriority priority = StoragePriority.Medium)
    {
        CanAcceptPlacement(peer, area);
        var block = StorageBlockFile.Identify(area, bytes);
        var localPriority = BlockPriority(block);
        var receipt = await PutWithReclaim(area, bytes, network, token, stableOnly: true, allowReclaim: !retained,
            priority: localPriority < priority ? localPriority : priority);
        UserMutation(() =>
        {
            if (retained && !blocks.PinPlacement(receipt.Block, receipt.Volume, token))
                throw new IOException("Том больше не может закрепить принятый блок Storage.");
            return Change(meta =>
            {
                RequireSync(meta, peer, area);
                meta.NotePlacement(peer, receipt.Block);
                return true;
            });
        });
        return receipt;
    }

    internal bool HasStableBlock(string peer, Guid area, Guid version, string hash, CancellationToken token)
    {
        AuthorizeBlock(peer, area, version, hash);
        return blocks.HasStable(new(area, hash), token);
    }

    async Task<StorageReceipt> PutWithReclaim(Guid area, byte[] bytes, StorageNetwork? network, CancellationToken token,
        bool stableOnly = false, StorageBlockStore.FilePlacement? placement = null, bool allowReclaim = true,
        StoragePriority priority = StoragePriority.Medium, WriteAccess access = WriteAccess.User)
    {
        try { return WithWriteAccess(access, () => blocks.Put(area, bytes, token, stableOnly, placement: placement)); }
        catch (StorageCapacityException) when (network is not null && allowReclaim && !AuditReadOnly)
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                var locations = blocks.ReclaimLocations();
                var ranked = ReadMetadata(meta => locations.Where(location => !meta.HasDraftReference(location.Block))
                    .Select(location => (Location: location, Priority: meta.BlockPriority(location.Block))).ToArray())
                    .Where(candidate => candidate.Priority < priority)
                    .OrderBy(candidate => candidate.Priority).ThenBy(candidate => LastRead(candidate.Location.Block));
                foreach (var candidate in ranked)
                {
                    budget.Token.ThrowIfCancellationRequested();
                    var block = candidate.Location.Block;
                    var peers = ReadMetadata(meta => meta.SyncTargets()).Where(peer => peer.Area == block.Domain).ToArray();
                    if (!network.CanReclaim(peers)) continue;
                    try { await PlaceRemoteBlock(Guid.NewGuid(), block, blocks.Read(block, budget.Token), network, budget.Token); }
                    catch (Exception error) when (PlacementFailure(error, budget.Token)) { continue; }
                    if (!UserMutation(() => blocks.TryEvict(candidate.Location, index =>
                        {
                            var meta = new StorageMetadata(index);
                            return !meta.HasDraftReference(block) && meta.BlockPriority(block) < priority;
                        }, budget.Token))) continue;
                    try { return WithWriteAccess(access, () => blocks.Put(area, bytes, token, stableOnly, placement: placement)); }
                    catch (StorageCapacityException) { }
                }
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            throw;
        }
    }

    long LastRead(StorageBlockId block)
    {
        lock (reads) return reads.GetValueOrDefault(block);
    }

    internal Task<byte[]> OpenPlacedBlockDistributed(string peer, Guid area, string hash, StorageNetwork network, int hops,
        CancellationToken token) => ReadLocalOrPlaced(AuthorizePlacedBlock(peer, area, hash), network, hops, token);

    async Task<byte[]> ReadLocalOrPlaced(StorageBlockId block, StorageNetwork network, int hops, CancellationToken token)
    {
        try { return blocks.Read(block, token); }
        catch (IOException) when (hops > 0)
        {
            var holders = ReadMetadata(meta => meta.PlacementHolders(block).Where(peer => meta.SyncAllowed(peer, block.Domain)).ToArray());
            foreach (var peer in holders)
            {
                token.ThrowIfCancellationRequested();
                try { return await network.Download(peer, block.Domain, Guid.Empty, block.Hash, token, placed: true, hops: hops - 1); }
                catch (Exception error) when (PlacementFailure(error, token)) { }
            }
            throw;
        }
    }

    StorageBlockId AuthorizePlacedBlock(string peer, Guid area, string hash)
    {
        var block = new StorageBlockId(area, hash);
        if (!StorageBlockFile.Valid(block)) throw new ArgumentException("Недопустимый идентификатор блока Storage.");
        ReadMetadata(meta =>
        {
            RequireSync(meta, peer, area);
            if (!meta.OwnsPlacement(peer, block)) throw new FileNotFoundException("Узел не размещал этот блок Storage.");
            return true;
        });
        return block;
    }

    async Task Place(StorageDraft draft, StorageBlockId block, byte[] bytes, StorageSyncTarget[] peers, int minimum,
        StorageNetwork? network, CancellationToken token, StorageBlockStore.FilePlacement placement,
        StoragePriority priority, WriteAccess access)
    {
        var stored = 0;
        Exception? error = null;
        try { await PutWithReclaim(draft.Area, bytes, network, token, placement: placement, priority: priority, access: access); stored++; }
        catch (StorageAuditReadOnlyException) { throw; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { error = e; }
        if (stored >= minimum) return;
        if (network is not null)
        {
            foreach (var peer in peers.OrderByDescending(peer => PlacementRank(block.Hash, peer.Node), StringComparer.Ordinal))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    await SaveRemotePlacement(peer, draft.Id, block, bytes, network, token, priority: priority);
                }
                catch (Exception e) when (PlacementFailure(e, token))
                { error = e; continue; }
                if (++stored >= minimum) return;
            }
        }
        if (error is StorageCapacityException) throw error;
        throw new IOException(error?.Message ?? "Недостаточно доступных независимых копий блока Storage.", error);
    }

    async Task SaveRemotePlacement(StorageSyncTarget peer, Guid transfer, StorageBlockId block, byte[] bytes, StorageNetwork network,
        CancellationToken token, bool retained = false, StoragePriority priority = StoragePriority.Medium)
    {
        DemandWrite(WriteAccess.User);
        var proof = await network.PlaceBlock(peer.Node, block.Domain, transfer, block, bytes, token, retained, priority);
        Change(meta => { RequireSync(meta, peer.Node, block.Domain); meta.NotePlacement(proof); return true; });
    }

    static bool PlacementFailure(Exception error, CancellationToken token) => !token.IsCancellationRequested &&
        error is (IOException or UnauthorizedAccessException or CryptographicException or System.Security.Authentication.AuthenticationException or
            System.Net.Sockets.SocketException or OperationCanceledException or TimeoutException or System.Text.Json.JsonException);

    internal static string PlacementRank(string hash, string peer) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(hash + peer)));
}
