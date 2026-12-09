using System.Security.Cryptography;
using System.Text;

namespace Pnt;

internal record StorageReplicaItem(Guid Version, StorageExtent Extent, Guid File);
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

    StorageCachedReplica[] CandidatesForReclaim()
    {
        var candidates = blocks.CachedReplicas();
        lock (reads) return candidates.OrderBy(replica => reads.GetValueOrDefault(replica.Block.Block)).ToArray();
    }

    async Task CacheHotRead(StorageNetwork network, StorageRead read, StorageBlockId block, string source, byte[] bytes, CancellationToken token)
    {
        try
        {
            if (!ReadMetadata(meta => meta.MayCache(block)) ||
                !await network.HasBlock(source, block.Domain, read.Version.Id, block.Hash, token, stable: true)) return;
            blocks.Put(block.Domain, bytes, token, cache: (source, read.Version.Id));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException) { }
    }

    internal Task<StorageVolume> DetachVolume(Guid volume, StorageNetwork? network, CancellationToken token) =>
        blocks.Detach(volume, token, network is null ? null :
            (block, bytes, cancellation) => PlaceRemoteBlock(volume, block, bytes, network, cancellation));

    async Task PlaceRemoteBlock(Guid transfer, StorageBlockId block, byte[] bytes, StorageNetwork network, CancellationToken token)
    {
        var peers = ReadMetadata(meta => meta.SyncTargets()).Where(peer => peer.Area == block.Domain && peer.Node != node);
        Exception? failure = null;
        foreach (var peer in peers.OrderByDescending(peer => PlacementRank(block.Hash, peer.Node), StringComparer.Ordinal))
        {
            try
            {
                await SaveRemotePlacement(peer, transfer, block, bytes, network, token);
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
        await replication.WaitAsync(token);
        try
        {
            var areas = name is null ? Areas().OrderByDescending(area => area.Id == StorageMetadata.SystemArea).ToArray() : [Area(name)];
            var results = new List<StorageReplicaRun>();
            foreach (var area in areas)
            {
                var peers = ReadMetadata(meta => meta.Peers(area.Id));
                if (peers.Length == 0 && !repair) continue;
                var file = path is null ? (Guid?)null : FileEntry(ReadMetadata(meta => meta.Resolve(area.Id, StoragePath.Parse(path)))).Id;
                var candidates = ReadMetadata(meta => meta.ReplicaBatch(area.Id, file));
                var checkedBlocks = 0;
                var saved = 0;
                var unavailable = 0;
                var insufficient = 0;
                string? error = null;
                foreach (var item in candidates)
                {
                    var target = ReadMetadata(meta => meta.Policy(area, item.File)).Target;
                    byte[]? local;
                    var block = new StorageBlockId(area.Id, item.Extent.Hash);
                    try { local = blocks.Read(block, token); }
                    catch (Exception e) when (e is IOException or InvalidDataException) { local = null; }
                    var durable = local is null ? 0 : 1;
                    var holders = new List<string>();
                    foreach (var peer in peers)
                    {
                        if (durable >= target) break;
                        if (await network.HasBlock(peer, area.Id, item.Version, block.Hash, token))
                        { durable++; holders.Add(peer); }
                    }
                    if (durable == 0) unavailable++;
                    if (local is null && (repair || durable < target))
                    {
                        var placed = ReadMetadata(meta => meta.PlacementHolders(block));
                        var sources = holders.Concat(placed.Where(peers.Contains)).Distinct().ToArray();
                        if (sources.Length != 0)
                        {
                            try
                            {
                                var bytes = await network.FindBlock(sources, area.Id, item.Version, item.Extent, token, placed);
                                string? stable = null;
                                if (!repair && ReadMetadata(meta => meta.MayCache(block)))
                                    foreach (var source in holders)
                                        if (await network.HasBlock(source, area.Id, item.Version, block.Hash, token, stable: true))
                                        { stable = source; break; }
                                if (stable is not null) blocks.Put(area.Id, bytes, token, cache: (stable, item.Version));
                                else await PutWithReclaim(block.Domain, bytes, network, token);
                                saved++;
                                if (durable == 0) unavailable--;
                                durable++;
                            }
                            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { error = e.Message; }
                        }
                    }
                    if (durable < target) insufficient++;
                    checkedBlocks++;
                    if (file is null) Change(meta => { meta.ReplicaCursor(area.Id, item); return true; });
                }
                if (file is null && candidates.Length < 16) Change(meta => { meta.ReplicaCursor(area.Id, null); return true; });
                results.Add(new(area.Name, checkedBlocks, saved, unavailable, insufficient, error));
            }
            return results.ToArray();
        }
        finally { replication.Release(); }
    }

    internal void CanAcceptPlacement(string peer, Guid area) => ReadMetadata(meta =>
    {
        RequireSync(meta, peer, area);
        return true;
    });

    internal async Task<StorageReceipt> AcceptPlacement(string peer, Guid area, byte[] bytes, CancellationToken token, StorageNetwork network)
    {
        CanAcceptPlacement(peer, area);
        var receipt = await PutWithReclaim(area, bytes, network, token, stableOnly: true);
        Change(meta =>
        {
            RequireSync(meta, peer, area);
            meta.NotePlacement(peer, receipt.Block);
            return true;
        });
        return receipt;
    }

    internal bool HasStableBlock(string peer, Guid area, Guid version, string hash, CancellationToken token)
    {
        AuthorizeBlock(peer, area, version, hash);
        return blocks.HasStable(new(area, hash), token);
    }

    async Task<StorageReceipt> PutWithReclaim(Guid area, byte[] bytes, StorageNetwork? network, CancellationToken token,
        bool stableOnly = false, StorageBlockStore.FilePlacement? placement = null)
    {
        try { return blocks.Put(area, bytes, token, stableOnly, placement: placement); }
        catch (StorageCapacityException) when (network is not null)
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                foreach (var replica in CandidatesForReclaim())
                {
                    var block = replica.Block.Block;
                    if (!ReadMetadata(meta => meta.MayCache(block)) ||
                        !await network.HasBlock(replica.Source, block.Domain, replica.Version, block.Hash, budget.Token, stable: true)) continue;
                    if (!blocks.Evict(replica, index => new StorageMetadata(index).MayCache(block), budget.Token)) continue;
                    try { return blocks.Put(area, bytes, token, stableOnly, placement: placement); }
                    catch (StorageCapacityException) { }
                }
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            throw;
        }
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
        StorageNetwork? network, CancellationToken token, StorageBlockStore.FilePlacement placement)
    {
        var stored = 0;
        Exception? error = null;
        try { await PutWithReclaim(draft.Area, bytes, network, token, placement: placement); stored++; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { error = e; }
        if (stored >= minimum) return;
        if (network is not null)
        {
            foreach (var peer in peers.OrderByDescending(peer => PlacementRank(block.Hash, peer.Node), StringComparer.Ordinal))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    await SaveRemotePlacement(peer, draft.Id, block, bytes, network, token);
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
        CancellationToken token)
    {
        var proof = await network.PlaceBlock(peer.Node, block.Domain, transfer, block, bytes, token);
        Change(meta => { RequireSync(meta, peer.Node, block.Domain); meta.NotePlacement(proof); return true; });
    }

    static bool PlacementFailure(Exception error, CancellationToken token) => !token.IsCancellationRequested &&
        error is (IOException or UnauthorizedAccessException or CryptographicException or System.Security.Authentication.AuthenticationException or
            System.Net.Sockets.SocketException or OperationCanceledException or TimeoutException or System.Text.Json.JsonException);

    static string PlacementRank(string hash, string peer) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(hash + peer)));
}
