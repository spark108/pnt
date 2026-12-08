using System.Security.Cryptography;
using System.Text;

namespace Pnt;

internal record StorageReplicaItem(Guid Version, StorageExtent Extent, Guid File);
internal record StorageReplicaRun(string Area, int Checked, int Saved, int Unavailable, int Insufficient, string? Error);

internal sealed partial class StorageFileSystem
{
    readonly SemaphoreSlim replication = new(1);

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
                                blocks.Put(area.Id, bytes, token);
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

    internal StorageReceipt AcceptPlacement(string peer, Guid area, byte[] bytes, CancellationToken token)
    {
        CanAcceptPlacement(peer, area);
        var receipt = blocks.Put(area, bytes, token);
        Change(meta =>
        {
            RequireSync(meta, peer, area);
            meta.NotePlacement(peer, receipt.Block);
            return true;
        });
        return receipt;
    }

    internal byte[] OpenPlacedBlock(string peer, Guid area, string hash, CancellationToken token)
    {
        var block = new StorageBlockId(area, hash);
        if (!StorageBlockFile.Valid(block)) throw new ArgumentException("Недопустимый идентификатор блока Storage.");
        ReadMetadata(meta =>
        {
            RequireSync(meta, peer, area);
            if (!meta.OwnsPlacement(peer, block)) throw new FileNotFoundException("Узел не размещал этот блок Storage.");
            return true;
        });
        return blocks.Read(block, token);
    }

    async Task Place(StorageDraft draft, StorageBlockId block, byte[] bytes, StorageSyncTarget[] peers, int minimum,
        StorageNetwork? network, CancellationToken token)
    {
        var stored = 0;
        Exception? error = null;
        try { blocks.Put(draft.Area, bytes, token); stored++; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { error = e; }
        if (stored >= minimum) return;
        if (network is not null)
        {
            foreach (var peer in peers.OrderByDescending(peer => PlacementRank(block.Hash, peer.Node), StringComparer.Ordinal))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    var proof = await network.PlaceBlock(peer.Node, draft.Area, draft.Id, block, bytes, token);
                    Change(meta => { RequireSync(meta, peer.Node, draft.Area); meta.NotePlacement(proof); return true; });
                }
                catch (Exception e) when (!token.IsCancellationRequested && e is (IOException or UnauthorizedAccessException or
                    CryptographicException or System.Security.Authentication.AuthenticationException or System.Net.Sockets.SocketException or
                    OperationCanceledException or TimeoutException or System.Text.Json.JsonException))
                { error = e; continue; }
                if (++stored >= minimum) return;
            }
        }
        throw new IOException(error?.Message ?? "Недостаточно доступных независимых копий блока Storage.", error);
    }

    static string PlacementRank(string hash, string peer) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(hash + peer)));
}
