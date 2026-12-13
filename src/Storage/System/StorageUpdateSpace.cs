using Pnt.Core;
using Pnt.Update;

namespace Pnt.Storage;

internal sealed record StorageUpdateSpace(long Available, long Reclaimed);
internal sealed record StorageUpdateBlock(Guid Version, StoragePriority Priority, int Minimum);

internal sealed partial class StorageControl
{
    // The rollout coordinator authorizes the operation and grants it to one audited node at a time.
    // Only block placement changes here. All file manifests and versions retain their references.
    internal Task<StorageUpdateSpace> ReclaimUpdateSpace(string directory, long requiredFreeBytes, CancellationToken token,
        SignedCoordinatorRolloutCommand? authority = null) =>
        UseFilesAsync(files => files.ReclaimUpdateSpace(directory, requiredFreeBytes, clusterNetwork, authority, token), token);
}

internal sealed partial class StorageFileSystem
{
    readonly SemaphoreSlim updateReclamation = new(1);
    readonly Dictionary<string, int> updateReclaimOffsets = new(StringComparer.Ordinal);

    internal async Task<StorageUpdateSpace> ReclaimUpdateSpace(string directory, long requiredFreeBytes, StorageNetwork? network,
        SignedCoordinatorRolloutCommand? authority, CancellationToken token)
    {
        if (requiredFreeBytes <= 0) throw new ArgumentOutOfRangeException(nameof(requiredFreeBytes));
        if (!AuditReadOnly) throw new InvalidOperationException("Освобождение места для обновления требует аудита PNT Storage.");
        using var disk = StorageDisk.Open(Path.GetFullPath(directory));
        var free = disk.Space().Free;
        if (network is null || free >= requiredFreeBytes || !disk.SupportsBlocks) return new(free, 0);
        if (authority is null || !network.CanUseUpdateGrant(authority, node))
            throw new UnauthorizedAccessException("Нет действующего разрешения координатора освободить место.");

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(40));
        var reclaimed = 0L;
        var entered = false;
        try
        {
            await updateReclamation.WaitAsync(budget.Token);
            entered = true;
            var offset = updateReclaimOffsets.GetValueOrDefault(disk.Identity);
            var locations = blocks.ReclaimLocations(disk.Identity, offset);
            if (locations.Length == 0 && offset != 0)
            {
                offset = 0;
                locations = blocks.ReclaimLocations(disk.Identity);
            }
            updateReclaimOffsets[disk.Identity] = locations.Length == StorageIndex.ReclaimPage && offset <= int.MaxValue - locations.Length
                ? offset + locations.Length : 0;
            var peers = ReadMetadata(meta => meta.SyncTargets()).Where(peer => peer.Node != node).ToLookup(peer => peer.Area);
            var candidates = ReadMetadata(meta => locations.Select(location => (Location: location, Policy: meta.UpdateBlock(location.Block)))
                .Where(candidate => candidate.Policy is not null).Select(candidate => (candidate.Location, Policy: candidate.Policy!))
                .OrderBy(candidate => candidate.Policy.Priority).ThenBy(candidate => LastRead(candidate.Location.Block)).ToArray());
            var currentAreas = new Dictionary<Guid, bool>();
            var deferred = new List<(StorageBlockLocation Location, StorageUpdateBlock Policy, string[] Confirmed)>();
            var copyChecksUntil = Environment.TickCount64 + 10_000;
            foreach (var candidate in candidates.Where(candidate => candidate.Policy.Priority < StoragePriority.High))
            {
                budget.Token.ThrowIfCancellationRequested();
                if (!AuditReadOnly || disk.Space().Free >= requiredFreeBytes) break;
                var location = candidate.Location;
                var block = location.Block;
                var areaPeers = peers[block.Domain].ToArray();
                if (!await Current(block.Domain, areaPeers)) continue;

                var domains = NodePlacement.FailureDomains(nodePlacements());
                var localDomain = domains.GetValueOrDefault(node, node);
                var confirmed = new List<string>();
                foreach (var domain in areaPeers.GroupBy(peer => domains.GetValueOrDefault(peer.Node, peer.Node))
                    .Where(group => group.Key != localDomain))
                {
                    if (Environment.TickCount64 >= copyChecksUntil) break;
                    foreach (var peer in domain)
                    {
                        if (Environment.TickCount64 >= copyChecksUntil) break;
                        if (!await network.HasBlock(peer.Node, block.Domain, candidate.Policy.Version, block.Hash, budget.Token,
                            duringUpdate: true)) continue;
                        confirmed.Add(peer.Node);
                        break;
                    }
                    if (confirmed.Count >= candidate.Policy.Minimum) break;
                }
                if (confirmed.Count < candidate.Policy.Minimum)
                {
                    deferred.Add((location, candidate.Policy, confirmed.ToArray()));
                    continue;
                }

                Evict(location, candidate.Policy, confirmed);
            }

            var high = candidates.Where(candidate => candidate.Policy.Priority == StoragePriority.High)
                .Select(candidate => (candidate.Location, candidate.Policy, Confirmed: Array.Empty<string>()));
            foreach (var candidate in deferred.Concat(high))
            {
                budget.Token.ThrowIfCancellationRequested();
                if (!AuditReadOnly || disk.Space().Free >= requiredFreeBytes ||
                    !network.CanUseUpdateGrant(authority, node)) break;
                var block = candidate.Location.Block;
                if (ReadMetadata(meta => meta.UpdateBlock(block)) != candidate.Policy) continue;
                var areaPeers = peers[block.Domain].ToArray();
                if (candidate.Policy.Priority == StoragePriority.High && (!await Current(block.Domain, areaPeers) ||
                    !await network.CanRelocateOnlyHighCopy(areaPeers, block, candidate.Policy.Version, budget.Token))) continue;
                var domains = NodePlacement.FailureDomains(nodePlacements());
                string Domain(string peer) => domains.GetValueOrDefault(peer, peer);
                var confirmed = candidate.Confirmed.ToList();
                var occupied = confirmed.Select(Domain).Append(Domain(node)).ToHashSet(StringComparer.Ordinal);
                byte[] bytes;
                try { bytes = blocks.Read(block, budget.Token); }
                catch (IOException) { continue; }
                foreach (var peer in network.PreferOtherHosts(areaPeers, block.Hash))
                {
                    if (occupied.Contains(Domain(peer.Node))) continue;
                    try
                    {
                        var proof = await network.PlaceBlock(peer.Node, block.Domain, candidate.Policy.Version, block, bytes,
                            budget.Token, retained: true, updateGrant: authority,
                            freshUpdateCopy: candidate.Policy.Priority == StoragePriority.High);
                        Change(meta =>
                        {
                            if (!AuditReadOnly || !network.CanUseUpdateGrant(authority, node))
                                throw new IOException("Освобождение места для обновления PNT завершено.");
                            RequireSync(meta, peer.Node, block.Domain);
                            meta.NotePlacement(proof);
                            return true;
                        }, WriteAccess.Internal);
                        confirmed.Add(peer.Node);
                        occupied.Add(Domain(peer.Node));
                    }
                    catch (Exception error) when (PlacementFailure(error, budget.Token)) { continue; }
                    if (confirmed.Count == candidate.Policy.Minimum) break;
                }
                if (confirmed.Count >= candidate.Policy.Minimum) Evict(candidate.Location, candidate.Policy, confirmed);
            }

            async Task<bool> Current(Guid area, StorageSyncTarget[] areaPeers)
            {
                if (areaPeers.Length == 0) return false;
                if (currentAreas.TryGetValue(area, out var current)) return current;
                var frontier = ReadMetadata(meta => (meta.Streams(area), meta.PriorityStreams(area)));
                current = await network.CanReclaimUpdate(areaPeers, frontier.Item1, frontier.Item2, budget.Token);
                currentAreas.Add(area, current);
                return current;
            }

            void Evict(StorageBlockLocation location, StorageUpdateBlock policy, IReadOnlyList<string> confirmed)
            {
                var block = location.Block;
                var domains = NodePlacement.FailureDomains(nodePlacements());
                var localDomain = domains.GetValueOrDefault(node, node);
                if (confirmed.Select(peer => domains.GetValueOrDefault(peer, peer)).Where(domain => domain != localDomain)
                    .Distinct(StringComparer.Ordinal).Count() < policy.Minimum) return;
                var evicted = WithWriteAccess(WriteAccess.Internal, () => AuditReadOnly && disk.Space().Free < requiredFreeBytes &&
                    network.CanUseUpdateGrant(authority, node) &&
                    blocks.TryEvict(location, index =>
                    {
                        var meta = new StorageMetadata(index, members: generalMembers);
                        return meta.UpdateBlock(block) == policy &&
                            confirmed.All(peer => meta.SyncAllowed(peer, block.Domain));
                    }, budget.Token, requiredDisk: disk.Identity));
                if (evicted) reclaimed += location.Allocated;
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        finally { if (entered) updateReclamation.Release(); }
        return new(disk.Space().Free, reclaimed);
    }

    internal StorageReceipt AcceptUpdatePlacement(string peer, Guid area, Guid version, byte[] bytes,
        Func<bool> authorized, CancellationToken token, bool fresh = false) => WithWriteAccess(WriteAccess.Internal, () =>
    {
        if (!AuditReadOnly || !authorized()) throw new UnauthorizedAccessException("Нет действующего разрешения на перенос блока обновления.");
        var block = StorageBlockFile.Identify(area, bytes);
        var policy = ReadMetadata(meta =>
        {
            RequireSync(meta, peer, area);
            if (meta.UpdateBlock(block) is not { } confirmed || meta.ReferencedLength(area, version, block.Hash) != bytes.Length)
                throw new IOException("Блок или его приоритет не подтверждён метаданными PNT Storage.");
            return confirmed;
        });
        if (policy.Priority == StoragePriority.High && !fresh)
            throw new IOException("Перенос блока High требует новой отдельной копии.");
        var receipt = blocks.Put(area, bytes, token, stableOnly: true);
        if ((fresh && receipt.Reused) || !blocks.PinPlacement(block, receipt.Volume, token))
            throw new IOException("Том не смог закрепить перенесённый блок PNT Storage.");
        return Change(meta =>
        {
            RequireSync(meta, peer, area);
            meta.NotePlacement(peer, block);
            return receipt;
        }, WriteAccess.Internal);
    });
}

internal sealed partial class StorageMetadata
{
    internal StorageUpdateBlock? UpdateBlock(StorageBlockId block)
    {
        if (block.Domain == SystemArea || HasDraftReference(block)) return null;
        var priority = BlockPriority(block);
        if (priority == StoragePriority.System) return null;

        var references = Read("""
            SELECT e.id,min(v.id) FROM vfs_parts p JOIN vfs_versions v ON v.id=p.version
            JOIN vfs_entries e ON e.id=v.entry WHERE e.area=$area AND p.hash=$hash GROUP BY e.id ORDER BY e.id
            """, row => (File: Id(row, 0), Version: Id(row, 1)), ("$area", Id(block.Domain)), ("$hash", block.Hash));
        if (references.Count == 0) return null;
        var area = Areas().FirstOrDefault(value => value.Id == block.Domain);
        return area is null ? null : new(references[0].Version, priority, references.Max(entry => Policy(area, entry.File).Minimum));
    }
}
