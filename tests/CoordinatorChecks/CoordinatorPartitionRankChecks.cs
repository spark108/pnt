using System.Security.Cryptography.X509Certificates;

namespace Pnt;

static partial class CoordinatorChecks
{
    static void CheckPartitionRankReconciliation(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "partition-rank-leader.pfx"));
        using var owner = Certificate.Load(Path.Combine(directory, "partition-rank-owner.pfx"));
        using var first = Certificate.Load(Path.Combine(directory, "partition-rank-first.pfx"));
        using var parent = Certificate.Load(Path.Combine(directory, "partition-rank-parent.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "partition-rank-child.pfx"));
        using var distant = Certificate.Load(Path.Combine(directory, "partition-rank-distant.pfx"));
        using var last = Certificate.Load(Path.Combine(directory, "partition-rank-last.pfx"));
        var leaderId = Certificate.Id(leader);
        var ownerId = Certificate.Id(owner);
        var firstId = Certificate.Id(first);
        var parentId = Certificate.Id(parent);
        var childId = Certificate.Id(child);
        var distantId = Certificate.Id(distant);
        var lastId = Certificate.Id(last);
        X509Certificate2[] nodes = [leader, owner, first, parent, child, distant, last];
        Store Open(string name, X509Certificate2 identity) => Create(Path.Combine(directory, "partition-rank-" + name + ".db"), identity, nodes, parentId, childId);
        using var global = Open("leader", leader);
        using var local = Open("owner", owner);
        using var replica = Open("parent", parent);
        using var lower = Open("distant", distant);

        var generated = CoordinatorState.Bootstrap(global, leader, Release);
        string[] layout = [leaderId, ownerId, firstId, parentId, childId, distantId, lastId];
        var members = generated.Configuration.Members.ToDictionary(member => member.Node);
        var audit = Sign(generated.Configuration with
        {
            Members = layout.Select((node, index) => members[node] with { Priority = 1000 - index }).ToArray()
        }, leader);
        Require(CoordinatorState.RollbackUnstarted(global, Release), "Could not establish a dense common priority table");
        foreach (var node in new[] { global, local, replica, lower })
        {
            CoordinatorState.Import(node, audit, leaderId);
            CoordinatorState.Activate(node);
        }
        var common = CoordinatorState.Complete(global, leader, audit.Configuration.Revision);
        foreach (var node in new[] { local, replica, lower }) Require(CoordinatorState.Accept(node, common), "Member lost the common priority baseline");
        var revision = common.Configuration.Revision;
        string[] reachable = [ownerId, firstId, parentId, childId, lastId];
        var proof = CoordinatorPartitionState.Observe(local, owner, reachable)!;
        var replicaProof = CoordinatorPartitionState.Observe(replica, parent, reachable)!;
        var scope = CoordinatorPartitionEdits.ScopeDigest(proof);
        var snapshot = proof.Observation.Id;
        var request = Guid.NewGuid();
        var move = new CoordinatorPriorityMove(firstId, parentId, childId);
        Reject<ArgumentException>(() => CoordinatorPartitionRankState.Append(local, owner, snapshot, revision, request, scope,
            new(parentId, childId, lastId)), "A partition moved a parent below its descendant");
        Reject<ArgumentException>(() => CoordinatorPartitionRankState.Append(local, owner, snapshot, revision, request, scope,
            new(firstId, distantId, childId)), "A partition used an anchor that was not reachable");
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionRankState.Append(replica, parent, replicaProof.Observation.Id,
            revision, request, CoordinatorPartitionEdits.ScopeDigest(replicaProof), move), "An ordinary member signed scoped priority changes");
        var firstBundle = CoordinatorPartitionRankState.Append(local, owner, snapshot, revision, request, scope, move);
        Require(CoordinatorPartitionRankState.AcceptReplica(replica, firstBundle) && CoordinatorPartitionRankState.Verify(global, firstBundle) &&
            CoordinatorPartitionRankState.Digest(CoordinatorPartitionRankState.Append(local, owner, snapshot, revision, request, scope, move)) ==
                CoordinatorPartitionRankState.Digest(firstBundle) && CoordinatorPartitionRankState.Pending(local) is null,
            "A signed local priority change did not synchronize or was available for merge while still active");
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionRankState.Append(local, owner, snapshot, revision, request, scope,
            new(ownerId, parentId, firstId)), "A previously accepted operation ID was reused for another priority move");

        var narrower = CoordinatorPartitionState.Observe(local, owner, [ownerId, firstId, parentId, childId])!;
        Require(narrower.Observation.Id == snapshot, "The changed reachability did not preserve the common snapshot");
        var moveOwner = new CoordinatorPriorityMove(ownerId, parentId, firstId);
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionRankState.Append(local, owner, snapshot, revision,
            Guid.NewGuid(), scope, moveOwner), "A stale scoped challenge survived an updated reachability view");
        var full = CoordinatorPartitionRankState.Append(local, owner, snapshot, revision, Guid.NewGuid(),
            CoordinatorPartitionEdits.ScopeDigest(narrower), moveOwner);
        Require(full.Scopes.Length == 2 && CoordinatorPartitionRankState.Operations(full).Select(entry => entry.Sequence).SequenceEqual([1L, 2L]) &&
            CoordinatorPartitionRankState.AcceptReplica(replica, full) && CoordinatorPartitionRankState.AcceptReplica(replica, firstBundle) &&
            CoordinatorPartitionRankState.Project(replica) is { } projection &&
            projection.Select(member => member.Node).SequenceEqual([leaderId, parentId, ownerId, firstId, childId, distantId, lastId]) &&
            projection.Single(member => member.Node == distantId).Priority == common.Configuration.Members.Single(member => member.Node == distantId).Priority &&
            CoordinatorPartitionState.Load(local)?.Observation.Candidate == ownerId &&
            CoordinatorState.Load(replica)?.Configuration.Revision == revision,
            "Replaying an older bundle rolled back a rank, changed an unreachable slot, or displaced the elected coordinator");
        var reordered = full with { Scopes = [.. full.Scopes.Reverse()] };
        Require(!CoordinatorPartitionRankState.Verify(global, reordered) && !CoordinatorPartitionRankState.Acknowledge(local, full),
            "A valid signed scope was accepted with a different aggregate ordering or retired during an active partition");

        CoordinatorPartitionState.Observe(local, owner, [leaderId, ownerId]);
        var sealedSnapshot = CoordinatorPartitionRankState.Pending(local)!;
        Require(!CoordinatorPartitionRankState.Acknowledge(local, firstBundle), "A partial bundle retired the outstanding scoped priority history");
        var seniorEdit = CoordinatorState.Place(global, leader, revision, distantId, parentId, childId);
        var seniorPriority = seniorEdit.Configuration.Members.Single(member => member.Node == distantId).Priority;
        var settled = CoordinatorState.MergePartitionRank(global, leader, seniorEdit.Configuration.Revision, sealedSnapshot);
        var latest = CoordinatorState.Load(global)!.Configuration;
        Require(settled.Entries.Length == 2 && settled.Entries.All(entry => entry.Status == "applied") &&
            latest.Members.Select(member => member.Node).SequenceEqual([leaderId, parentId, ownerId, firstId, distantId, childId, lastId]) &&
            latest.Members.Select(member => member.Priority).Distinct().Count() == nodes.Length &&
            latest.Members.Single(member => member.Node == distantId).Priority == seniorPriority && latest.Coordinator == leaderId &&
            CoordinatorState.MergePartitionRank(global, leader, latest.Revision, sealedSnapshot).Revision == settled.Revision &&
            CoordinatorPartitionRankState.Acknowledge(local, sealedSnapshot),
            "The atomic merger did not preserve the senior placement, subordinate order, uniqueness, role or idempotence");

        var again = CoordinatorPartitionState.Observe(local, owner, reachable)!;
        var conflict = CoordinatorPartitionRankState.Append(local, owner, again.Observation.Id, revision, Guid.NewGuid(),
            CoordinatorPartitionEdits.ScopeDigest(again), move);
        CoordinatorPartitionState.Observe(local, owner, [leaderId, ownerId]);
        var handed = CoordinatorState.Transfer(global, leader, latest.Revision, distantId);
        Require(CoordinatorState.Accept(lower, handed), "The fixture could not establish the formally transferred global role");
        var disagreed = CoordinatorState.MergePartitionRank(lower, distant, handed.Configuration.Revision, conflict);
        Require(disagreed.Entries.Single().Status == "seniority-conflict" && CoordinatorState.Load(lower)?.Configuration.Revision == handed.Configuration.Revision,
            "A locally different priority or formally transferred role bypassed seniority from the last common snapshot");
        Console.WriteLine("PASS: signed partition priority moves, common seniority, collision-safe order, hierarchy, stale replay and atomic reconciliation");
    }
}
