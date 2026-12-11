using System.Text.Json;

namespace Pnt;

internal static partial class CoordinatorChecks
{
    static async Task CheckPartitionRelayRejoin(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "relay-rejoin-leader.pfx"));
        using var branch = Certificate.Load(Path.Combine(directory, "relay-rejoin-branch.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "relay-rejoin-follower.pfx"));
        var leaderId = Certificate.Id(leader);
        var branchId = Certificate.Id(branch);
        var followerId = Certificate.Id(follower);
        using var current = Create(Path.Combine(directory, "relay-rejoin-leader.db"), leader, [leader, branch, follower]);
        using var local = Create(Path.Combine(directory, "relay-rejoin-branch.db"), branch, [leader, branch, follower]);
        var audit = CoordinatorState.Bootstrap(current, leader, Release);
        CoordinatorState.Activate(current);
        CoordinatorState.Import(local, audit, leaderId);
        CoordinatorState.Activate(local);
        var ready = CoordinatorState.Complete(current, leader, audit.Configuration.Revision);
        var ranks = ready.Configuration.Members.OrderByDescending(member => member.Priority).ToArray();
        if (ranks[1].Node != branchId)
        {
            // Build the branch so the test writer is the highest available member in its signed view.
            branchId = ranks[1].Node;
            followerId = ranks[2].Node;
        }
        var branchIdentity = branchId == Certificate.Id(branch) ? branch : follower;
        using var otherLocal = branchIdentity == branch ? null :
            Create(Path.Combine(directory, "relay-rejoin-follower.db"), follower, [leader, branch, follower]);
        var separated = otherLocal ?? local;
        if (otherLocal is not null)
        {
            CoordinatorState.Import(separated, audit, leaderId);
            CoordinatorState.Activate(separated);
        }
        var baseline = CoordinatorState.SetRelay(current, leader, ready.Configuration.Revision, leaderId, true);
        Require(CoordinatorState.Accept(separated, baseline), "Separated node did not accept the signed relay baseline");
        var solo = CoordinatorPartitionState.Observe(separated, branchIdentity, [branchId])!;
        CoordinatorPartitionEdits.AppendRelay(separated, branchIdentity, solo.Observation.Id,
            baseline.Configuration.Revision, Guid.NewGuid(), branchId, true);
        var proof = CoordinatorPartitionState.Observe(separated, branchIdentity, [branchId, followerId])!;
        CoordinatorPartitionEdits.AppendRelay(separated, branchIdentity, proof.Observation.Id,
            baseline.Configuration.Revision, Guid.NewGuid(), branchId, false);
        CoordinatorPartitionEdits.AppendRelay(separated, branchIdentity, proof.Observation.Id,
            baseline.Configuration.Revision, Guid.NewGuid(), followerId, false);
        Require(separated.Resolve(branchId)?.RelayEnabled == false && separated.Self()?.RelayEnabled == false &&
            separated.Nodes().Single(node => node.Id == followerId).RelayEnabled == false && current.Resolve(branchId)?.RelayEnabled == true,
            "Scoped relay settings leaked out of the isolated view or were not used by the Store");

        var connected = CoordinatorState.SetRelay(current, leader, baseline.Configuration.Revision, followerId, false);
        connected = CoordinatorState.SetRelay(current, leader, connected.Configuration.Revision, followerId, true);
        var migration = new CoordinatorMigration(current, leader);
        migration.Start();
        var service = new Service(current, leader, 0) { Migration = migration, Topology = new(current, leader) };
        try
        {
            var presenceRequest = new Message(CoordinatorTopology.PresenceRequest, Id: branchId, Target: leaderId,
                Secret: Guid.NewGuid().ToString("N"), Name: baseline.Configuration.Revision.ToString("N"));
            var newer = await ProbeThroughLoopback(service, branchIdentity, leader, presenceRequest);
            Require(newer.Error is null && newer.Coordinator?.Configuration.Revision == connected.Configuration.Revision,
                "A live coordinator with newer signed history was treated as unavailable");

            CoordinatorPartitionState.Observe(separated, branchIdentity, [branchId, leaderId]);
            Require(CoordinatorPartitionEdits.Active(separated) is null && separated.Resolve(branchId)?.RelayEnabled == true,
                "Temporary relay setting survived reconnection");
            var bundle = CoordinatorPartitionEdits.PendingBundle(separated)!;
            Message Report(CoordinatorConfiguration state, SignedCoordinatorPartitionRelayReport? report = null) => new(
                CoordinatorTopology.PartitionRelayReport, Id: branchId, Target: leaderId, Name: state.Revision.ToString("N"),
                StoreData: JsonSerializer.SerializeToElement(report ?? CoordinatorTopology.SignPartitionRelayReport(bundle, state, branchIdentity), App.Json));
            var signed = CoordinatorTopology.SignPartitionRelayReport(bundle, connected.Configuration, branchIdentity);
            Require(bundle.Scopes.Length == 2, "The rejoin report dropped an earlier reachability scope");
            var forgedScopes = bundle.Scopes.ToArray();
            var scope = forgedScopes[0];
            forgedScopes[0] = scope with { Operations = [scope.Operations[0] with { Signature = new byte[64] }, .. scope.Operations.Skip(1)] };
            var forgedBundle = bundle with { Scopes = forgedScopes };
            var forged = await ProbeThroughLoopback(service, branchIdentity, leader,
                Report(connected.Configuration, signed with { Bundle = forgedBundle }));
            Require(forged.Error is not null && migration.Current?.Configuration.Revision == connected.Configuration.Revision,
                "The coordinator accepted a forged partition relay journal");
            var applied = await ProbeThroughLoopback(service, branchIdentity, leader, Report(connected.Configuration));
            var result = applied.StoreData?.Deserialize<SignedCoordinatorPartitionRelayReceipt>(App.Json)?.Receipt.Result;
            Require(applied.Error is null && result is not null && result.Entries.Single(entry => entry.Node == branchId).Status == "applied" &&
                result.Entries.Single(entry => entry.Node == followerId).Status == "policy-conflict" &&
                current.Resolve(branchId)?.RelayEnabled == false && current.Resolve(followerId)?.RelayEnabled == true,
                "Reconnection did not preserve the leader's edited value or merge a compatible relay setting");

            var after = migration.Current!;
            var replay = await ProbeThroughLoopback(service, branchIdentity, leader, Report(after.Configuration));
            var saved = replay.StoreData?.Deserialize<SignedCoordinatorPartitionRelayReceipt>(App.Json)?.Receipt.Result;
            Require(replay.Error is null && saved?.Digest == result!.Digest && saved?.Revision == result.Revision &&
                migration.Current?.Configuration.Revision == after.Configuration.Revision &&
                CoordinatorPartitionEdits.AcknowledgeBundle(separated, bundle) && CoordinatorState.Accept(separated, after) &&
                separated.Resolve(branchId)?.RelayEnabled == false, "Replayed report did not return the same durable result");
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(leaderId);
            MultiplexPool.CloseLocal(branchId);
        }
        Console.WriteLine("PASS: scoped relay view, signed rejoin over TLS, policy conflicts and replay-safe reconciliation");
    }
}
