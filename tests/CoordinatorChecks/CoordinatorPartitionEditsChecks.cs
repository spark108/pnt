using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static void CheckPartitionRelayEdits(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "partition-relay-leader.pfx"));
        using var owner = Certificate.Load(Path.Combine(directory, "partition-relay-owner.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "partition-relay-follower.pfx"));
        using var distant = Certificate.Load(Path.Combine(directory, "partition-relay-distant.pfx"));
        var leaderId = Certificate.Id(leader);
        var ownerId = Certificate.Id(owner);
        var followerId = Certificate.Id(follower);
        var distantId = Certificate.Id(distant);
        X509Certificate2[] identities = [leader, owner, follower, distant];
        using var global = Create(Path.Combine(directory, "partition-relay-leader.db"), leader, identities, ownerId, followerId);
        var ownerPath = Path.Combine(directory, "partition-relay-owner.db");
        using var local = Create(ownerPath, owner, identities, ownerId, followerId);
        using var replica = Create(Path.Combine(directory, "partition-relay-follower.db"), follower, identities, ownerId, followerId);
        var audit = CoordinatorState.Bootstrap(global, leader, Release);
        CoordinatorState.Activate(global);
        foreach (var store in new[] { local, replica })
        {
            CoordinatorState.Import(store, audit, leaderId);
            CoordinatorState.Activate(store);
        }
        var ready = CoordinatorState.Complete(global, leader, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(local, ready) && CoordinatorState.Accept(replica, ready), "Could not establish the original cluster authority");
        string[] segment = [ownerId, followerId];
        var unpublished = CoordinatorPartitionState.Observe(local, owner, segment)!;
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionEdits.AppendRelay(local, owner, unpublished.Observation.Id,
            ready.Configuration.Revision, Guid.NewGuid(), followerId, false), "A partition changed an unsigned legacy relay policy");

        var signed = CoordinatorState.SetRelay(global, leader, ready.Configuration.Revision, ownerId, true);
        var revision = signed.Configuration.Revision;
        Require(CoordinatorState.Accept(local, signed) && CoordinatorState.Accept(replica, signed), "Could not establish the signed relay baseline");
        var observed = CoordinatorPartitionState.Observe(local, owner, segment)!;
        var remote = CoordinatorPartitionState.Observe(replica, follower, segment)!;
        Require(observed.Observation.Candidate == ownerId && remote.Observation.Candidate == ownerId &&
            observed.Observation.Id != remote.Observation.Id, "A scoped issuer or independent follower observation was not established");
        var snapshot = observed.Observation.Id;
        var scope = CoordinatorPartitionEdits.ScopeDigest(observed);
        var id = Guid.NewGuid();
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionEdits.AppendRelay(replica, follower, remote.Observation.Id,
            revision, id, followerId, false), "An ordinary member could sign relay edits for the segment");
        Reject<ArgumentException>(() => CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, id, distantId, false),
            "The scoped coordinator changed a node beyond confirmed reachability");
        var first = CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, id, followerId, false, scope);
        var firstDigest = CoordinatorPartitionEdits.Digest(first);
        Require(first.Operations.Length == 1 && first.Operations[0].Operation.Previous == scope &&
            CoordinatorPartitionEdits.Digest(CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, id, followerId, false)) == firstDigest &&
            CoordinatorPartitionEdits.Verify(global, first) && CoordinatorPartitionEdits.AcceptReplica(replica, first),
            "The first local edit was not chained, verifiable, durable or idempotent");
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, id, followerId, true),
            "Reused operation ID changed its payload");

        var second = CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, Guid.NewGuid(), ownerId, false, scope);
        var forged = second with
        {
            Operations = [second.Operations[0], second.Operations[1] with
                { Operation = second.Operations[1].Operation with { Previous = scope } }]
        };
        Require(!CoordinatorPartitionEdits.Verify(global, forged) && !CoordinatorPartitionEdits.Verify(global, second with { Operations = [second.Operations[1]] }) &&
            CoordinatorPartitionEdits.AcceptReplica(replica, second) && CoordinatorPartitionEdits.AcceptReplica(replica, first) &&
            CoordinatorPartitionEdits.Active(replica)?.Operations.Length == 2 &&
            CoordinatorState.Load(local)?.Configuration.Revision == revision && CoordinatorState.Load(replica)?.Configuration.Revision == revision,
            "The replica accepted a forged chain, replayed an older head or changed global authority");

        var narrowed = CoordinatorPartitionState.Observe(local, owner, [ownerId])!;
        Require(narrowed.Observation.Id == snapshot, "The fixture did not retain its original snapshot across reachability changes");
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision,
            Guid.NewGuid(), ownerId, true, scope), "A stale reachability confirmation appended an edit after the scope changed");
        var third = CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, Guid.NewGuid(), ownerId, true,
            CoordinatorPartitionEdits.ScopeDigest(narrowed));
        Require(third.Operations.Single().Operation.Sequence == 3 && !CoordinatorPartitionEdits.AcceptReplica(replica, third),
            "A different reachable scope reused a sequence or was published to a non-participant");

        var lease = new LocalCoordinatorRollout(Guid.NewGuid(), 1, revision, Release, "linux-x64-debian13", new string('e', 64),
            Release, CoordinatorRolloutRuntime.AuditUpdate, true, true);
        local.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(lease, App.Json));
        Reject<UnauthorizedAccessException>(() => CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, Guid.NewGuid(), ownerId, false),
            "A scope changed relay settings during the node's update audit");
        local.WriteCoordinatorRolloutNode("coordinator:local-rollout", "null");
        CoordinatorPartitionState.Observe(local, owner, segment);
        var revisited = CoordinatorPartitionEdits.AppendRelay(local, owner, snapshot, revision, Guid.NewGuid(), followerId, true, scope);
        using (var reopened = new Store(ownerPath))
            Require(revisited.Operations[^1].Operation.Sequence == 4 && CoordinatorPartitionEdits.Pending(reopened).Length == 2 &&
                CoordinatorPartitionEdits.Active(reopened)?.Operations.Length == 3,
                "Revisiting an existing scope lost previous entries or reused their order after reopening SQLite");

        Require(CoordinatorPartitionEdits.PendingBundle(local) is null, "An active journal was exported before its partition was sealed");
        CoordinatorPartitionState.Observe(local, owner, [leaderId, ownerId]);
        var bundle = CoordinatorPartitionEdits.PendingBundle(local)!;
        var transmitted = JsonSerializer.Deserialize<CoordinatorPartitionRelayBundle>(JsonSerializer.Serialize(bundle, App.Json), App.Json)!;
        var missing = transmitted with { Scopes = [transmitted.Scopes[0]] };
        Require(CoordinatorPartitionEdits.Active(local) is null && CoordinatorPartitionEdits.VerifyBundle(global, transmitted) &&
            CoordinatorPartitionEdits.BundleDigest(bundle) == CoordinatorPartitionEdits.BundleDigest(transmitted) &&
            CoordinatorPartitionEdits.Journals(transmitted).SelectMany(journal => journal.Operations).Max(entry => entry.Operation.Sequence) == 4 &&
            !CoordinatorPartitionEdits.VerifyBundle(global, missing) && !CoordinatorPartitionEdits.AcknowledgeBundle(local, missing) &&
            CoordinatorPartitionEdits.Pending(local).Length == 2,
            "A compact snapshot dropped a scope or allowed partial acknowledgement instead of protecting the full sequence");

        using var admin = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pinned = CoordinatorState.PinAdministratorKey(global, leader, revision, Convert.ToBase64String(admin.ExportSubjectPublicKeyInfo()));
        var revoked = CoordinatorRevocation.Sign(new(pinned.Configuration.Cluster, Guid.NewGuid(), ownerId, Certificate.Fingerprint(owner)), admin);
        Require(CoordinatorRevocations.Apply(global, [revoked]).Length == 1 && !CoordinatorPartitionEdits.Verify(global, revisited) &&
            !CoordinatorPartitionEdits.VerifyBundle(global, transmitted) && CoordinatorPartitionEdits.Pending(local).Length == 2,
            "The senior authority still trusted the revoked candidate's old pending relay journal");
        Require(CoordinatorPartitionEdits.AcknowledgeBundle(local, transmitted) && CoordinatorPartitionEdits.Pending(local).Length == 0 &&
            !CoordinatorPartitionEdits.AcknowledgeBundle(local, transmitted), "Acknowledgement did not durably retire the whole sealed snapshot");
        Console.WriteLine("PASS: scoped relay journal, reachability CAS, signed replay fencing, durable ordering and atomic sealed acknowledgement");
    }
}
