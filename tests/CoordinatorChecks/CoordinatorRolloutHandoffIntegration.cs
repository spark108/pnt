using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static async Task CheckActiveRolloutHandoff(string directory)
    {
        using var first = Certificate.Load(Path.Combine(directory, "rollout-handoff-first.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "rollout-handoff-successor.pfx"));
        var oldId = Certificate.Id(first);
        var newId = Certificate.Id(successor);
        const string target = "linux-x64-debian13";
        var digest = new string('d', 64);
        var release = new string('e', 40);
        using var owner = Create(Path.Combine(directory, "rollout-handoff-first.db"), first, [first, successor]);
        var receiverPath = Path.Combine(directory, "rollout-handoff-successor.db");
        using var receiver = Create(receiverPath, successor, [first, successor]);
        var audit = CoordinatorState.Bootstrap(owner, first, Release);
        CoordinatorState.Activate(owner);
        CoordinatorState.Import(receiver, audit, oldId);
        CoordinatorState.Activate(receiver);
        var ready = CoordinatorState.Complete(owner, first, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(receiver, ready), "Successor did not establish the immutable baseline");
        var revision = ready.Configuration.Revision;
        var canceledOperation = CoordinatorUpdateState.Accept(owner, oldId, revision, Guid.NewGuid(), oldId);
        CoordinatorRolloutState.PinRelease(owner, oldId, revision, canceledOperation.Id, release);
        var canceledPlan = CoordinatorRolloutState.Begin(owner, oldId, revision, canceledOperation.Id, release,
            [new(oldId, target, digest), new(newId, target, digest)]);
        foreach (var node in canceledPlan.Members.Select(member => member.Node))
        {
            var staged = CoordinatorRolloutState.MarkPrepared(canceledPlan, node, true, true);
            Require(CoordinatorRolloutState.Save(owner, oldId, canceledPlan, staged), "Failed to stage the cancellable handoff");
            canceledPlan = staged;
        }
        CoordinatorRolloutHandoffState.Request(owner, first, revision, newId);
        Require(CoordinatorUpdateState.Abort(owner, oldId, revision, canceledOperation.Id) &&
            CoordinatorRolloutHandoffState.Pending(owner) is null && CoordinatorRolloutState.FinishAbort(owner, oldId, canceledPlan),
            "An uncommitted handoff prevented cancellation before the first installation");
        var operation = CoordinatorUpdateState.Accept(owner, oldId, revision, Guid.NewGuid(), oldId);
        CoordinatorRolloutState.PinRelease(owner, oldId, revision, operation.Id, release);
        var plan = CoordinatorRolloutState.Begin(owner, oldId, revision, operation.Id, release,
            [new(oldId, target, digest), new(newId, target, digest)]);
        void Save(CoordinatorRolloutPlan next)
        {
            Require(CoordinatorRolloutState.Save(owner, oldId, plan, next), "Incumbent could not record the expected plan transition");
            plan = next;
        }
        Save(CoordinatorRolloutState.MarkPrepared(plan, oldId, true, true));
        Save(CoordinatorRolloutState.MarkPrepared(plan, newId, true, true));
        Save(CoordinatorRolloutState.GrantNext(plan, oldId));
        var attempt = plan.Members.Single(member => member.Status == CoordinatorRolloutState.Running);
        var intent = CoordinatorRolloutHandoffState.Request(owner, first, revision, newId);
        Require(intent == CoordinatorRolloutHandoffState.Request(owner, first, revision, newId) &&
            CoordinatorRolloutHandoffState.Checkpoint(owner, first, intent) is null,
            "Running or reissued handoff escaped the wait for its current grant");
        Save(CoordinatorRolloutState.RecordFailure(plan, attempt.Node, attempt.Grant!.Value, "Recovered fixture"));
        Require(!CoordinatorRolloutState.Save(owner, oldId, plan, CoordinatorRolloutState.GrantNext(plan, oldId)),
            "Old coordinator issued a grant after a durable handoff request");
        var lease = new LocalCoordinatorRollout(operation.Id, operation.Created, revision, release, target, digest, Release,
            CoordinatorRolloutRuntime.AuditUpdate, true, true);
        receiver.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(lease, App.Json));
        var migrating = new CoordinatorMigration(receiver, successor);
        migrating.Start();
        var service = new Service(receiver, successor, 0) { Migration = migrating, Topology = new(receiver, successor) };
        try
        {
            var legacySnapshot = CoordinatorRolloutHandoffState.Checkpoint(owner, first, intent)!;
            var snapshot = CoordinatorRolloutHandoffState.Checkpoint(owner, first, intent, includeHistory: true)!;
            Require(legacySnapshot.Checkpoint.History is null &&
                snapshot.Checkpoint.History?.LastPrepared is { } prior && prior.Operation == operation.Id && prior.Release == release,
                "Handoff history was omitted for the capable successor or sent to a legacy successor");
            var hash = CoordinatorRolloutHandoffState.Digest(snapshot);
            Message Wire<T>(string type, T body) => new(type, Id: oldId, Target: newId,
                Secret: Guid.NewGuid().ToString("N"), StoreData: JsonSerializer.SerializeToElement(body, App.Json));
            var tampered = snapshot with { Checkpoint = snapshot.Checkpoint with { History = null } };
            var forgedHistory = await ProbeThroughLoopback(service, first, successor, Wire(CoordinatorTopology.RolloutStageRequest, tampered));
            Require(forgedHistory.Error is not null, "The successor accepted a checkpoint with tampered update history");
            var stage = Wire(CoordinatorTopology.RolloutStageRequest, snapshot);
            var reply = await ProbeThroughLoopback(service, first, successor, stage);
            var staged = reply.StoreData?.Deserialize<SignedCoordinatorRolloutHandoffReceipt>(App.Json);
            Require(reply.Error is null && staged?.Receipt.CheckpointDigest == hash && staged.Receipt.Challenge == stage.Secret &&
                !migrating.SystemWrites && CoordinatorRolloutState.Load(receiver) is null,
                "Staging failed to persist the exact checkpoint or activated the successor prematurely");
            Reject<UnauthorizedAccessException>(() => CoordinatorRolloutHandoffState.Commit(owner, first, snapshot,
                staged! with { Signature = new byte[staged!.Signature.Length] }), "The incumbent accepted a forged staging receipt");
            var committed = CoordinatorRolloutHandoffState.Commit(owner, first, snapshot, staged!);
            Require(CoordinatorState.Load(owner)?.Configuration.Coordinator == newId &&
                CoordinatorRolloutHandoffState.PendingActivation(owner) is not null && CoordinatorRolloutState.Load(owner) is null &&
                !CoordinatorState.Accept(receiver, committed.Authority), "Commit did not fence the incumbent or naked gossip activated the successor");

            var notice = new CoordinatorRolloutCommitNotice(committed.Authority, hash);
            var invalid = await ProbeThroughLoopback(service, first, successor,
                Wire(CoordinatorTopology.RolloutActivateRequest, notice with { CheckpointDigest = new string('0', 64) }));
            Require(invalid.Error is not null && !migrating.SystemWrites, "The successor accepted a mismatched checkpoint");
            receiver.WriteCoordinatorMetadata((_, write) =>
            {
                write("coordinator:rollout-handoff-stage:" + intent.ProposedAuthority.ToString("N"), null);
                return true;
            });
            var missing = await ProbeThroughLoopback(service, first, successor, Wire(CoordinatorTopology.RolloutActivateRequest, notice));
            Require(missing.Name == "stage-required" && !migrating.SystemWrites, "Lost staging did not ask for recovery of the exact committed checkpoint");
            var restored = await ProbeThroughLoopback(service, first, successor,
                Wire(CoordinatorTopology.RolloutStageRequest, CoordinatorRolloutHandoffState.PendingActivation(owner)!.Checkpoint));
            Require(restored.Error is null && !migrating.SystemWrites, "The source outbox could not restore a lost checkpoint");
            var accepted = await ProbeThroughLoopback(service, first, successor, Wire(CoordinatorTopology.RolloutActivateRequest, notice));
            var active = CoordinatorRolloutState.Load(receiver)!;
            Require(accepted.Error is null && migrating.SystemWrites && active.Id == operation.Id && active.Release == release &&
                active.Revision == revision && active.EffectiveAuthorityRevision == intent.ProposedAuthority &&
                active.Members.SequenceEqual(plan.Members) && CoordinatorRolloutState.PinnedRelease(receiver, operation.Id) == release &&
                CoordinatorUpdateState.Load(receiver)?.Created == operation.Created &&
                CoordinatorRolloutRuntime.History(receiver).LastPrepared == snapshot.Checkpoint.History?.LastPrepared &&
                CoordinatorRolloutRuntime.IsPreparedForHandoff(receiver, active, newId),
                "The successor did not inherit the exact rollout, package pin, prior attempts and audit lease");
            var next = CoordinatorRolloutState.GrantNext(active, newId);
            Require(next.Members.Single(member => member.Status == CoordinatorRolloutState.Running).Node == oldId &&
                CoordinatorRolloutState.Save(receiver, newId, active, next), "The former coordinator did not become the next eligible worker");
            var repeat = await ProbeThroughLoopback(service, first, successor, Wire(CoordinatorTopology.RolloutActivateRequest, notice));
            using var reopened = new Store(receiverPath);
            Require(repeat.Error is null && CoordinatorRolloutState.Load(reopened)?.Version == next.Version &&
                CoordinatorRolloutHandoffState.Acknowledge(owner, intent.ProposedAuthority) &&
                CoordinatorRolloutHandoffState.PendingActivation(owner) is null,
                "A lost activation response replay overwrote progress or failed to retire the outbox");
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(newId);
        }
        Console.WriteLine("PASS: active rollout handoff preserves the audit lease and fences the former coordinator over TLS");
    }
}
