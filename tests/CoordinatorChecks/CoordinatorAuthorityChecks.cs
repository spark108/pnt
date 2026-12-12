using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static void CheckAuthority(string directory)
    {
        using var first = Certificate.Load(Path.Combine(directory, "authority-first.pfx"));
        using var second = Certificate.Load(Path.Combine(directory, "authority-second.pfx"));
        using var third = Certificate.Load(Path.Combine(directory, "authority-third.pfx"));
        using var last = Certificate.Load(Path.Combine(directory, "authority-last.pfx"));
        var firstId = Certificate.Id(first);
        var secondId = Certificate.Id(second);
        var thirdId = Certificate.Id(third);
        var lastId = Certificate.Id(last);
        X509Certificate2[] peers = [first, second, third, last];
        using var leader = Create(Path.Combine(directory, "authority-first.db"), first, peers, firstId, lastId);
        using var successor = Create(Path.Combine(directory, "authority-second.db"), second, peers, firstId, lastId);
        using var future = Create(Path.Combine(directory, "authority-third.db"), third, peers, firstId, lastId);
        using var catchup = Create(Path.Combine(directory, "authority-last.db"), last, peers, firstId, lastId);
        var audit = CoordinatorState.Bootstrap(leader, first, Release);
        CoordinatorState.Activate(leader);
        foreach (var member in new[] { successor, future, catchup })
        {
            CoordinatorState.Import(member, audit, firstId);
            CoordinatorState.Activate(member);
        }
        var ready = CoordinatorState.Complete(leader, first, audit.Configuration.Revision);
        Require(!JsonSerializer.Serialize(ready, App.Json).Contains("\"authority\"", StringComparison.Ordinal),
            "Cold signatures and assignment serialization unexpectedly changed");
        Require(CoordinatorState.Accept(successor, ready) && CoordinatorState.Accept(future, ready), "Ready authority was not pinned");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.Transfer(successor, second, ready.Configuration.Revision, thirdId),
            "A lower-priority member could appoint itself or someone else");
        Reject<InvalidOperationException>(() => CoordinatorState.Transfer(leader, first, Guid.NewGuid(), secondId),
            "A stale transfer request could replace authority");
        var transferred = CoordinatorState.Transfer(leader, first, ready.Configuration.Revision, secondId);
        Require(transferred.Configuration.Coordinator == secondId && transferred.Configuration.Members.SequenceEqual(ready.Configuration.Members) &&
            transferred.Configuration.Previous == ready.Configuration.Revision && transferred.Configuration.Sequence == 3 &&
            CoordinatorState.Load(leader)?.Configuration.Coordinator == secondId,
            "A handoff changed priorities or failed to durably revoke the previous local role");
        Reject<UnauthorizedAccessException>(() => CoordinatorUpdateState.Accept(leader, firstId, transferred.Configuration.Revision, Guid.NewGuid(), firstId),
            "The previous coordinator could still accept global work");
        var impostor = Sign(transferred.Configuration, second) with { Authority = transferred.Authority };
        Require(!CoordinatorState.Accept(successor, impostor), "A self-signed successor was accepted");
        Require(CoordinatorState.Accept(successor, transferred) && !CoordinatorState.Accept(successor, transferred),
            "A valid award of authority was ignored or could be replayed");
        var latest = CoordinatorState.Transfer(successor, second, transferred.Configuration.Revision, thirdId);
        Require(latest.Configuration.Sequence == 4 && latest.Configuration.Coordinator == thirdId &&
            latest.Authority is { Steps: [{ Coordinator: var intermediate }] } && intermediate == secondId,
            "The next handoff lost its predecessor chain");
        var broken = latest with
        {
            Authority = latest.Authority! with { Steps = [latest.Authority.Steps[0] with { Revision = Guid.NewGuid() }] }
        };
        Require(!CoordinatorState.Accept(future, broken) && CoordinatorState.Accept(future, latest) &&
            !CoordinatorState.Accept(future, transferred) && CoordinatorState.Accept(catchup, latest),
            "A damaged chain was accepted or an offline node could not catch up through signed history");
        CheckStoredAuthorityValidation(future, catchup, latest);
        Require(CoordinatorUpdateState.Accept(future, thirdId, latest.Configuration.Revision, Guid.NewGuid(), thirdId).Phase ==
            CoordinatorUpdateState.Requested, "The new authority could not accept an update request");
        Reject<InvalidOperationException>(() => CoordinatorState.Transfer(future, third, latest.Configuration.Revision, firstId),
            "An active plan could lose its coordinator");
        Console.WriteLine("PASS: signed coordinator transfer, prior authority fencing, chain catch-up and active update interlock");
        CheckSignedParents(directory);
        CheckRolloutHandoffReplay(directory);
        CheckSignedRelay(directory);
    }

    static void CheckStoredAuthorityValidation(Store store, Store replica, SignedCoordinatorConfiguration expected)
    {
        var reads = 0;
        var cache = new CoordinatorVerifiedMetadata<string>((_, value) =>
        {
            Interlocked.Increment(ref reads);
            return value;
        });
        Parallel.For(0, 24, _ => Require(cache.Read(store, "one") == "one", "Incorrect cached metadata"));
        Require(reads == 1 && cache.Read(replica, "one") == "one" && cache.Read(store, "two") == "two" && reads == 3,
            "Verification repeated for the same stored value or was shared across stores or changed values");

        var prior = store.Get(CoordinatorState.Key)!;
        var configuration = CoordinatorState.LoadConfiguration(store)!;
        configuration.Members[0] = configuration.Members[0] with { Priority = 1 };
        var damaged = CoordinatorState.Load(store)!;
        damaged.Signature[0] ^= 1;
        Require(CoordinatorState.LoadConfiguration(store)!.Members.SequenceEqual(expected.Configuration.Members) &&
            CoordinatorState.Load(store)!.Signature.SequenceEqual(expected.Signature), "A caller mutated trusted cached state");
        store.ChangeCoordinatorMetadata(_ => JsonSerializer.Serialize(new { State = damaged, Activated = true }, App.Json));
        Reject<InvalidDataException>(() => CoordinatorState.IsConfigured(store),
            "Modified signed bytes were accepted under a previously verified revision ID");
        Require(CoordinatorState.LoadConfiguration(replica)?.Revision == expected.Configuration.Revision,
            "An invalid value in one database affected another store");
        store.ChangeCoordinatorMetadata(_ => prior);
        Require(CoordinatorState.LoadConfiguration(store)?.Revision == expected.Configuration.Revision,
            "The prior valid snapshot was rejected after invalid content was removed");
        Console.WriteLine("PASS: exact coordinator snapshot caching, concurrent reads and store isolation");
    }

    static void CheckSignedRelay(string directory)
    {
        using var owner = Certificate.Load(Path.Combine(directory, "relay-authority-owner.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "relay-authority-follower.pfx"));
        using var dependent = Certificate.Load(Path.Combine(directory, "relay-authority-dependent.pfx"));
        using var candidate = Certificate.Load(Path.Combine(directory, "relay-authority-candidate.pfx"));
        var ownerId = Certificate.Id(owner);
        var followerId = Certificate.Id(follower);
        var dependentId = Certificate.Id(dependent);
        var candidateId = Certificate.Id(candidate);
        var candidateFingerprint = Certificate.Fingerprint(candidate);
        X509Certificate2[] nodes = [owner, follower, dependent];
        using var coordinator = Create(Path.Combine(directory, "relay-authority-owner.db"), owner, nodes, ownerId, dependentId);
        using var replica = Create(Path.Combine(directory, "relay-authority-follower.db"), follower, nodes, ownerId, dependentId);
        using var lagging = Create(Path.Combine(directory, "relay-authority-lagging.db"), dependent, nodes, ownerId, dependentId);
        coordinator.Put(coordinator.Resolve(dependentId)! with { RelayEnabled = false, Version = App.Now + 1 });
        var audit = CoordinatorState.Bootstrap(coordinator, owner, Release);
        CoordinatorState.Activate(coordinator);
        foreach (var participant in new[] { replica, lagging })
        {
            CoordinatorState.Import(participant, audit, ownerId);
            CoordinatorState.Activate(participant);
        }
        Reject<InvalidOperationException>(() => CoordinatorState.SetRelay(coordinator, owner, audit.Configuration.Revision, followerId, false),
            "Relay settings changed before the cold audit ended");
        var ready = CoordinatorState.Complete(coordinator, owner, audit.Configuration.Revision);
        var revision = ready.Configuration.Revision;
        Require(!JsonSerializer.Serialize(ready, App.Json).Contains("relayEnabled", StringComparison.Ordinal) && CoordinatorState.Accept(replica, ready),
            "Unsigned relay settings changed legacy configuration serialization or verification");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.SetRelay(replica, follower, revision, followerId, false),
            "A follower could change relay settings directly");

        var signed = CoordinatorState.SetRelay(coordinator, owner, revision, followerId, false);
        var baseline = signed.Authority?.Relay?.Baseline;
        Require(baseline is { Length: 3 } && baseline.Single(member => member.Node == dependentId).Enabled == false &&
            signed.Configuration.Members.Single(member => member.Node == dependentId).RelayEnabled == false &&
            signed.Configuration.Members.Single(member => member.Node == followerId).RelayEnabled == false &&
            signed.Configuration.Members.Select(member => (member.Node, member.Parent, member.Priority))
                .SequenceEqual(ready.Configuration.Members.Select(member => (member.Node, member.Parent, member.Priority))) &&
            CoordinatorState.SetRelay(coordinator, owner, signed.Configuration.Revision, followerId, false).Configuration.Revision == signed.Configuration.Revision,
            "The first signed relay change lost existing settings or changed placement, or its replay advanced authority");
        var claim = signed.Authority!.Relay! with { Baseline = [.. baseline!.Reverse()] };
        var proofBytes = JsonSerializer.SerializeToUtf8Bytes(new
            { Purpose = "pnt-coordinator-relay-policy-v1", Configuration = signed.Configuration, Relay = claim }, App.Json);
        var malformed = signed with { Authority = signed.Authority with { Relay = claim }, Signature = CoordinatorMigration.Sign(proofBytes, owner) };
        var unsigned = signed with { Authority = signed.Authority with { Relay = signed.Authority.Relay! with { Enabled = true } } };
        Require(!CoordinatorState.Accept(replica, malformed) && !CoordinatorState.Accept(replica, unsigned) && CoordinatorState.Accept(replica, signed),
            "A missing or reordered relay baseline could be accepted, or a correctly signed policy could not synchronize");
        var raw = replica.Resolve(dependentId)!;
        replica.MergeState(new Message("sync", ownerId, Nodes: [raw with { Name = "Updated metadata", RelayEnabled = true, Version = raw.Version + 1 }]))
            .GetAwaiter().GetResult();
        Require(replica.Resolve(dependentId) is { Name: "Updated metadata", RelayEnabled: false } &&
            replica.Nodes().Single(value => value.Id == dependentId).RelayEnabled == false && replica.Self()?.RelayEnabled == false,
            "Raw metadata could override relay or read paths did not project the same signed policy");
        Reject<InvalidOperationException>(() => CoordinatorState.SetRelay(coordinator, owner, revision, followerId, true),
            "A stale relay change could modify the current authority");

        var toggled = CoordinatorState.SetRelay(coordinator, owner, signed.Configuration.Revision, followerId, true);
        var enrollment = Guid.NewGuid();
        coordinator.PutJoin(new JoinRequest(candidateId, "New relay", "127.0.0.1", "127.0.0.1", candidateFingerprint, "linux", App.Now,
            EnrollmentNonce: enrollment));
        var admitted = CoordinatorState.AdmitMember(coordinator, owner, toggled.Configuration.Revision, candidateId, candidateFingerprint, enrollment);
        var handed = CoordinatorState.Transfer(coordinator, owner, admitted.Configuration.Revision, followerId);
        Require(toggled.Authority?.Relay is { Baseline: null, Enabled: true } &&
            admitted.Configuration.Members.Single(member => member.Node == candidateId).RelayEnabled == true &&
            handed.Authority?.Steps.Count(step => step.Relay is not null) == 2 && CoordinatorState.Accept(lagging, handed) &&
            CoordinatorState.Accept(replica, handed) && handed.Configuration.Members.Single(member => member.Node == dependentId).RelayEnabled == false,
            "Relay settings were replaced during admission, authority transfer or signed replay on an offline member");
        var latest = handed.Configuration.Revision;
        CoordinatorUpdateState.Accept(replica, followerId, latest, Guid.NewGuid(), followerId);
        Reject<InvalidOperationException>(() => CoordinatorState.SetRelay(replica, follower, latest, dependentId, true),
            "Relay mutation advanced authority while a rollout request was active");
        Console.WriteLine("PASS: signed relay baseline, authenticated relay changes, legacy serialization and default policy on admission");
    }

    static void CheckRolloutHandoffReplay(string directory)
    {
        using var original = Certificate.Load(Path.Combine(directory, "handoff-replay-origin.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "handoff-replay-successor.pfx"));
        using var neighbor = Certificate.Load(Path.Combine(directory, "handoff-replay-neighbor.pfx"));
        var oldId = Certificate.Id(original);
        var target = Certificate.Id(successor);
        var witness = Certificate.Id(neighbor);
        X509Certificate2[] members = [original, successor, neighbor];
        using var source = Create(Path.Combine(directory, "handoff-replay-origin.db"), original, members);
        using var receiver = Create(Path.Combine(directory, "handoff-replay-successor.db"), successor, members);
        using var follower = Create(Path.Combine(directory, "handoff-replay-neighbor.db"), neighbor, members);
        var audit = CoordinatorState.Bootstrap(source, original, Release);
        CoordinatorState.Activate(source);
        foreach (var node in new[] { receiver, follower })
        {
            CoordinatorState.Import(node, audit, oldId);
            CoordinatorState.Activate(node);
        }
        var ready = CoordinatorState.Complete(source, original, audit.Configuration.Revision);
        var revision = ready.Configuration.Revision;
        Require(CoordinatorState.Accept(receiver, ready), "Successor failed to pin the original ready authority");
        var request = CoordinatorUpdateState.Accept(source, oldId, revision, Guid.NewGuid(), oldId);
        var release = new string('b', 40);
        var hash = new string('c', 64);
        CoordinatorRolloutPlan Prepare(CoordinatorUpdateOperation operation)
        {
            CoordinatorRolloutState.PinRelease(source, oldId, operation.Revision, operation.Id, release);
            var plan = CoordinatorRolloutState.Begin(source, oldId, operation.Revision, operation.Id, release,
                [new(oldId, "linux-x64-debian13", hash), new(target, "linux-x64-debian13", hash), new(witness, "linux-x64-debian13", hash)]);
            foreach (var member in plan.Members)
            {
                var prepared = CoordinatorRolloutState.MarkPrepared(plan, member.Node, true, true);
                Require(CoordinatorRolloutState.Save(source, oldId, plan, prepared), "Could not establish the frozen preparation barrier");
                plan = prepared;
            }
            return plan;
        }

        _ = Prepare(request);
        var cancelled = CoordinatorRolloutHandoffState.Request(source, original, revision, target);
        var stale = CoordinatorRolloutHandoffState.Checkpoint(source, original, cancelled)!;
        CoordinatorRolloutHandoffState.SaveStage(receiver, successor, stale);
        Require(CoordinatorRolloutHandoffState.Cancel(source, original, cancelled.ProposedAuthority), "Could not cancel an unpublished handoff");
        var intent = CoordinatorRolloutHandoffState.Request(source, original, revision, target);
        var stage = CoordinatorRolloutHandoffState.Checkpoint(source, original, intent)!;
        var retry = CoordinatorRolloutHandoffState.Checkpoint(source, original, intent)!;
        var digest = CoordinatorRolloutHandoffState.Digest(stage);
        Require(digest == CoordinatorRolloutHandoffState.Digest(retry), "Two signatures produced a different digest for one checkpoint");
        CoordinatorRolloutHandoffState.SaveStage(receiver, successor, stage);
        CoordinatorRolloutHandoffState.SaveStage(receiver, successor, stale);
        CoordinatorRolloutHandoffState.SaveStage(receiver, successor, retry);

        SignedCoordinatorRolloutHandoffReceipt Receipt(SignedCoordinatorRolloutCheckpoint snapshot)
        {
            var receipt = new CoordinatorRolloutHandoffReceipt(snapshot.Checkpoint.Intent.ProposedAuthority, request.Id,
                CoordinatorRolloutHandoffState.Digest(snapshot), target, CoordinatorRolloutHandoffState.Staged, Guid.NewGuid().ToString("N"));
            return new(receipt, successor.RawData, CoordinatorMigration.Sign(CoordinatorRolloutHandoffState.ReceiptBytes(receipt), successor));
        }

        Reject<UnauthorizedAccessException>(() => CoordinatorRolloutHandoffState.Commit(source, original, stale, Receipt(stale)),
            "A correctly signed stage of a cancelled handoff could revoke the coordinator");
        var committed = CoordinatorRolloutHandoffState.Commit(source, original, retry, Receipt(stage));
        Require(CoordinatorRolloutHandoffState.Commit(source, original, stage, Receipt(stage)).Authority.Configuration.Revision == intent.ProposedAuthority &&
            CoordinatorUpdateState.Load(source) is null && CoordinatorRolloutState.Load(source) is null &&
            CoordinatorRolloutState.PinnedRelease(source, request.Id) is null &&
            CoordinatorState.Accept(follower, committed.Authority), "Commit failed to fence old state or signed history could not reach an ordinary member");
        var notice = new CoordinatorRolloutCommitNotice(committed.Authority, digest);
        using (var recovered = Create(Path.Combine(directory, "handoff-recovery.db"), successor, members))
        {
            CoordinatorState.Import(recovered, audit, oldId);
            CoordinatorState.Activate(recovered);
            Require(CoordinatorState.Accept(recovered, ready), "Could not recover the predecessor authority from backup");
            Reject<UnauthorizedAccessException>(() => CoordinatorRolloutHandoffState.Activate(recovered, successor,
                notice with { CheckpointDigest = hash }), "An invalid activation triggered a stage replay");
            Reject<CoordinatorRolloutHandoffMissingStageException>(() => CoordinatorRolloutHandoffState.Activate(recovered, successor, notice),
                "An authenticated activation without its checkpoint did not allow re-staging");
            CoordinatorRolloutHandoffState.SaveStage(recovered, successor, stage);
            Require(CoordinatorRolloutHandoffState.Activate(recovered, successor, notice).Configuration.Revision == intent.ProposedAuthority,
                "The durable outbound checkpoint could not recover a lost stage");
        }
        Require(CoordinatorRolloutHandoffState.Activate(receiver, successor, notice).Configuration.Revision == intent.ProposedAuthority,
            "The new checkpoint could not activate after a late replay of the cancelled one");
        var active = CoordinatorRolloutState.Load(receiver)!;
        while (active.Phase == CoordinatorRolloutState.Installing)
        {
            var granted = CoordinatorRolloutState.GrantNext(active, target);
            Require(CoordinatorRolloutState.Save(receiver, target, active, granted), "New coordinator could not grant an installation");
            var running = granted.Members.Single(member => member.Status == CoordinatorRolloutState.Running);
            active = CoordinatorRolloutState.RecordSuccess(granted, running.Node, running.Grant!.Value);
            Require(CoordinatorRolloutState.Save(receiver, target, granted, active), "New coordinator could not confirm an installation");
        }
        Require(CoordinatorRolloutState.Save(receiver, target, active, CoordinatorRolloutState.Complete(active)), "Could not close the transferred rollout");

        var returned = CoordinatorState.Transfer(receiver, successor, intent.ProposedAuthority, oldId);
        Require(CoordinatorState.Accept(source, returned) && CoordinatorState.Accept(follower, returned) &&
            returned.Authority?.Steps.Single().Rollout == committed.Authority.Authority?.Rollout,
            "A subsequent ordinary transfer discarded the signed rollout marker or blocked the former coordinator");
        var progressed = CoordinatorRolloutState.Load(receiver)!;
        Require(CoordinatorRolloutHandoffState.Activate(receiver, successor, notice).Configuration.Revision == intent.ProposedAuthority &&
            CoordinatorState.Load(receiver)?.Configuration.Revision == returned.Configuration.Revision &&
            CoordinatorRolloutState.Load(receiver)?.Version == progressed.Version,
            "A late activation could not be acknowledged or rewound a later authority and completed plan");
        var tampered = notice with { Authority = committed.Authority with { Signature = new byte[committed.Authority.Signature.Length] } };
        Reject<UnauthorizedAccessException>(() => CoordinatorRolloutHandoffState.Activate(receiver, successor, tampered),
            "The historical acknowledgement accepted a modified signature");
        var nextRevision = returned.Configuration.Revision;
        Require(CoordinatorRolloutHandoffState.Acknowledge(source, intent.ProposedAuthority), "The former coordinator could not retire the outbox");
        var next = CoordinatorUpdateState.Accept(source, oldId, nextRevision, Guid.NewGuid(), oldId);
        Require(next.Id != request.Id,
            "The former coordinator retained the old request and could not accept a new one after transfer back");
        var later = Prepare(next);
        while (later.Phase == CoordinatorRolloutState.Installing)
        {
            var granted = CoordinatorRolloutState.GrantNext(later, oldId);
            Require(CoordinatorRolloutState.Save(source, oldId, later, granted), "Could not issue the final rollout grants");
            var running = granted.Members.Single(member => member.Status == CoordinatorRolloutState.Running);
            if (running.Node == oldId) CoordinatorRolloutHandoffState.Request(source, original, nextRevision, target);
            later = CoordinatorRolloutState.RecordSuccess(granted, running.Node, running.Grant!.Value);
            Require(CoordinatorRolloutState.Save(source, oldId, granted, later), "Could not settle the final rollout grants");
        }
        Require(CoordinatorRolloutHandoffState.Pending(source)?.Operation == next.Id &&
            CoordinatorRolloutState.Save(source, oldId, later, CoordinatorRolloutState.Complete(later)),
            "Could not finish the final grant while a handoff intent is still waiting");
        var fresh = CoordinatorUpdateState.Accept(source, oldId, nextRevision, Guid.NewGuid(), oldId);
        _ = Prepare(fresh);
        Require(CoordinatorRolloutHandoffState.Pending(source) is null &&
            CoordinatorRolloutHandoffState.Request(source, original, nextRevision, witness).Operation == fresh.Id,
            "The abandoned handoff from the old rollout blocked a new successor");
        Console.WriteLine("PASS: stable staging digest, recovery after lost staging, stale handoff replacement and historical activation acknowledgements");
    }

    static void CheckSignedParents(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "place-leader.pfx"));
        using var previousParent = Certificate.Load(Path.Combine(directory, "place-parent.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "place-child.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "place-follower.pfx"));
        var leaderId = Certificate.Id(leader);
        var parentId = Certificate.Id(previousParent);
        var childId = Certificate.Id(child);
        var followerId = Certificate.Id(follower);
        X509Certificate2[] peers = [leader, previousParent, child, follower];
        using var coordinator = Create(Path.Combine(directory, "place-leader.db"), leader, peers, parentId, childId);
        using var member = Create(Path.Combine(directory, "place-follower.db"), follower, peers, parentId, childId);
        var audit = CoordinatorState.Bootstrap(coordinator, leader, Release);
        CoordinatorState.Activate(coordinator);
        CoordinatorState.Import(member, audit, leaderId);
        CoordinatorState.Activate(member);
        Require(member.NodePlacements().Single(link => link.Child == childId).Parent == parentId, "Audit did not use its frozen placement");
        Reject<UnauthorizedAccessException>(() => member.ChangeNodePlacement(childId, leaderId), "The audit topology could be rewritten locally");
        var ready = CoordinatorState.Complete(coordinator, leader, audit.Configuration.Revision);
        var revision = ready.Configuration.Revision;
        Require(CoordinatorState.PlaceParent(coordinator, leader, revision, childId, parentId).Configuration.Revision == revision,
            "Reapplying the same parent advanced authority history");
        Reject<ArgumentException>(() => CoordinatorState.PlaceParent(coordinator, leader, revision, parentId, childId),
            "The previous child could become its ancestor and form a cycle");
        Reject<ArgumentException>(() => CoordinatorState.PlaceParent(coordinator, leader, revision, leaderId, parentId),
            "The acting coordinator could become a child");
        var moved = CoordinatorState.PlaceParent(coordinator, leader, revision, childId, leaderId);
        Require(moved.Authority?.ParentMove == new CoordinatorParentMove(childId, leaderId) &&
            moved.Configuration.Coordinator == leaderId &&
            moved.Configuration.Members.Select(node => node.Priority).SequenceEqual(ready.Configuration.Members.Select(node => node.Priority)),
            "A placement change was not recorded independently of ranking and authority");
        var tampered = moved with { Authority = moved.Authority! with { ParentMove = new(childId, null) } };
        Require(!CoordinatorState.Accept(member, tampered) && CoordinatorState.Accept(member, moved) &&
            NodePlacement.FailureDomains(member.NodePlacements())[childId] == leaderId,
            "An offline member accepted a tampered move or failed to catch up from audit");
        Reject<UnauthorizedAccessException>(() => member.ChangeNodePlacement(childId, parentId),
            "Legacy placement command changed the ready topology");
        member.MergeState(new Message("sync", parentId, NodePlacements: [new NodePlacement(childId, parentId, App.Now + 10_000)]))
            .GetAwaiter().GetResult();
        Require(member.NodePlacements().Single(link => link.Child == childId).Parent == leaderId,
            "A newer raw placement overrode the signed table");
        var detached = CoordinatorState.PlaceParent(coordinator, leader, moved.Configuration.Revision, childId, null);
        var handoff = CoordinatorState.Transfer(coordinator, leader, detached.Configuration.Revision, followerId);
        Require(CoordinatorState.Accept(member, handoff) && !CoordinatorState.Accept(member, moved) &&
            member.NodePlacements().All(link => link.Child != childId) &&
            handoff.Authority?.Steps.Any(step => step.ParentMove == new CoordinatorParentMove(childId, null)) == true,
            "Authority history could not replay signed detachment or revert to raw placement");
        var current = handoff.Configuration;
        Reject<ArgumentException>(() => CoordinatorState.PlaceParent(member, follower, current.Revision, followerId, leaderId),
            "A coordinator with a higher-ranked potential parent could become dependent");
        var dependent = current with
        {
            Revision = Guid.NewGuid(), Previous = current.Revision, Sequence = current.Sequence + 1,
            Members = current.Members.Select(node => node.Node == followerId ? node with { Parent = leaderId } : node).ToArray()
        };
        var parentMove = new CoordinatorParentMove(followerId, leaderId);
        var data = JsonSerializer.SerializeToUtf8Bytes(new
        {
            Purpose = "pnt-coordinator-placement-v1", Configuration = dependent, ParentMove = parentMove
        }, App.Json);
        var claimed = new SignedCoordinatorConfiguration(dependent, follower.RawData, CoordinatorMigration.Sign(data, follower),
            handoff.Authority! with
            {
                ParentMove = parentMove,
                Steps = [.. handoff.Authority.Steps, new(current.Coordinator, current.Revision, handoff.Certificate, handoff.Signature)]
            });
        Require(!CoordinatorState.Accept(member, claimed), "Valid cryptography bypassed the acting coordinator's placement constraint");
        Console.WriteLine("PASS: authenticated parent moves, protected audit placement, signed geometry and replay checks");
    }

    static void CheckCoordinatorPriorities(string directory)
    {
        using var first = Certificate.Load(Path.Combine(directory, "rank-first.pfx"));
        using var parent = Certificate.Load(Path.Combine(directory, "rank-parent.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "rank-child.pfx"));
        using var other = Certificate.Load(Path.Combine(directory, "rank-other.pfx"));
        using var last = Certificate.Load(Path.Combine(directory, "rank-last.pfx"));
        var firstId = Certificate.Id(first);
        var parentId = Certificate.Id(parent);
        var childId = Certificate.Id(child);
        var otherId = Certificate.Id(other);
        var lastId = Certificate.Id(last);
        X509Certificate2[] peers = [first, parent, child, other, last];
        using var leader = Create(Path.Combine(directory, "rank-first.db"), first, peers, parentId, childId);
        using var follower = Create(Path.Combine(directory, "rank-last.db"), last, peers, parentId, childId);
        var prepared = CoordinatorState.Bootstrap(leader, first, Release);
        var byNode = prepared.Configuration.Members.ToDictionary(member => member.Node);
        string[] layout = [firstId, parentId, childId, otherId, lastId];
        // Model occupied adjacent priorities to exercise shifting beyond the initial maximum.
        var dense = Sign(prepared.Configuration with
        {
            Members = layout.Select((node, index) => byNode[node] with { Priority = 1000 - index }).ToArray()
        }, first);
        Require(CoordinatorState.RollbackUnstarted(leader, Release), "Could not arrange a dense test baseline");
        CoordinatorState.Import(leader, dense, firstId);
        CoordinatorState.Import(follower, dense, firstId);
        CoordinatorState.Activate(leader);
        CoordinatorState.Activate(follower);
        var ready = CoordinatorState.Complete(leader, first, dense.Configuration.Revision);
        var previous = ready.Configuration.Revision;
        Reject<ArgumentException>(() => CoordinatorState.Place(leader, first, previous, parentId, childId, otherId),
            "Ranking allowed a parent to move below its child");
        Reject<ArgumentException>(() => CoordinatorState.Place(leader, first, previous, lastId, firstId, childId),
            "Ranking allowed nonadjacent anchors");
        var reordered = CoordinatorState.Place(leader, first, previous, lastId, firstId, parentId);
        var ranks = reordered.Configuration.Members;
        Require(reordered.Configuration.Coordinator == firstId && ranks.Select(member => member.Node)
                .SequenceEqual([firstId, lastId, parentId, childId, otherId]) &&
            ranks.Select(member => member.Priority).SequenceEqual([1001, 1000, 999, 998, 997]),
            "Ranking lost a priority, changed authority or moved unrelated members");
        Require(CoordinatorState.Place(leader, first, reordered.Configuration.Revision, lastId, firstId, parentId)
            .Configuration.Revision == reordered.Configuration.Revision, "A rank no-op advanced authority history");
        var forged = reordered with { Authority = reordered.Authority! with { Move = new(lastId, childId, otherId) } };
        Require(!CoordinatorState.Accept(follower, forged), "A changed rank payload could replay a signed table");
        var transfer = CoordinatorState.Transfer(leader, first, reordered.Configuration.Revision, lastId);
        Require(CoordinatorState.Accept(follower, transfer) && CoordinatorState.Load(follower)?.Configuration is { } adopted &&
            adopted.Coordinator == lastId && adopted.Members.SequenceEqual(ranks) && transfer.Authority?.Steps[0].Move is not null,
            "A later handoff discarded the signed priority change or could not catch up from audit");
        Console.WriteLine("PASS: signed rank placement, minimal priority shift, hierarchy and mixed authority history");
    }

    static void CheckPartitionAuthority(string directory)
    {
        using var owner = Certificate.Load(Path.Combine(directory, "partition-owner.pfx"));
        using var parent = Certificate.Load(Path.Combine(directory, "partition-parent.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "partition-child.pfx"));
        var ownerId = Certificate.Id(owner);
        var parentId = Certificate.Id(parent);
        var childId = Certificate.Id(child);
        X509Certificate2[] peers = [owner, parent, child];
        using var global = Create(Path.Combine(directory, "partition-owner.db"), owner, peers, parentId, childId);
        using var isolated = Create(Path.Combine(directory, "partition-child.db"), child, peers, parentId, childId);
        var audit = CoordinatorState.Bootstrap(global, owner, Release);
        CoordinatorState.Activate(global);
        CoordinatorState.Import(isolated, audit, ownerId);
        CoordinatorState.Activate(isolated);
        Require(CoordinatorPartitionState.Observe(isolated, child, [childId]) is null, "An audit participant elected local authority");
        var ready = CoordinatorState.Complete(global, owner, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(isolated, ready), "The participant did not adopt signed baseline");
        Require(CoordinatorPartitionState.Observe(isolated, child, [childId, ownerId]) is null,
            "A reachable authority was displaced");
        var original = CoordinatorPartitionState.Observe(isolated, child, [childId], "inventory-before-split")!;
        var revision = ready.Configuration.Revision;
        Require(original.Observation.Candidate == childId && original.Observation.Revision == revision &&
            CoordinatorPartitionState.Verify(global, original) && !CoordinatorPartitionState.Clear(isolated, original.Observation.Id),
            "A one-node segment did not acquire a verified local role, or its active snapshot could be discarded");
        var savedPartition = isolated.Get(CoordinatorPartitionState.Key)!;
        var damagedPartition = CoordinatorPartitionState.Load(isolated)!;
        damagedPartition.Signature[0] ^= 1;
        Require(CoordinatorPartitionState.Load(isolated)!.Signature.SequenceEqual(original.Signature),
            "A caller mutated a cached partition proof");
        isolated.ChangeCoordinatorPartition(_ => JsonSerializer.Serialize(new { Proof = damagedPartition, Active = true }, App.Json));
        Reject<InvalidDataException>(() => CoordinatorPartitionState.Load(isolated),
            "A changed partition proof bypassed verification with the same snapshot ID");
        isolated.ChangeCoordinatorPartition(_ => savedPartition);
        Reject<UnauthorizedAccessException>(() => CoordinatorUpdateState.Accept(isolated, childId, revision, Guid.NewGuid(), childId),
            "A partition election conferred global update authority");
        var extended = CoordinatorPartitionState.Observe(isolated, child, [parentId, childId], "later-inventory")!;
        Require(extended.Observation.Candidate == parentId && extended.Observation.Id == original.Observation.Id &&
            extended.Observation.Started == original.Observation.Started && extended.Observation.StorageSnapshot == "inventory-before-split" &&
            CoordinatorPartitionState.Load(isolated)?.Observation.Candidate == parentId && CoordinatorPartitionState.Verify(global, extended),
            "A returning parent did not take local precedence or the pre-split journal point changed");
        Require(!CoordinatorPartitionState.Verify(global, extended with { Observation = extended.Observation with { Candidate = childId } }) &&
            CoordinatorState.Load(isolated)?.Configuration.Revision == revision,
            "A forged local chair was accepted or partition observation mutated global authority");
        var baseline = extended.Baseline;
        var wrongSignature = (byte[])baseline.Signature.Clone();
        wrongSignature[0] ^= 1;
        Require(!CoordinatorPartitionState.Verify(global, extended with { Baseline = baseline with { Signature = wrongSignature } }) &&
            !CoordinatorPartitionState.Verify(global, extended with { Baseline = baseline with { Configuration = baseline.Configuration with { Members = null! } } }),
            "A damaged wire proof bypassed the stored authority snapshot check");
        Require(CoordinatorPartitionState.Observe(isolated, child, [childId, parentId, ownerId]) is null &&
            CoordinatorPartitionState.Load(isolated) is null &&
            CoordinatorPartitionState.Snapshot(isolated)?.Observation.Id == original.Observation.Id &&
            !CoordinatorPartitionState.Clear(isolated, Guid.NewGuid()),
            "Reconnection did not stop local authority and retain a snapshot until explicit reconciliation");
        var transfer = CoordinatorState.Transfer(global, owner, revision, parentId);
        var nextRevision = transfer.Configuration.Revision;
        Require(CoordinatorState.Accept(isolated, transfer) &&
            CoordinatorPartitionState.Observe(isolated, child, [childId], expectedRevision: revision) is null,
            "Stale reachability evidence promoted a partition under different authority");
        var fresh = CoordinatorPartitionState.Observe(isolated, child, [childId], "second-inventory", nextRevision)!;
        Require(fresh.Observation.Revision == nextRevision && fresh.Observation.Id != original.Observation.Id &&
            fresh.Observation.StorageSnapshot == "second-inventory" &&
            CoordinatorPartitionState.Snapshot(isolated)?.Observation.Id == original.Observation.Id,
            "A new outage displaced an unacknowledged snapshot or preserved the obsolete authority");
        CoordinatorPartitionState.Observe(isolated, child, [childId, parentId], expectedRevision: nextRevision);
        Require(!CoordinatorPartitionState.Clear(isolated, fresh.Observation.Id) &&
            CoordinatorPartitionState.Clear(isolated, original.Observation.Id) &&
            CoordinatorPartitionState.Clear(isolated, fresh.Observation.Id),
            "Signed outage snapshots were not acknowledged independently in order");
        Console.WriteLine("PASS: quorum-free scoped election, parent precedence and durable pre-split snapshot");
    }
}
