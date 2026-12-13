using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static readonly string Cluster = new('A', 32);
    static readonly string Release = new('b', 40);

    static async Task Main()
    {
        var temporary = Directory.CreateTempSubdirectory("pnt-coordinator-checks-");
        try
        {
            await Check(temporary.FullName);
            CheckRetiredLegacyWave(temporary.FullName);
            CheckAuthority(temporary.FullName);
            CheckAdministratorKey(temporary.FullName);
            await CheckRecoverySync(temporary.FullName);
            CheckCoordinatorPriorities(temporary.FullName);
            CheckPartitionAuthority(temporary.FullName);
            CheckPartitionRelayEdits(temporary.FullName);
            await CheckRelayPreparation(temporary.FullName);
            await CheckNodeOperations(temporary.FullName);
            await CheckPartitionRelayRejoin(temporary.FullName);
            CheckPartitionRankReconciliation(temporary.FullName);
            await CheckCoordinatorTickets(temporary.FullName);
            await CheckCoordinatorSettings(temporary.FullName);
            CheckCoordinatorTap(temporary.FullName);
            CheckColdInventory(temporary.FullName);
            CheckColdReturnPaths();
            await CheckMigration(temporary.FullName);
            CheckRollout(temporary.FullName);
            CheckUpdateCommands(temporary.FullName);
            await CheckPrepareClusterChanges(temporary.FullName);
            await CheckLocalPreparationLifetime(temporary.FullName);
            await CheckActiveRolloutHandoff(temporary.FullName);
        }
        finally { temporary.Delete(recursive: true); }
    }

    static void CheckRetiredLegacyWave(string directory)
    {
        using var first = Certificate.Load(Path.Combine(directory, "legacy-coordinator.pfx"));
        using var peer = Certificate.Load(Path.Combine(directory, "legacy-follower.pfx"));
        var firstId = Certificate.Id(first);
        var peerId = Certificate.Id(peer);
        var release = ComponentRelease.Installed ?? throw new Exception("Missing test revision");
        var oldCommit = release == Release ? new string('c', 40) : Release;
        var old = new UpdateNotice(Guid.NewGuid().ToString("N"), oldCommit, App.Now,
            new UpdateWave(firstId, [firstId, peerId]));
        var leaderDir = Directory.CreateDirectory(Path.Combine(directory, "legacy-coordinator")).FullName;
        var leaderDb = Path.Combine(leaderDir, "pnt.db");
        using (var setup = Create(leaderDb, first, [first, peer]))
            setup.PutUpdate(old);

        Reject<InvalidOperationException>(() => CoordinatorMigration.Bootstrap(leaderDir, first, [release]),
            "Cold migration silently retired a pending wave");
        Reject<InvalidOperationException>(() => CoordinatorMigration.Bootstrap(leaderDir, first, [release, "--retire-wave", new('d', 40)]),
            "Cold migration retired a different commit");
        Require(CoordinatorMigration.Bootstrap(leaderDir, first, [release, "--retire-wave", oldCommit]) == 0,
            "The installer did not retire the explicitly approved wave");

        using var leader = new Store(leaderDb);
        using var follower = Create(Path.Combine(directory, "legacy-follower.db"), peer, [first, peer]);
        var audit = CoordinatorState.Load(leader) ?? throw new Exception("Missing signed audit state");
        var retired = new CoordinatorRetiredLegacyWave(old.Id, oldCommit);
        Require(audit.Configuration.RetiredLegacyWave == retired && leader.Update()?.Id == old.Id &&
            leader.Self()?.AppliedRollout is null, "Closing the wave did not preserve the real legacy decision and status");
        Require(CoordinatorState.Bootstrap(leader, first, release, oldCommit).Configuration.Revision == audit.Configuration.Revision,
            "Repeating the same approved cold transition created a second revision");
        Reject<InvalidOperationException>(() => CoordinatorState.Bootstrap(leader, first, release),
            "A retry silently dropped the approved retirement");

        var different = old with { Id = Guid.NewGuid().ToString("N"), Version = old.Version + 1 };
        follower.PutUpdate(different);
        Reject<InvalidOperationException>(() => CoordinatorState.Import(follower, audit, firstId),
            "A different pending event was retired based on the commit alone");
        var matching = old with { Version = different.Version + 1, Wave = old.Wave! with { Previous = different.Id } };
        follower.PutUpdate(matching);
        var altered = audit with { Configuration = audit.Configuration with { RetiredLegacyWave = retired with { Id = different.Id } } };
        Reject<UnauthorizedAccessException>(() => CoordinatorState.Import(follower, altered, firstId),
            "Changing the event ID retained a valid signature");
        CoordinatorState.Import(follower, audit, firstId);
        Require(CoordinatorState.RollbackUnstarted(follower, release) && follower.Update()?.Id == old.Id &&
            follower.Self()?.AppliedRollout is null, "An unstarted rollback rewrote the legacy event or its acknowledgement");
        CoordinatorState.Import(follower, audit, firstId);
        var newer = different with { Version = matching.Version + 1, Wave = different.Wave! with { Previous = old.Id } };
        follower.PutUpdate(newer);
        Reject<InvalidOperationException>(() => CoordinatorState.Activate(follower),
            "Activation ignored a different pending wave found after import");
        var restored = matching with { Version = newer.Version + 1, Wave = matching.Wave! with { Previous = newer.Id } };
        follower.PutUpdate(restored);
        Require(CoordinatorState.Activate(leader) && CoordinatorState.Activate(follower), "The approved transition was not activated");
        var ready = CoordinatorState.Complete(leader, first, audit.Configuration.Revision);
        Require(!CoordinatorState.Accept(follower, Sign(ready.Configuration with { RetiredLegacyWave = null }, first)),
            "A signed completion changed the approved legacy disposition");
        Require(CoordinatorState.Accept(follower, ready) && CoordinatorState.Load(follower)?.Configuration.RetiredLegacyWave == retired &&
            follower.Update()?.Id == old.Id && follower.Self()?.AppliedRollout is null,
            "The signed retirement or the original unacknowledged event was lost at completion");
        var transfer = CoordinatorState.Transfer(leader, first, ready.Configuration.Revision, peerId);
        Require(CoordinatorState.VerifyPartitionBaseline(transfer) && CoordinatorState.Accept(follower, transfer) &&
            CoordinatorState.Load(follower)?.Configuration.RetiredLegacyWave == retired,
            "The successor could not verify the historical decision in the signed authority chain");
        Console.WriteLine("PASS: explicit signed legacy wave retirement, unchanged history and exact activation guard");
    }

    static void CheckColdInventory(string directory)
    {
        using var authority = Certificate.Load(Path.Combine(directory, "cold-authority.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "cold-inventory-follower.pfx"));
        var leader = Certificate.Id(authority);
        var node = Certificate.Id(follower);
        var release = ComponentRelease.Installed ?? throw new Exception("Missing test revision");
        using var db = Create(Path.Combine(directory, "cold-inventory.db"), authority, [authority, follower], leader, node);
        CoordinatorState.Bootstrap(db, authority, release);
        var migration = new CoordinatorMigration(db, authority);
        migration.Start();
        var cold = new CoordinatorColdMigration(db, authority);
        var entry = new ColdInventoryEntry(node, "root@node-lab", "linux-x64-debian13");
        Reject<ArgumentException>(() => cold.Schedule(migration, []), "Cold migration accepted an incomplete roster");
        Reject<ArgumentException>(() => cold.Schedule(migration, [entry with { Ssh = "-oProxyCommand=test" }]),
            "An SSH option was accepted as an administrative destination");
        Reject<IOException>(() => cold.Schedule(migration, [entry with { Target = "win-arm64" }]),
            "Cold migration accepted an unrelated platform");
        var plan = cold.Schedule(migration, [entry]);
        var resumed = new CoordinatorColdMigration(db, authority).Schedule(migration, [entry]);
        Require(plan.Id == resumed.Id && plan.Members.Single().Stage == resumed.Members.Single().Stage &&
            CoordinatorColdMigration.Load(db)?.Phase == "staging", "The cold migration did not retain its original stage");
        Reject<IOException>(() => cold.Schedule(migration, [entry with { Ssh = "root@other-lab" }]),
            "An active cold migration silently changed its administrative destination");
        Console.WriteLine("PASS: cold inventory and durable per-node staging identity");
    }

    static async Task Check(string directory)
    {
        using var first = Certificate.Load(Path.Combine(directory, "first.pfx"));
        using var peer = Certificate.Load(Path.Combine(directory, "peer.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "child.pfx"));
        var firstId = Certificate.Id(first);
        var peerId = Certificate.Id(peer);
        var childId = Certificate.Id(child);
        var peers = new[] { first, peer, child };
        var path = Path.Combine(directory, "coordinator.db");
        SignedCoordinatorConfiguration audit;
        CoordinatorUpdateOperation queued;
        using (var coordinator = Create(path, first, peers, peerId, childId))
        using (var member = Create(Path.Combine(directory, "member.db"), peer, peers, peerId, childId))
        using (var descendant = Create(Path.Combine(directory, "descendant.db"), child, peers, peerId, childId))
        {
            Reject<InvalidOperationException>(() => CoordinatorState.Bootstrap(descendant, child, Release), "A child became the coordinator over its parent");
            Reject<ArgumentException>(() => CoordinatorState.Bootstrap(coordinator, first, "bad"), "Invalid Git SHA was accepted");
            var parallel = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ =>
                Task.Run(() => CoordinatorState.Bootstrap(coordinator, first, Release))));
            audit = parallel[0];
            var config = audit.Configuration;
            var priorities = config.Members.ToDictionary(node => node.Node, node => node.Priority);
            Require(parallel.All(item => item.Configuration.Revision == config.Revision) &&
                config.Coordinator == firstId && config.Release == Release && config.Mode == CoordinatorState.Audit,
                "Cold preparation must be atomic and idempotent");
            Require(priorities[firstId] == CoordinatorState.InitialPriority && priorities[peerId] > priorities[childId] &&
                priorities[firstId] - priorities[peerId] == priorities[peerId] - priorities[childId],
                "Priorities must have equal steps and account for the offline child hierarchy");
            Require(!CoordinatorState.Accept(member, audit) && CoordinatorState.Load(member) is null, "Gossip chose the first coordinator");
            Reject<UnauthorizedAccessException>(() => CoordinatorState.Import(member, audit, peerId), "Wrong pin was accepted");
            Reject<UnauthorizedAccessException>(() => CoordinatorState.Import(member, audit with { Configuration = config with { Release = new('c', 40) } }, firstId),
                "A changed target retained a valid signature");
            var foreign = Sign(config with { Cluster = new('C', 32) }, first);
            Reject<InvalidOperationException>(() => CoordinatorState.Import(member, foreign, firstId), "A foreign cluster was accepted");
            var incomplete = Sign(config with { Members = config.Members.Where(member => member.Node != childId).ToArray() }, first);
            Reject<InvalidOperationException>(() => CoordinatorState.Import(member, incomplete, firstId), "A signed but incomplete roster was accepted");
            CoordinatorState.Import(member, audit, firstId);
            Require(!CoordinatorState.WasActivated(member) && !CoordinatorState.RollbackUnstarted(member, new('c', 40)),
                "Preparation or rollback used the wrong activation or target state");
            Require(CoordinatorState.RollbackUnstarted(member, Release) && CoordinatorState.Load(member) is null,
                "An unstarted preparation did not roll back");
            CoordinatorState.Import(member, audit, firstId);
            Require(CoordinatorState.Activate(member) && !CoordinatorState.RollbackUnstarted(member, Release),
                "An activated node could revert to the old incompatible state");
            Require(CoordinatorState.Activate(coordinator), "Coordinator activation was not recorded");
            Reject<InvalidOperationException>(() => CoordinatorUpdateState.Accept(coordinator, firstId, config.Revision, Guid.NewGuid(), peerId),
                "The audited coordinator accepted an update request before ready");
            Reject<UnauthorizedAccessException>(() => CoordinatorState.Complete(coordinator, peer, config.Revision), "Another member completed migration");
            Reject<InvalidOperationException>(() => CoordinatorState.Complete(coordinator, first, Guid.NewGuid()), "Stale completion was accepted");
            var ready = CoordinatorState.Complete(coordinator, first, config.Revision);
            var alternative = Sign(ready.Configuration with { Previous = Guid.NewGuid() }, first);
            Require(!CoordinatorState.Accept(member, alternative) && !CoordinatorState.Accept(member, Sign(ready.Configuration, peer)),
                "A fork or an untrusted ready signature was accepted");
            Require(CoordinatorState.Accept(member, ready) && !CoordinatorState.Accept(member, ready) &&
                !CoordinatorState.Accept(member, audit) && CoordinatorState.Load(member)?.Configuration.Mode == CoordinatorState.Ready,
                "A completion was lost, replayed or superseded by audit");
            Require(CoordinatorState.Complete(coordinator, first, config.Revision).Configuration.Revision == ready.Configuration.Revision,
                "A retried completion was not idempotent");
            var readyRevision = ready.Configuration.Revision;
            Reject<InvalidOperationException>(() => CoordinatorUpdateState.Accept(coordinator, firstId, config.Revision, Guid.NewGuid(), peerId),
                "The coordinator accepted an update request for an obsolete revision");
            Reject<UnauthorizedAccessException>(() => CoordinatorUpdateState.Accept(member, peerId, readyRevision, Guid.NewGuid(), peerId),
                "A follower accepted an update request");
            Reject<UnauthorizedAccessException>(() => CoordinatorUpdateState.Accept(coordinator, firstId, readyRevision, Guid.NewGuid(), new string('a', 16)),
                "The coordinator accepted a request outside the admitted roster");
            var request = Guid.NewGuid();
            var submitted = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
                CoordinatorUpdateState.Accept(coordinator, firstId, readyRevision, request, peerId))));
            queued = submitted[0];
            Require(queued.Id == request && queued.RequestedBy == peerId && queued.Revision == readyRevision &&
                queued.Phase == CoordinatorUpdateState.Requested && submitted.All(item => item == queued),
                "Concurrent retries did not return the same pending operation");
            Require(CoordinatorUpdateState.Accept(coordinator, firstId, readyRevision, Guid.NewGuid(), firstId) == queued,
                "Two simultaneous pending update operations were allocated");
            Reject<UnauthorizedAccessException>(() => CoordinatorUpdateState.Accept(coordinator, firstId, readyRevision, request, firstId),
                "The request ID could be reused by a different requester");
        }
        using (var reloaded = new Store(path))
        {
            Require(CoordinatorState.Load(reloaded)?.Configuration.Previous == audit.Configuration.Revision &&
                CoordinatorState.WasActivated(reloaded), "Coordinator state or activation did not survive restart");
            Require(CoordinatorUpdateState.Load(reloaded) == queued, "The pending update request did not survive restart");
        }

        using var legacy = Create(Path.Combine(directory, "legacy.db"), first, peers, peerId, childId);
        legacy.PutUpdate(new UpdateNotice(Guid.NewGuid().ToString("N"), Release, App.Now, new UpdateWave(firstId, [firstId, peerId, childId])));
        Reject<InvalidOperationException>(() => CoordinatorState.Bootstrap(legacy, first, Release), "An active legacy wave did not block cold preparation");
        Console.WriteLine("PASS: signed coordinator, durable activation, rollback, chained completion and idempotent update request");
    }

    static async Task CheckMigration(string directory)
    {
        var release = ComponentRelease.Installed ?? throw new Exception("Test assembly has no Git revision");
        using var leader = Certificate.Load(Path.Combine(directory, "migration-leader.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "migration-follower.pfx"));
        var leaderId = Certificate.Id(leader);
        var followerId = Certificate.Id(follower);
        var leaderDirectory = Directory.CreateDirectory(Path.Combine(directory, "migration-leader")).FullName;
        var followerDirectory = Directory.CreateDirectory(Path.Combine(directory, "migration-follower")).FullName;
        var leaderDb = Path.Combine(leaderDirectory, "pnt.db");
        var followerDb = Path.Combine(followerDirectory, "pnt.db");
        using (Create(leaderDb, leader, [leader, follower], leaderId, followerId)) { }
        using (Create(followerDb, follower, [leader, follower], leaderId, followerId)) { }

        var wrongRelease = release == Release ? new string('c', 40) : Release;
        Reject<IOException>(() => CoordinatorMigration.Bootstrap(leaderDirectory, leader, [wrongRelease]), "Cold installer accepted a different build");
        Require(CoordinatorMigration.Bootstrap(leaderDirectory, leader, [release]) == 0, "Installer could not prepare the coordinator");
        var assignment = Path.Combine(directory, "assignment.json");
        CoordinatorConfiguration config;
        using (var store = new Store(leaderDb))
        {
            var migration = new CoordinatorMigration(store, leader);
            config = migration.Current!.Configuration;
            Require(migration.ReadOnly && config.Coordinator == leaderId && config.Members[0].Priority == 1000 &&
                config.Release == release && !CoordinatorState.WasActivated(store), "Cold installer saved an invalid coordinator");
            Reject<UnauthorizedAccessException>(() => CoordinatorMigration.Export(store, leader, followerId, assignment), "An unstarted coordinator exported an assignment");
            Reject<InvalidOperationException>(() => CoordinatorState.Complete(store, leader, config.Revision), "An unstarted coordinator completed migration");
            migration.Start();
            CoordinatorMigration.Export(store, leader, followerId, assignment);
        }

        var handoff = JsonSerializer.Deserialize<CoordinatorHandoff>(File.ReadAllText(assignment), App.Json)!;
        var altered = Path.Combine(directory, "altered.json");
        void RejectAssignment(CoordinatorHandoff value, string message)
        {
            File.WriteAllText(altered, JsonSerializer.Serialize(value, App.Json));
            Reject<IOException>(() => CoordinatorMigration.Bootstrap(followerDirectory, follower, ["import", release, altered]), message);
        }
        RejectAssignment(handoff with { Target = leaderId }, "A handoff addressed to another node was accepted");
        RejectAssignment(handoff with { Certificate = follower.RawData }, "A changed handoff signer was accepted");
        RejectAssignment(handoff with { State = handoff.State with { Configuration = config with { Release = wrongRelease } } },
            "A handoff for a different release was accepted");
        Require(CoordinatorMigration.Bootstrap(followerDirectory, follower, ["import", release, assignment]) == 0,
            "Installer could not import the signed assignment");
        using var following = new Store(followerDb);
        following.Put(following.Self()! with { SoftwareRevision = release, Version = App.Now + 1 });
        var startup = new CoordinatorMigration(following, follower);
        Require(startup.Current?.Configuration.Revision == config.Revision && startup.ReadOnly && !startup.SystemWrites,
            "Follower did not load the authority or entered the wrong mode");
        using var storage = new StorageControl(followerDirectory, followerId, follower, installationDirectory: followerDirectory,
            auditReadOnly: () => startup.ReadOnly, auditSystemWrites: () => startup.SystemWrites);
        var service = new Service(following, follower, 0) { Storage = storage, Migration = startup };
        var challenge = Guid.NewGuid().ToString("N");
        var request = new Message(CoordinatorMigration.ProbeRequest, Id: leaderId, Target: followerId,
            Secret: challenge, Name: config.Revision.ToString("N"));
        var expected = new CoordinatorReadiness(challenge, followerId, config.Cluster, config.Revision, release);
        var fingerprint = Certificate.Fingerprint(follower);
        try
        {
            var unstarted = await ProbeThroughLoopback(service, leader, follower, request);
            Require(!CoordinatorMigration.VerifyProbe(unstarted, expected, fingerprint), "An unstarted service emitted a proof");
            startup.Start();
            var reply = await ProbeThroughLoopback(service, leader, follower, request);
            Require(CoordinatorMigration.VerifyProbe(reply, expected, fingerprint), "An activated follower did not prove readiness over TLS");
            Require(!CoordinatorMigration.VerifyProbe(reply, expected with { Challenge = Guid.NewGuid().ToString("N") }, fingerprint) &&
                !CoordinatorMigration.VerifyProbe(reply, expected with { Revision = Guid.NewGuid() }, fingerprint) &&
                !CoordinatorMigration.VerifyProbe(reply, expected, Certificate.Fingerprint(leader)),
                "A stale challenge, different revision or other signer accepted a replayed readiness proof");
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(followerId);
        }
        Console.WriteLine("PASS: cold installer handoff and activated readiness proof over an isolated TLS connection");

        using var leading = new Store(leaderDb);
        var ready = CoordinatorState.Complete(leading, leader, config.Revision).Configuration;
        var coordinator = new CoordinatorMigration(leading, leader);
        coordinator.Start();
        var rolloutRuntime = new CoordinatorRolloutRuntime(leading, leader);
        var coordinatorService = new Service(leading, leader, 0) { Migration = coordinator, Rollout = rolloutRuntime };
        using var followerKey = follower.GetECDsaPrivateKey()!;
        byte[] SignUpdate<T>(T query) => followerKey.SignData(JsonSerializer.SerializeToUtf8Bytes(
            new { Purpose = "pnt-coordinator-update-control-v1", Intent = query }, App.Json), HashAlgorithmName.SHA256);
        Message UpdateRequest<T>(T query, byte[] signature) => new(CoordinatorUpdateControl.RemoteRequest, Id: followerId,
            Target: leaderId, StoreData: JsonSerializer.SerializeToElement(new { Intent = query,
                Certificate = follower.RawData, Signature = signature }, App.Json));
        static CoordinatorUpdateView? View(Message reply) => reply.StoreData?.GetProperty("view").Deserialize<CoordinatorUpdateView>(App.Json);
        try
        {
            var statusIntent = new { Nonce = Guid.NewGuid(), Action = "status", Requester = followerId, Coordinator = leaderId,
                Cluster = ready.Cluster, Authority = ready.Revision, ExpectedOperation = (Guid?)null, Expires = App.Now + 30_000 };
            var statusSignature = SignUpdate(statusIntent);
            var status = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(statusIntent, statusSignature));
            var view = View(status);
            Require(status.Error is null && view?.Coordinator == leaderId && view.Operation is null && view.Nodes.Length == 2 &&
                CoordinatorUpdateState.Load(leading) is null, "Reading update status queued a request or omitted participants");
            var start = statusIntent with { Nonce = Guid.NewGuid(), Action = "start", ExpectedOperation = Guid.Empty };
            var changed = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(start, statusSignature));
            Require(changed.Error is not null && CoordinatorUpdateState.Load(leading) is null,
                "A signed status request could be repurposed as a start request");

            var accepted = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(start, SignUpdate(start)));
            var started = View(accepted);
            Require(accepted.Error is null && started is { Changed: true, Operation: { } operation } &&
                operation == CoordinatorUpdateState.Load(leading) && operation.Id == start.Nonce && CoordinatorUpdateState.Load(following) is null,
                "Update request was not acknowledged and saved only on the coordinator");
            var retry = start with { Nonce = Guid.NewGuid(), ExpectedOperation = start.Nonce };
            var repeated = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(retry, SignUpdate(retry)));
            Require(View(repeated) is { Changed: false, Operation: { } active } && active == started?.Operation,
                "A retried network request yielded another operation");

            var command = new CoordinatorRolloutCommand(Guid.NewGuid(), ready.Cluster, ready.Revision, followerId, leaderId,
                start.Nonce, App.Now, "platform");
            var forged = new SignedCoordinatorRolloutCommand(command, follower.RawData, CoordinatorMigration.Sign(
                JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rollout-command-v1", Command = command }, App.Json),
                follower));
            var denied = await ProbeThroughLoopback(coordinatorService, follower, leader,
                new Message(CoordinatorRolloutRuntime.Request, Id: followerId, Target: leaderId,
                    StoreData: JsonSerializer.SerializeToElement(forged, App.Json)));
            Require(denied.Error is not null && !rolloutRuntime.ReadOnly, "A follower was accepted as a rollout coordinator");

            using var cache = new ComponentCache(leading, leader, Path.Combine(directory, "test-cache"));
            using var localStorage = new StorageControl(leaderDirectory, leaderId, leader, installationDirectory: leaderDirectory,
                auditReadOnly: () => rolloutRuntime.ReadOnly);
            var target = CoordinatorRelease.Target();
            var proper = command with { Coordinator = leaderId, Verb = "install", Release = release, Target = target,
                Digest = new string('c', 64), Attempt = Guid.NewGuid(), AttemptNumber = 1 };
            var installProof = new SignedCoordinatorRolloutCommand(proper, leader.RawData, CoordinatorMigration.Sign(
                JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rollout-command-v1", Command = proper }, App.Json),
                leader));
            var early = await rolloutRuntime.Receive(new Message(CoordinatorRolloutRuntime.Request, Id: leaderId, Target: leaderId,
                StoreData: JsonSerializer.SerializeToElement(installProof, App.Json)), CoordinatorState.Load(leading), localStorage, cache, default);
            Require(early.StoreData?.Deserialize<SignedCoordinatorRolloutObservation>(App.Json)?.Observation.Phase == "waiting" &&
                !rolloutRuntime.ReadOnly, "Installation ran without a prepared local audit lease");

            var abort = retry with { Nonce = Guid.NewGuid(), Action = "abort" };
            var aborted = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(abort, SignUpdate(abort)));
            Require(View(aborted) is { Changed: true, Operation: { Phase: CoordinatorUpdateState.Aborted } } &&
                CoordinatorUpdateState.Load(leading)?.Id == start.Nonce, "Abort did not cancel the exact pending update");
            var prepare = abort with { Nonce = Guid.NewGuid(), Action = "prepare" };
            var prepared = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(prepare, SignUpdate(prepare)));
            Require(View(prepared) is { Changed: true, Operation: { PrepareOnly: true, Id: var preparation } } &&
                preparation == prepare.Nonce && CoordinatorRolloutState.Load(leading) is null,
                "Prepare started an installation plan or failed to persist a new package request");
        }
        finally
        {
            coordinatorService.Stop();
            MultiplexPool.CloseLocal(leaderId);
        }
        Console.WriteLine("PASS: signed update request and idempotent coordinator acknowledgement over PNT");
        await CheckAuthorityHandoff(directory);
    }

    static async Task CheckAuthorityHandoff(string directory)
    {
        using var predecessor = Certificate.Load(Path.Combine(directory, "handoff-predecessor.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "handoff-successor.pfx"));
        var before = Certificate.Id(predecessor);
        var after = Certificate.Id(successor);
        using var owner = Create(Path.Combine(directory, "handoff-predecessor.db"), predecessor, [predecessor, successor]);
        using var receiver = Create(Path.Combine(directory, "handoff-successor.db"), successor, [predecessor, successor]);
        var audit = CoordinatorState.Bootstrap(owner, predecessor, Release);
        CoordinatorState.Activate(owner);
        CoordinatorState.Import(receiver, audit, before);
        CoordinatorState.Activate(receiver);
        var ready = CoordinatorState.Complete(owner, predecessor, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(receiver, ready), "Successor did not accept the starting authority");
        var former = new CoordinatorMigration(owner, predecessor);
        var migration = new CoordinatorMigration(receiver, successor);
        former.Start();
        migration.Start();
        var ownerService = new Service(owner, predecessor, 0) { Migration = former, Topology = new(owner, predecessor) };
        var service = new Service(receiver, successor, 0) { Migration = migration, Topology = new(receiver, successor) };
        try
        {
            var placement = new CoordinatorTopologyIntent(ready.Configuration.Cluster, ready.Configuration.Revision, after,
                Guid.NewGuid(), new(null, new(after, before, null)));
            var requestBytes = JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-topology-edit-v1", Intent = placement }, App.Json);
            var intent = new SignedCoordinatorTopologyIntent(placement, successor.RawData, CoordinatorMigration.Sign(requestBytes, successor));
            Message EditRequest(SignedCoordinatorTopologyIntent value) => new(CoordinatorTopology.EditRequest, Id: after, Target: before,
                StoreData: JsonSerializer.SerializeToElement(value, App.Json));
            var invalid = await ProbeThroughLoopback(ownerService, successor, predecessor,
                EditRequest(intent with { Intent = placement with { Nonce = Guid.NewGuid() } }));
            Require(invalid.Error is not null && former.Current?.Configuration.Revision == ready.Configuration.Revision,
                "Coordinator acted on a changed signed placement request");
            var parentReply = await ProbeThroughLoopback(ownerService, successor, predecessor, EditRequest(intent));
            Require(parentReply.Error is null && parentReply.Coordinator?.Authority?.ParentMove == new CoordinatorParentMove(after, before),
                "Coordinator did not sign a placement requested by another member");
            var detached = former.PlaceParent(parentReply.Coordinator!.Configuration.Revision, after, null);
            migration.Accept(detached, null);
            Require(migration.Current?.Configuration.Revision == detached.Configuration.Revision,
                "Successor did not catch up through both signed placement changes");

            var preparationId = Guid.NewGuid();
            owner.WriteCoordinatorMetadata((read, write) =>
            {
                CoordinatorRolloutRuntime.RecordPreparation(read, write, preparationId, ready.Configuration.Release);
                return true;
            });
            var transfer = former.Transfer(detached.Configuration.Revision, after);
            Require(!former.SystemWrites && !migration.SystemWrites, "Transfer enabled two writers before remote activation");
            var challenge = Guid.NewGuid().ToString("N");
            var history = CoordinatorRolloutRuntime.History(owner);
            var historyProof = new SignedUpdateHistoryTransfer(history,
                CoordinatorMigration.Sign(CoordinatorTopology.UpdateHistoryBytes(transfer.Configuration, history), predecessor));
            var request = new Message(CoordinatorTopology.HandoffRequest, Id: before, Target: after,
                Secret: challenge, Name: transfer.Configuration.Revision.ToString("N"), Coordinator: transfer,
                StoreData: JsonSerializer.SerializeToElement(historyProof, App.Json));
            var forged = await ProbeThroughLoopback(service, predecessor, successor, request with
            {
                Coordinator = transfer with { Signature = new byte[transfer.Signature.Length] }
            });
            Require(forged.Error is not null && !migration.SystemWrites, "Successor accepted a forged handoff");
            var accepted = await ProbeThroughLoopback(service, predecessor, successor, request);
            var presence = new CoordinatorPresence(ready.Configuration.Cluster, transfer.Configuration.Revision, after, after, challenge);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-presence-v1", Presence = presence }, App.Json);
            Require(accepted.Error is null && accepted.StoreData?.Deserialize<SignedCoordinatorPresence>(App.Json) is { } proof &&
                proof.Presence == presence && CoordinatorMigration.Verify(bytes, after, Certificate.Fingerprint(successor),
                    proof.Certificate, proof.Signature) && !former.SystemWrites && migration.SystemWrites,
                "Successor did not return a signed network confirmation for the exact handoff");
            Require(CoordinatorRolloutRuntime.History(receiver).LastPrepared == history.LastPrepared,
                "The successor lost signed update history when no rollout was active");
        }
        finally
        {
            ownerService.Stop();
            MultiplexPool.CloseLocal(before);
            service.Stop();
            MultiplexPool.CloseLocal(after);
        }
        Console.WriteLine("PASS: authority handoff commits once and is acknowledged by the successor over TLS");
    }

    static async Task<Message> ProbeThroughLoopback(Service service, X509Certificate2 client, X509Certificate2 server, Message request)
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var connecting = Peer.ConnectRaw("127.0.0.1", Certificate.Fingerprint(server), client, budget.Token,
            ((IPEndPoint)listener.LocalEndpoint).Port);
        using var socket = await listener.AcceptTcpClientAsync(budget.Token);
        var handle = typeof(Service).GetMethod("Handle", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var handled = (Task)handle.Invoke(service, [socket])!;
        using var peer = await connecting;
        var routeId = Guid.NewGuid().ToString("N");
        var hops = new[] { Certificate.Id(client), Certificate.Id(server) };
        await Peer.Send(peer.Stream, new Message("route-open", hops[0], Target: hops[1], Hops: hops,
            RequestId: routeId, Deadline: App.Now + 10_000), budget.Token);
        var ready = await Peer.Read(peer.Stream, budget.Token);
        Require(ready?.Type == "ready" && ready.RequestId == routeId && ready.Hops?.SequenceEqual(hops) == true,
            "The isolated PNT route did not open");
        peer.RouteReady = ready;
        var task = await RouteTransport.SendTask(peer, request);
        var reply = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(8), budget.Token);
        await handled.WaitAsync(budget.Token);
        return reply;
    }

    static void CheckRollout(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "rollout-leader.pfx"));
        using var parent = Certificate.Load(Path.Combine(directory, "rollout-parent.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "rollout-child.pfx"));
        var leaderId = Certificate.Id(leader);
        var parentId = Certificate.Id(parent);
        var childId = Certificate.Id(child);
        foreach (var fail in new[] { false, true })
        {
            var path = Path.Combine(directory, $"rollout-{fail}.db");
            CoordinatorRolloutPlan final;
            using (var db = Create(path, leader, [leader, parent, child], parentId, childId))
            {
                var audit = CoordinatorState.Bootstrap(db, leader, Release);
                CoordinatorState.Activate(db);
                var ready = CoordinatorState.Complete(db, leader, audit.Configuration.Revision).Configuration;
                var operation = CoordinatorUpdateState.Accept(db, leaderId, ready.Revision, Guid.NewGuid(), leaderId);
                var nextRelease = new string('c', 40);
                Require(CoordinatorRolloutState.PinRelease(db, leaderId, ready.Revision, operation.Id, nextRelease) == nextRelease &&
                    CoordinatorRolloutState.PinRelease(db, leaderId, ready.Revision, operation.Id, Release) == nextRelease &&
                    CoordinatorRolloutState.PinnedRelease(db, operation.Id) == nextRelease,
                    "The release target followed a changed Git candidate");
                var members = new[] { leaderId, childId, parentId }
                    .Select(node => new CoordinatorRolloutMember(node, "linux-x64-debian12", new string('A', 64), true, true)).ToArray();
                Reject<InvalidOperationException>(() => CoordinatorRolloutState.Begin(db, leaderId, ready.Revision, operation.Id, Release, members),
                    "A plan accepted a release against its persisted pin");
                Reject<ArgumentException>(() => CoordinatorRolloutState.Begin(db, leaderId, ready.Revision, operation.Id, nextRelease, members[..2]),
                    "A plan accepted fewer participants than its signed roster");
                var conflicting = members.ToArray();
                conflicting[0] = conflicting[0] with { Sha256 = new string('b', 64) };
                Reject<ArgumentException>(() => CoordinatorRolloutState.Begin(db, leaderId, ready.Revision, operation.Id, nextRelease, conflicting),
                    "A plan accepted different package digests for the same platform");
                var plan = CoordinatorRolloutState.Begin(db, leaderId, ready.Revision, operation.Id, nextRelease, members);
                Require(plan.Members.Select(member => member.Node).SequenceEqual([parentId, childId, leaderId]) &&
                    plan.Members.All(member => !member.AuditReady && !member.Staged && member.Sha256 == new string('a', 64)),
                    "The plan failed to freeze packages and parent-first order with the coordinator last");
                Require(CoordinatorRolloutState.GrantNext(plan) == plan &&
                    CoordinatorRolloutState.MarkPrepared(plan, parentId, false, true) == plan &&
                    CoordinatorUpdateState.Load(db)?.Phase == CoordinatorRolloutState.Preparing,
                    "An initial stage skipped the audit barrier");
                var stale = plan;
                void Save(CoordinatorRolloutPlan next)
                {
                    Require(CoordinatorRolloutState.Save(db, leaderId, plan, next), "A valid plan transition was rejected");
                    plan = next;
                }
                Save(CoordinatorRolloutState.MarkPrepared(plan, parentId, true, true));
                Require(!CoordinatorRolloutState.Save(db, leaderId, stale, CoordinatorRolloutState.MarkPrepared(stale, childId, true, true)),
                    "A stale compare-and-set overwrote another readiness receipt");
                Save(CoordinatorRolloutState.MarkPrepared(plan, childId, true, true));
                Save(CoordinatorRolloutState.MarkPrepared(plan, leaderId, true, true));
                Require(plan.Phase == CoordinatorRolloutState.Installing && CoordinatorRolloutState.Complete(plan) == plan,
                    "The plan left installing before recorded results");
                if (!fail)
                {
                    var scheduler = new CoordinatorRolloutRuntime(db, leader);
                    var schedule = typeof(CoordinatorRolloutRuntime).GetMethod("InstallNext", BindingFlags.Instance | BindingFlags.NonPublic)!;
                    var installs = new List<Guid?>();
                    Task<CoordinatorRolloutObservation> Install(CoordinatorRolloutMember member)
                    {
                        installs.Add(member.Grant);
                        return Task.FromResult(new CoordinatorRolloutObservation("unconfirmed", null));
                    }
                    Task Step(CoordinatorRolloutPlan current, bool reachable)
                    {
                        Task<CoordinatorRolloutObservation> Check(CoordinatorRolloutMember member) =>
                            Task.FromResult(reachable || member.Node != childId
                                ? new CoordinatorRolloutObservation("prepared", Release, Audit: true, Prepared: true)
                                : new CoordinatorRolloutObservation("unconfirmed", null));
                        Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> install = Install, check = Check;
                        return (Task)schedule.Invoke(scheduler, [current, leaderId, install, check, CancellationToken.None])!;
                    }
                    Step(plan, reachable: false).GetAwaiter().GetResult();
                    Require(installs.Count == 0 && CoordinatorRolloutState.Load(db)!.Members.All(member => member.Grant is null),
                        "Scheduler granted a restart after losing the previously prepared participant");
                    Step(plan, reachable: true).GetAwaiter().GetResult();
                    plan = CoordinatorRolloutState.Load(db)!;
                    Step(plan, reachable: false).GetAwaiter().GetResult();
                    Require(installs.Count == 2 && installs[0] is not null && installs[1] == installs[0] &&
                        CoordinatorRolloutState.Load(db)!.Members.Count(member => member.Status == CoordinatorRolloutState.Running) == 1,
                        "An unknown installer result did not preserve its original grant");
                }
                Guid? previousGrant = null;
                for (var attempt = 0; attempt < (fail ? CoordinatorRolloutState.MaxAttempts : 1); attempt++)
                {
                    if (!plan.Members.Any(member => member.Status == CoordinatorRolloutState.Running))
                        Save(CoordinatorRolloutState.GrantNext(plan));
                    var persisted = CoordinatorRolloutState.Load(db)!;
                    var active = persisted.Members.Single(member => member.Status == CoordinatorRolloutState.Running);
                    Require(active.Node == parentId && active.Grant != previousGrant && active.FailedAttempts == attempt &&
                        CoordinatorRolloutState.GrantNext(persisted) == persisted &&
                        CoordinatorRolloutState.RecordFailure(persisted, parentId, previousGrant ?? Guid.Empty, "Late failure") == persisted,
                        "Unknown outcome or delayed result moved the installation queue");
                    previousGrant = active.Grant;
                    Save(fail ? CoordinatorRolloutState.RecordFailure(plan, parentId, active.Grant!.Value, "Verified rollback")
                        : CoordinatorRolloutState.RecordSuccess(plan, parentId, active.Grant!.Value));
                }
                foreach (var node in new[] { childId, leaderId })
                {
                    var skip = fail && node == childId;
                    for (var attempt = 0; attempt < (skip ? CoordinatorRolloutState.MaxAttempts : 1); attempt++)
                    {
                        Save(CoordinatorRolloutState.GrantNext(plan));
                        var active = plan.Members.Single(member => member.Status == CoordinatorRolloutState.Running);
                        Require(active.Node == node, "The next participant was granted out of order");
                        Save(skip ? CoordinatorRolloutState.RecordFailure(plan, node, active.Grant!.Value, "Verified rollback")
                            : CoordinatorRolloutState.RecordSuccess(plan, node, active.Grant!.Value));
                    }
                }
                Require(plan.Phase == CoordinatorRolloutState.Completing && CoordinatorRolloutState.ResolveSkip(plan, parentId) == plan,
                    "Final mode was released or a skip was resolved outside administrator audit");
                Save(CoordinatorRolloutState.Complete(plan));
                final = plan;
                Require(CoordinatorRolloutState.Complete(plan) == plan &&
                    CoordinatorUpdateState.Load(db)?.Phase == (fail ? CoordinatorRolloutState.AuditAdministrator : CoordinatorRolloutState.Ready),
                    "The terminal rollout phase did not project to the update request");
                var next = CoordinatorUpdateState.Accept(db, leaderId, ready.Revision, Guid.NewGuid(), leaderId);
                Require(fail ? next.Id == operation.Id && next.Phase == CoordinatorRolloutState.AuditAdministrator &&
                        final.Members[0] is { Status: CoordinatorRolloutState.Skipped, Error: "Verified rollback" }
                    : next.Id != operation.Id && next.Created > operation.Created && next.Phase == CoordinatorUpdateState.Requested,
                    "A completed plan did not enforce the next-request policy");
                if (fail)
                {
                    var skipped = plan.Members[0];
                    var unresolved = plan;
                    Require(CoordinatorRolloutState.ResolveSkip(plan, leaderId) == plan, "An already updated node could be resolved");
                    Save(CoordinatorRolloutState.ResolveSkip(plan, parentId));
                    Require(plan.Phase == CoordinatorRolloutState.AuditAdministrator &&
                        plan.Members[0] == skipped with { Status = CoordinatorRolloutState.Updated, Error = null } &&
                        CoordinatorRolloutState.ResolveSkip(plan, parentId) == plan &&
                        !CoordinatorRolloutState.Save(db, leaderId, unresolved, CoordinatorRolloutState.ResolveSkip(unresolved, childId)),
                        "Recovery changed attempt evidence, removed audit prematurely or accepted a stale CAS");
                    Save(CoordinatorRolloutState.ResolveSkip(plan, childId));
                    Require(plan.Phase == CoordinatorRolloutState.Completing && plan.Members.All(member => member.Status == CoordinatorRolloutState.Updated),
                        "Resolving the last conflict did not return the plan to finalization");
                    Save(CoordinatorRolloutState.Complete(plan));
                    Require(CoordinatorUpdateState.Load(db)?.Phase == CoordinatorRolloutState.Ready,
                        "Confirmed administrative recovery did not restore normal update request handling");
                    final = plan;
                }
            }
            using var reloaded = new Store(path);
            var persistedFinal = CoordinatorRolloutState.Load(reloaded)!;
            Require(persistedFinal.Id == final.Id && persistedFinal.Phase == final.Phase &&
                persistedFinal.Members.SequenceEqual(final.Members), "Terminal results did not survive reopening the database");
        }
        Console.WriteLine("PASS: rollout target pin, audit barrier, exclusive grant, safe retries and administrator recovery");
    }

    static Store Create(string path, X509Certificate2 local, X509Certificate2[] peers, string? parent = null, string? child = null)
    {
        var db = new Store(path);
        db.Set("cluster", Cluster);
        db.Set("self", Certificate.Id(local));
        foreach (var identity in peers)
        {
            var id = Certificate.Id(identity);
            db.Put(new Node(id, id, "127.0.0.1", Certificate.Fingerprint(identity), App.Now));
        }
        if (child is not null) db.ChangeNodePlacement(child, parent);
        return db;
    }

    static SignedCoordinatorConfiguration Sign(CoordinatorConfiguration config, X509Certificate2 signer)
    {
        using var key = signer.GetECDsaPrivateKey()!;
        return new(config, signer.RawData, key.SignData(JsonSerializer.SerializeToUtf8Bytes(config, App.Json), HashAlgorithmName.SHA256));
    }

    static void Require(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    static void Reject<T>(Action work, string message) where T : Exception
    {
        try { work(); }
        catch (T) { return; }
        throw new Exception(message);
    }
}
