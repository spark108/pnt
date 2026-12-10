using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static class CoordinatorChecks
{
    static readonly string Cluster = new('A', 32);
    static readonly string Release = new('b', 40);

    static async Task Main()
    {
        var temporary = Directory.CreateTempSubdirectory("pnt-coordinator-checks-");
        try
        {
            await Check(temporary.FullName);
            await CheckMigration(temporary.FullName);
        }
        finally { temporary.Delete(recursive: true); }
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
        var coordinatorService = new Service(leading, leader, 0) { Migration = coordinator };
        using var followerKey = follower.GetECDsaPrivateKey()!;
        var intent = new CoordinatorUpdateIntent(Guid.NewGuid(), followerId, ready.Cluster, ready.Revision, leaderId);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-update-v1", Intent = intent }, App.Json);
        var signed = new SignedCoordinatorUpdateIntent(intent, follower.RawData, followerKey.SignData(bytes, HashAlgorithmName.SHA256));
        Message UpdateRequest(SignedCoordinatorUpdateIntent value) =>
            new(CoordinatorMigration.UpdateRequest, Id: followerId, Target: leaderId,
                StoreData: JsonSerializer.SerializeToElement(value, App.Json));
        try
        {
            var invalid = await ProbeThroughLoopback(coordinatorService, follower, leader,
                UpdateRequest(signed with { Intent = intent with { Request = Guid.NewGuid() } }));
            Require(invalid.Error is not null && CoordinatorUpdateState.Load(leading) is null,
                "Changing the signed update request created an operation");
            var accepted = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(signed));
            var reply = accepted.StoreData?.Deserialize<SignedCoordinatorUpdateReceipt>(App.Json);
            Require(accepted.Error is null && reply?.Intent == intent && reply.Operation == CoordinatorUpdateState.Load(leading) &&
                reply.Operation.Id == intent.Request && CoordinatorUpdateState.Load(following) is null,
                "Update request was not acknowledged and saved only on the coordinator");
            var repeated = await ProbeThroughLoopback(coordinatorService, follower, leader, UpdateRequest(signed));
            Require(repeated.StoreData?.Deserialize<SignedCoordinatorUpdateReceipt>(App.Json)?.Operation == reply!.Operation,
                "A retried network request yielded another operation");
        }
        finally
        {
            coordinatorService.Stop();
            MultiplexPool.CloseLocal(leaderId);
        }
        Console.WriteLine("PASS: signed update request and idempotent coordinator acknowledgement over PNT");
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

    static Store Create(string path, X509Certificate2 local, X509Certificate2[] peers, string parent, string child)
    {
        var db = new Store(path);
        db.Set("cluster", Cluster);
        db.Set("self", Certificate.Id(local));
        foreach (var identity in peers)
        {
            var id = Certificate.Id(identity);
            db.Put(new Node(id, id, "127.0.0.1", Certificate.Fingerprint(identity), App.Now));
        }
        db.ChangeNodePlacement(child, parent);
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
