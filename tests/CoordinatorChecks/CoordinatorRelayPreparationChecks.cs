using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal static partial class CoordinatorChecks
{
    static async Task CheckRelayPreparation(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "relay-prepare-leader.pfx"));
        using var target = Certificate.Load(Path.Combine(directory, "relay-prepare-target.pfx"));
        using var requester = Certificate.Load(Path.Combine(directory, "relay-prepare-requester.pfx"));
        var leaderId = Certificate.Id(leader);
        var targetId = Certificate.Id(target);
        var requesterId = Certificate.Id(requester);
        using var primary = Create(Path.Combine(directory, "relay-prepare-primary.db"), leader, [leader, target, requester]);
        using var replica = Create(Path.Combine(directory, "relay-prepare-replica.db"), target, [leader, target, requester]);
        var legacyDenied = false;
        try { await NodeManagement.Relay(primary, leader, "disable", [targetId]); }
        catch (IOException error) when (error.Message.Contains("координатор", StringComparison.Ordinal)) { legacyDenied = true; }
        Require(legacyDenied && primary.Resolve(targetId)?.RelayEnabled == true,
            "An ordinary node without a coordinator changed another node's relay mode");
        var audit = CoordinatorState.Bootstrap(primary, leader, Release);
        Require(CoordinatorState.Activate(primary), "Relay coordinator did not activate");
        CoordinatorState.Import(replica, audit, leaderId);
        Require(CoordinatorState.Activate(replica), "Relay target did not activate");
        var ready = CoordinatorState.Complete(primary, leader, audit.Configuration.Revision);
        var baseline = CoordinatorState.SetRelay(primary, leader, ready.Configuration.Revision, leaderId, false);
        Require(CoordinatorState.Accept(replica, baseline), "Relay target did not accept the signed baseline");
        var primaryMigration = new CoordinatorMigration(primary, leader);
        var targetMigration = new CoordinatorMigration(replica, target);
        primaryMigration.Start();
        targetMigration.Start();
        var primaryTopology = new CoordinatorTopology(primary, leader);
        var targetTopology = new CoordinatorTopology(replica, target);
        var primaryService = new Service(primary, leader, 0) { Migration = primaryMigration, Topology = primaryTopology };
        var targetService = new Service(replica, target, 0) { Migration = targetMigration, Topology = targetTopology };
        var previousQuic = Environment.GetEnvironmentVariable("PNT_DISABLE_QUIC");
        Environment.SetEnvironmentVariable("PNT_DISABLE_QUIC", "1");
        try
        {
            var state = primaryMigration.Current!.Configuration;
            var untrusted = new CoordinatorRelayPreparation(state.Cluster, state.Revision, requesterId, targetId,
                Guid.NewGuid(), false, null);
            var rejected = await ProbeThroughLoopback(targetService, requester, target, RelayPreparationRequest(untrusted, requester));
            Require(rejected.Error is not null && CoordinatorTopology.LocalRelayPreference(replica) is null,
                "An ordinary member instructed another node to change its relay mode");

            var off = new CoordinatorRelayEdit(targetId, false);
            var ownOperation = Guid.NewGuid();
            var ownReceipt = targetTopology.LocalRelayReadiness(state, leaderId, null, off, ownOperation);
            Require(ownReceipt.Readiness.Ready && CoordinatorTopology.LocalRelayPreference(replica)?.Enabled == false &&
                primary.Resolve(targetId)?.RelayEnabled == true && replica.Resolve(targetId)?.RelayEnabled == true,
                "An own-node choice did not apply locally before publication, or changed the signed table early");

            var forged = await ProbeThroughLoopback(primaryService, target, leader,
                RelayEditRequest(state, target, off, Guid.NewGuid(), ownReceipt));
            Require(forged.Error is not null && primaryMigration.Current?.Configuration.Revision == state.Revision,
                "The coordinator accepted an own-node receipt for a different operation");
            var own = await ProbeThroughLoopback(primaryService, target, leader,
                RelayEditRequest(state, target, off, ownOperation, ownReceipt));
            Require(own.Error is null && own.Coordinator?.Authority?.Relay is { Enabled: false } ownRelay &&
                ownRelay.Node == targetId && primary.Resolve(targetId)?.RelayEnabled == false,
                "The coordinator did not publish the signed own-node choice");
            targetMigration.Accept(own.Coordinator!, null);
            Require(replica.Resolve(targetId)?.RelayEnabled == false, "Target did not accept the published relay setting");

            var receiptRequested = new TaskCompletionSource<SignedCoordinatorRelayReadiness>(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseReceipt = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var alterReceipt = false;
            var dropReceipt = false;
            async Task ReplyToPreparation(Stream stream, string fingerprint, string sender)
            {
                Require(sender == leaderId && fingerprint == Certificate.Fingerprint(leader),
                    "A relay command did not come from the coordinator's authenticated channel");
                var open = await Peer.Read(stream);
                Require(open is { Type: "route-open" } && open.Hops?.SequenceEqual([leaderId, targetId]) == true,
                    "Wrong route opened for relay preparation");
                await Peer.Send(stream, new Message("ready", RequestId: open!.RequestId, Hops: open.Hops));
                var command = await Peer.Read(stream);
                Require(command?.Type == CoordinatorTopology.RelayReadinessRequest,
                    "The coordinator did not issue a relay preparation command");
                var reply = targetTopology.ReceiveRelayPreparation(command!, targetMigration);
                var receipt = reply.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json);
                Require(receipt is not null, "Authenticated target could not answer its coordinator: " + reply.Error);
                receiptRequested.TrySetResult(receipt!);
                await releaseReceipt.Task.WaitAsync(TimeSpan.FromSeconds(8));
                if (dropReceipt) return;
                if (alterReceipt) reply = reply with
                {
                    StoreData = JsonSerializer.SerializeToElement(receipt! with { Signature = new byte[64] }, App.Json)
                };
                await Peer.Send(stream, reply);
            }

            MultiplexPool.Register(leaderId, (_, _, _) => Task.CompletedTask);
            MultiplexPool.Register(targetId, ReplyToPreparation);
            await using var multiplex = await RelayLoopbackSession.Open(leader, target);
            var on = new CoordinatorRelayEdit(targetId, true);
            SetDirectTestRoute(primary, leaderId, targetId);
            state = primaryMigration.Current!.Configuration;
            var requested = ProbeThroughLoopback(primaryService, requester, leader,
                RelayEditRequest(state, requester, on, Guid.NewGuid()));
            try
            {
                var receipt = await receiptRequested.Task.WaitAsync(TimeSpan.FromSeconds(6));
                Require(receipt.Readiness.Ready && CoordinatorTopology.LocalRelayPreference(replica)?.Enabled == true &&
                    primaryMigration.Current?.Configuration.Revision == state.Revision && primary.Resolve(targetId)?.RelayEnabled == false,
                    "The coordinator published a remote request before receiving target readiness");
            }
            finally { releaseReceipt.TrySetResult(); }
            var committed = await requested;
            Require(committed.Error is null && committed.Coordinator?.Authority?.Relay is { Enabled: true } remoteRelay &&
                remoteRelay.Node == targetId && primary.Resolve(targetId)?.RelayEnabled == true,
                "The coordinator did not publish the target's confirmed remote change");
            targetMigration.Accept(committed.Coordinator!, null);

            state = primaryMigration.Current!.Configuration;
            alterReceipt = true;
            SetDirectTestRoute(primary, leaderId, targetId);
            var invalid = await ProbeThroughLoopback(primaryService, requester, leader,
                RelayEditRequest(state, requester, off, Guid.NewGuid()));
            Require(invalid.Error is not null && primaryMigration.Current?.Configuration.Revision == state.Revision &&
                primary.Resolve(targetId)?.RelayEnabled == true, "A forged readiness receipt changed the signed relay setting");
            alterReceipt = false;
            dropReceipt = true;
            SetDirectTestRoute(primary, leaderId, targetId);
            var unavailable = await ProbeThroughLoopback(primaryService, requester, leader,
                RelayEditRequest(state, requester, off, Guid.NewGuid()));
            Require(unavailable.Error is not null && primaryMigration.Current?.Configuration.Revision == state.Revision &&
                primary.Resolve(targetId)?.RelayEnabled == true, "The coordinator treated a disconnected target as a signed negative reply");
            dropReceipt = false;

            var savedPreference = CoordinatorTopology.LocalRelayPreference(replica);
            var lease = new LocalCoordinatorRollout(Guid.NewGuid(), App.Now, state.Revision, Release, "linux-x64-debian13",
                new string('d', 64), Release, CoordinatorRolloutRuntime.AuditUpdate, true, true);
            replica.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(lease, App.Json));
            SetDirectTestRoute(primary, leaderId, targetId);
            var blocked = await ProbeThroughLoopback(primaryService, requester, leader,
                RelayEditRequest(state, requester, off, Guid.NewGuid()));
            var failure = blocked.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json);
            Require(blocked.Error is null && failure?.Readiness is { Ready: false, Error.Length: > 0 } &&
                blocked.Coordinator?.Authority?.Relay is { Enabled: false } failedRelay && failedRelay.Node == targetId &&
                primary.Resolve(targetId)?.RelayEnabled == false && CoordinatorTopology.LocalRelayPreference(replica) == savedPreference,
                "A target in audit failed to keep local state and publish its signed unavailability as reserve");
        }
        finally
        {
            primaryService.Stop();
            targetService.Stop();
            MultiplexPool.CloseLocal(leaderId);
            MultiplexPool.CloseLocal(targetId);
            Environment.SetEnvironmentVariable("PNT_DISABLE_QUIC", previousQuic);
        }
        Console.WriteLine("PASS: relay own-node reports, exclusive coordinator commands, signed target readiness and negative reserve fallback");
        await CheckPartitionRelayPreparation(directory);
    }

    static Message RelayPreparationRequest(CoordinatorRelayPreparation preparation, X509Certificate2 issuer,
        CoordinatorPartitionProof? partition = null, long? deadline = null)
    {
        var expires = deadline ?? App.Now + 45_000;
        var body = JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-relay-preparation-v1", Preparation = preparation, Expires = expires }, App.Json);
        var proof = new SignedCoordinatorRelayPreparation(preparation, issuer.RawData, CoordinatorMigration.Sign(body, issuer), expires, partition);
        return new Message(CoordinatorTopology.RelayReadinessRequest, Id: Certificate.Id(issuer), Target: preparation.Target,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json));
    }

    static Message RelayEditRequest(CoordinatorConfiguration state, X509Certificate2 issuer, CoordinatorRelayEdit edit,
        Guid operation, SignedCoordinatorRelayReadiness? readiness = null)
    {
        var issuerId = Certificate.Id(issuer);
        var intent = new CoordinatorTopologyIntent(state.Cluster, state.Revision, issuerId, operation,
            new(null, null, edit), new CoordinatorRelayEditProof(2, readiness));
        var body = JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-relay-edit-v2", Intent = intent }, App.Json);
        var proof = new SignedCoordinatorTopologyIntent(intent, issuer.RawData, CoordinatorMigration.Sign(body, issuer));
        return new Message(CoordinatorTopology.EditRequest, Id: issuerId, Target: state.Coordinator,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json));
    }

    static void SetDirectTestRoute(Store db, string source, string target) => db.ChangeRoutes(target, _ =>
        [new CachedRoute(target, [source, target], 1, App.Now, 1, 0, 1, true)]);

    static async Task CheckPartitionRelayPreparation(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "relay-component-leader.pfx"));
        using var first = Certificate.Load(Path.Combine(directory, "relay-component-first.pfx"));
        using var second = Certificate.Load(Path.Combine(directory, "relay-component-second.pfx"));
        var candidate = string.CompareOrdinal(Certificate.Id(first), Certificate.Id(second)) < 0 ? first : second;
        var target = candidate == first ? second : first;
        var leaderId = Certificate.Id(leader);
        var candidateId = Certificate.Id(candidate);
        var targetId = Certificate.Id(target);
        using var primary = Create(Path.Combine(directory, "relay-component-leader.db"), leader, [leader, first, second]);
        using var branch = Create(Path.Combine(directory, "relay-component-candidate.db"), candidate, [leader, first, second]);
        using var replica = Create(Path.Combine(directory, "relay-component-target.db"), target, [leader, first, second]);
        var audit = CoordinatorState.Bootstrap(primary, leader, Release);
        CoordinatorState.Activate(primary);
        var ready = CoordinatorState.Complete(primary, leader, audit.Configuration.Revision);
        var baseline = CoordinatorState.SetRelay(primary, leader, ready.Configuration.Revision, leaderId, false);
        foreach (var db in new[] { branch, replica })
        {
            CoordinatorState.Import(db, audit, leaderId);
            CoordinatorState.Activate(db);
            Require(CoordinatorState.Accept(db, baseline), "Scoped relay fixture failed to accept the baseline");
        }
        var ownScope = CoordinatorPartitionState.Observe(replica, target, [candidateId, targetId]);
        var scope = CoordinatorPartitionState.Observe(branch, candidate, [candidateId, targetId]);
        Require(ownScope?.Observation.Candidate == candidateId && scope?.Observation.Candidate == candidateId,
            "Test did not establish a common signed component view");
        var migration = new CoordinatorMigration(replica, target);
        migration.Start();
        var service = new Service(replica, target, 0) { Migration = migration, Topology = new(replica, target) };
        try
        {
            var state = baseline.Configuration;
            var preparation = new CoordinatorRelayPreparation(state.Cluster, state.Revision, candidateId, targetId,
                Guid.NewGuid(), false, CoordinatorPartitionEdits.ScopeDigest(scope!));
            var wrong = await ProbeThroughLoopback(service, candidate, target,
                RelayPreparationRequest(preparation with { Scope = new string('a', 64) }, candidate, scope));
            Require(wrong.Error is not null && CoordinatorTopology.LocalRelayPreference(replica) is null,
                "A scoped coordinator command changed a node from a different scope");
            var expiredCommand = RelayPreparationRequest(preparation, candidate, scope, App.Now - 1_000);
            var expired = await ProbeThroughLoopback(service, candidate, target, expiredCommand);
            var expiredProof = expiredCommand.StoreData!.Value.Deserialize<SignedCoordinatorRelayPreparation>(App.Json)!;
            var editedDeadline = await ProbeThroughLoopback(service, candidate, target, expiredCommand with
            {
                StoreData = JsonSerializer.SerializeToElement(expiredProof with { Expires = App.Now + 45_000 }, App.Json)
            });
            Require(expired.Error is not null && editedDeadline.Error is not null && CoordinatorTopology.LocalRelayPreference(replica) is null,
                "A scoped coordinator command applied with an expired or altered deadline");

            var command = RelayPreparationRequest(preparation, candidate, scope);
            var accepted = await ProbeThroughLoopback(service, candidate, target, command);
            Require(accepted.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json)?.Readiness.Ready == true &&
                CoordinatorTopology.LocalRelayPreference(replica) == preparation && replica.Resolve(targetId)?.RelayEnabled == true,
                "The verified scoped candidate could not prepare a local change without rewriting the signed cluster table");

            var duplicate = await ProbeThroughLoopback(service, candidate, target, command);
            Require(duplicate.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json)?.Readiness.Ready == true,
                "Retry of the currently applied relay setting failed");
            var replacement = preparation with { Operation = Guid.NewGuid(), Enabled = true };
            var replaced = await ProbeThroughLoopback(service, candidate, target, RelayPreparationRequest(replacement, candidate, scope));
            var replay = await ProbeThroughLoopback(service, candidate, target, command);
            Require(replaced.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json)?.Readiness.Ready == true &&
                replay.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json)?.Readiness.Ready == false &&
                CoordinatorTopology.LocalRelayPreference(replica) == replacement,
                "A previously accepted operation overwrote the newer local relay setting in the same revision");
        }
        finally { service.Stop(); }
        Console.WriteLine("PASS: scoped relay commands are bound to the verified temporary coordinator and connected component");
    }

    sealed class RelayLoopbackSession(string source, string destination, Task initiator, Task receiver) : IAsyncDisposable
    {
        internal static async Task<RelayLoopbackSession> Open(X509Certificate2 client, X509Certificate2 server)
        {
            using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var source = Certificate.Id(client);
            var destination = Certificate.Id(server);
            var connecting = Peer.ConnectRaw("127.0.0.1", Certificate.Fingerprint(server), client, budget.Token,
                ((IPEndPoint)listener.LocalEndpoint).Port);
            var socket = await listener.AcceptTcpClientAsync(budget.Token);
            async Task Receive()
            {
                using (socket)
                using (var raw = await Peer.Accept(socket, server))
                {
                    var request = await Peer.Read(raw.Stream, budget.Token);
                    Require(request is { Type: "mux", Name: "service" } && request.Id == source,
                        "Test peer did not request bidirectional PNT multiplexing");
                    await MultiplexPool.Accept(raw, destination, true);
                }
            }
            var receiver = Receive();
            var peer = await connecting;
            try
            {
                await Peer.Send(peer.Stream, new Message("mux", source, Name: "service"), budget.Token);
                Require((await Peer.Read(peer.Stream, budget.Token))?.Type == "mux-ready", "Test peer rejected multiplexing");
                return new RelayLoopbackSession(source, destination, MultiplexPool.Adopt(peer, source), receiver);
            }
            catch
            {
                peer.Dispose();
                socket.Dispose();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            MultiplexPool.CloseLocal(source);
            MultiplexPool.CloseLocal(destination);
            await Task.WhenAll(initiator, receiver).WaitAsync(TimeSpan.FromSeconds(5));
        }
    }
}
