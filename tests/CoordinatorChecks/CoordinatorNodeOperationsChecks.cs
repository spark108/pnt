using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Pnt;

static partial class CoordinatorChecks
{
    static async Task CheckNodeOperations(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "operations-leader.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "operations-follower.pfx"));
        using var requester = Certificate.Load(Path.Combine(directory, "operations-requester.pfx"));
        var leaderId = Certificate.Id(leader);
        var followerId = Certificate.Id(follower);
        var requesterId = Certificate.Id(requester);
        using var primary = Create(Path.Combine(directory, "operations-primary.db"), leader, [leader, follower, requester]);
        using var replica = Create(Path.Combine(directory, "operations-replica.db"), follower, [leader, follower, requester]);
        using var observer = Create(Path.Combine(directory, "operations-observer.db"), requester, [leader, follower, requester]);
        var audit = CoordinatorState.Bootstrap(primary, leader, Release);
        CoordinatorState.Import(replica, audit, leaderId);
        CoordinatorState.Import(observer, audit, leaderId);
        Require(CoordinatorState.Activate(primary) && CoordinatorState.Activate(replica) && CoordinatorState.Activate(observer),
            "Node operation fixtures did not activate");
        var authority = CoordinatorState.Complete(primary, leader, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(replica, authority) && CoordinatorState.Accept(observer, authority),
            "Operation target or observer did not accept coordinator");
        try
        {
            CoordinatorState.PrepareDeparture(replica);
            throw new Exception("A mixed-version roster allowed a membership change left unreadable by old nodes");
        }
        catch (IOException) { }
        foreach (var database in new[] { primary, replica, observer })
            foreach (var member in database.Nodes())
                database.Put(member with { SupportsCoordinatedDeparture = true, Version = member.Version + 1 });
        var savedOwn = replica.Self()!;
        await replica.MergeState(new("sync", requesterId, Nodes:
            [savedOwn with { Name = "forged name", Updating = true, SupportsCoordinatedDeparture = false, Version = savedOwn.Version + 1 }]));
        Require(replica.Self() is { SupportsCoordinatedDeparture: true, Updating: false } own && own.Name == savedOwn.Name,
            "Peer gossip changed locally controlled properties");
        var state = authority.Configuration;
        var accepted = new List<CoordinatorNodeOperationReport>();
        var calls = new List<CoordinatorNodeOperation>();
        var rejectReports = false;
        var dropDepartureAck = false;
        var fetchedDeparture = 0;
        var storageDirectory = Directory.CreateDirectory(Path.Combine(directory, "operations-storage")).FullName;
        using var storage = new StorageControl(storageDirectory, followerId, follower, installationDirectory: storageDirectory);
        var coordinator = new CoordinatorNodeOperations(primary, leader, new(primary, leader), new(primary, leader),
            (_, _) => throw new Exception("The coordinator unexpectedly executed the target's operation"),
            reportReceived: (proof, _) =>
            {
                if (rejectReports) throw new IOException("Temporary report error");
                Require(CoordinatorNodeOperations.VerifyReport(proof, followerId, Certificate.Fingerprint(follower)), "Unverified report callback");
                if (proof.Report.Kind == NodeManagement.LeaveOperation)
                    CoordinatorState.CommitDeparture(primary, leader, proof);
                accepted.Add(proof.Report);
                return Task.CompletedTask;
            }, allowLocalReport: kind => kind == "test-report");
        var target = new CoordinatorNodeOperations(replica, follower, new(replica, follower), new(replica, follower),
            (operation, token) =>
            {
                Require(operation.Target == followerId && operation.RequestId != Guid.Empty,
                    "The target did not get the authorized operation context");
                if (operation.Kind is NodeManagement.LeaveOperation or NodeManagement.MaintenanceOperation)
                    return NodeManagement.ApplyOperation(replica, operation, (_, _) => throw new Exception("The operation did not use reboot"));
                if (operation.Kind == WebStorage.ReadOperation)
                    return Task.FromResult<JsonElement?>(storage.ReadWebStorage(operation.Payload!.Value.Deserialize<WebStorageRead>(App.Json)!, token));
                if (operation.Kind == WebStorage.Operation)
                    return storage.ApplyWebStorage(operation.Payload, null, token);
                Require(operation.Kind == "test-operation", "Unexpected typed operation reached the target");
                calls.Add(operation);
                if (operation.Payload?.GetString() == "failure") throw new IOException("Requested test operation could not apply");
                return Task.FromResult(operation.Payload);
            }, allowLocalReport: kind => kind == "test-report", fetchDeparture: (issuer, operation, _) =>
            {
                ++fetchedDeparture;
                var published = CoordinatorState.Load(primary);
                Require(issuer == leaderId && published is not null &&
                    CoordinatorState.MayFetchDeparture(published, followerId, Certificate.Fingerprint(follower), operation),
                    "Lost acknowledgement could not be recovered through the departed identity's signed state");
                return Task.FromResult(published);
            });

        var untrusted = OperationApply(state, requester, requesterId, followerId, Guid.NewGuid(), "forged coordinator");
        Require((await target.Receive(untrusted, default)).Error is not null && calls.Count == 0,
            "An ordinary participant instructed another node to mutate its state");
        try
        {
            await target.ReportLocal(NodeManagement.LeaveOperation, null, default);
            throw new Exception("A standalone report forged a voluntary departure");
        }
        catch (ArgumentException) { }

        async Task RoutedNodeOperation(Stream stream, string fingerprint, string sender)
        {
            var open = await Peer.Read(stream);
            Require(open is { Type: "route-open", Hops.Length: 2 } && open.Hops[0] == sender, "Wrong node operation route");
            await Peer.Send(stream, new("ready", RequestId: open!.RequestId, Hops: open.Hops));
            var request = await Peer.Read(stream) ?? throw new IOException("Missing node operation");
            Require(request.Id == sender, "Node operation was redirected to an unverified signer");
            if (request.Type == CoordinatorNodeOperations.ApplyRequest)
            {
                var response = await target.Receive(request, default);
                if (response.StoreData is { } body && body.GetProperty("value") is { ValueKind: JsonValueKind.String } value &&
                    value.GetString() == "tampered")
                {
                    var changed = JsonNode.Parse(body.GetRawText())!.AsObject();
                    changed["value"] = "different";
                    response = response with { StoreData = JsonSerializer.SerializeToElement(changed, App.Json) };
                }
                await Peer.Send(stream, response);
            }
            else if (request.Type == CoordinatorNodeOperations.ReportRequest)
            {
                var response = await coordinator.Receive(request, default);
                if (!dropDepartureAck || response.Coordinator is null) await Peer.Send(stream, response);
            }
            else throw new IOException("Unexpected node operation");
        }

        MultiplexPool.Register(leaderId, RoutedNodeOperation);
        MultiplexPool.Register(followerId, RoutedNodeOperation);
        await using var multiplex = await RelayLoopbackSession.Open(leader, follower);
        SetDirectTestRoute(primary, leaderId, followerId);
        SetDirectTestRoute(replica, followerId, leaderId);

        var requested = OperationSubmit(state, requester, followerId, "remote");
        var result = await coordinator.Receive(requested, default);
        Require(result.Error is null && result.StoreData?.GetProperty("value").GetString() == "remote" &&
            calls.Count == 1 && calls[0].Actor == requesterId && accepted.Count == 1,
            "Coordinator did not confirm a remote operation with its target's authenticated outcome");
        var replay = await coordinator.Receive(requested, default);
        Require(replay.Error is null && calls.Count == 1 && accepted.Count == 1, "Retry executed or recorded the operation twice");

        var modified = await coordinator.Receive(OperationSubmit(state, requester, followerId, "tampered"), default);
        Require(modified.Error is not null && calls.Count == 2 && accepted.Count == 1,
            "The coordinator accepted a tampered response from the execution channel");

        rejectReports = true;
        var local = await target.Command(new(CoordinatorNodeOperations.LocalRequest, Name: "test-operation",
            StoreData: JsonSerializer.SerializeToElement("local")), default);
        Require(local is { Error: null, Name: "report-pending" } && calls.Count == 3 && calls[^1].Actor == followerId && accepted.Count == 1,
            "An unavailable coordinator prevented a local change or the CLI hid its queued report");
        rejectReports = false;
        await target.FlushPending(default);
        Require(calls.Count == 3 && accepted.Count == 3 && accepted.Count(report => report.Node == followerId) == 3,
            "Queued target reports did not recover delivery without executing the operation again");

        var failed = await coordinator.Receive(OperationSubmit(state, requester, followerId, "failure"), default);
        Require(failed is { Error: null, StoreData: { } data } && data.GetProperty("failure").GetString() == "Requested test operation could not apply" &&
            accepted[^1].Error == "Операция завершилась ошибкой.", "A failed operation was accepted as success or leaked error details into reports");
        Require(await target.ReportLocal("test-report", JsonSerializer.SerializeToElement("status"), default) &&
            accepted[^1] is { Revision: null, Details: { } details } && details.GetString() == "status", "Standalone local report was lost");
        Console.WriteLine("PASS: signed node operations enforce coordinator authority, target confirmation, replay fencing, durable reports and redacted failures");

        replica.ChangeOwnNode(node => node with { Updating = true, UpdatingSince = App.Now });
        var lease = new LocalCoordinatorRollout(Guid.NewGuid(), App.Now, state.Revision, Release, "linux-x64-debian13",
            new string('a', 64), Release, CoordinatorRolloutRuntime.AuditUpdate, true, true);
        replica.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(lease, App.Json));
        var maintenance = new Message(CoordinatorNodeOperations.LocalRequest, Name: NodeManagement.MaintenanceOperation);
        var done = maintenance with { StoreData = JsonSerializer.SerializeToElement(false) };
        Require((await target.Command(maintenance with { StoreData = JsonSerializer.SerializeToElement(true) }, default)).Error is not null &&
            (await target.Command(done with { Target = leaderId }, default)).Error is not null,
            "Update audit admitted new maintenance or a remote maintenance operation");
        rejectReports = true;
        var ended = await target.Command(done, default);
        Require(ended is { Error: null, Name: "report-pending" } && replica.Self() is { Updating: false, UpdatingSince: 0 } &&
            CoordinatorRolloutRuntime.LocalMode(replica) == CoordinatorRolloutRuntime.AuditUpdate &&
            CoordinatorRolloutRuntime.LocalVpnRestricted(replica),
            "Local maintenance cleanup failed during update audit or changed its restrictions");
        rejectReports = false;
        await target.FlushPending(default);
        Require(accepted[^1] is { Node: var reportedNode, Kind: NodeManagement.MaintenanceOperation, Error: null } &&
            reportedNode == followerId, "The coordinator did not receive the signed local maintenance report");
        replica.WriteCoordinatorRolloutNode("coordinator:local-rollout", "null");
        Console.WriteLine("PASS: local maintenance cleanup preserves rollout audit and reports through the coordinator");

        var volumes = await coordinator.Submit(new(followerId, WebStorage.ReadOperation,
            JsonSerializer.SerializeToElement(new WebStorageRead("volumes"), App.Json)), default);
        Require(volumes?.GetProperty("volumes").EnumerateArray().Any(volume => volume.GetProperty("node").GetString() == followerId) == true,
            "Signed Storage volume read did not return the selected node's data");
        await coordinator.Submit(new(followerId, WebStorage.Operation,
            JsonSerializer.SerializeToElement(new WebStorageMutation("balance", Mode: "most-free"), App.Json)), default);
        var savedVolumes = await coordinator.Submit(new(followerId, WebStorage.ReadOperation,
            JsonSerializer.SerializeToElement(new WebStorageRead("volumes"), App.Json)), default);
        Require(savedVolumes?.GetProperty("balance").GetString() == "most-free",
            "Signed Storage operation did not change the selected node's balance mode");
        Console.WriteLine("PASS: remote Storage reads and changes travel over authenticated coordinator operations");

        dropDepartureAck = true;
        var removed = await coordinator.Receive(OperationSubmit(state, requester, followerId, null, NodeManagement.LeaveOperation), default);
        var final = CoordinatorState.Load(primary)!;
        Require(removed is { Error: null } && accepted[^1] is { Kind: NodeManagement.LeaveOperation, Error: null } && fetchedDeparture == 1 &&
            CoordinatorState.HasDeparture(final, followerId, accepted[^1].Id) && CoordinatorState.VerifyPartitionBaseline(final) &&
            primary.Resolve(followerId) is null && replica.Self()?.Removed == true && replica.Get("left") == "1" &&
            CoordinatorState.Accept(observer, final) && observer.Resolve(followerId) is null,
            "The coordinator, departing target and observer disagreed after a lost departure acknowledgement: " + removed.Error);
        Console.WriteLine("PASS: signed coordinated departure, lost acknowledgement recovery, local exit and roster convergence");
    }

    static Message OperationSubmit(CoordinatorConfiguration state, X509Certificate2 requester, string target, string? detail,
        string kind = "test-operation")
    {
        var intent = NodeOperationIntent(state, state.Coordinator, Certificate.Id(requester), target, Guid.NewGuid(), detail, kind);
        return new(CoordinatorNodeOperations.SubmitRequest, Id: Certificate.Id(requester), Target: state.Coordinator,
            StoreData: JsonSerializer.SerializeToElement(new { Intent = intent, Certificate = requester.RawData,
                Signature = SignOperationWire("pnt-node-operation-intent-v1", intent, requester) }, App.Json));
    }

    static Message OperationApply(CoordinatorConfiguration state, X509Certificate2 issuer, string requester, string target, Guid id, string detail)
    {
        var signer = Certificate.Id(issuer);
        var instruction = new { Intent = NodeOperationIntent(state, signer, requester, target, id, detail), Scope = (string?)null, Expires = App.Now + 45_000 };
        return new(CoordinatorNodeOperations.ApplyRequest, Id: signer, Target: target,
            StoreData: JsonSerializer.SerializeToElement(new { Instruction = instruction, Partition = (object?)null, Certificate = issuer.RawData,
                Signature = SignOperationWire("pnt-node-operation-instruction-v1", instruction, issuer) }, App.Json));
    }

    static object NodeOperationIntent(CoordinatorConfiguration state, string coordinator, string requester, string target, Guid id, string? detail,
        string kind = "test-operation") =>
        new { Id = id, state.Cluster, state.Revision, Coordinator = coordinator, Requester = requester, Expires = App.Now + 45_000,
            Operation = new CoordinatorNodeOperation(target, kind, detail is null ? null : JsonSerializer.SerializeToElement(detail)) };

    static byte[] SignOperationWire<T>(string purpose, T value, X509Certificate2 identity) =>
        CoordinatorMigration.Sign(JsonSerializer.SerializeToUtf8Bytes(new { Purpose = purpose, Value = value }, App.Json), identity);
}
