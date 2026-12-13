using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorRolloutHandoffCheck(string Cluster, Guid Authority, string Coordinator, string Node,
    Guid Operation, Guid Revision, string Release, string Target, string Digest, string Status, Guid? Grant,
    int FailedAttempts, string Challenge);
internal sealed record SignedCoordinatorRolloutHandoffCheck(CoordinatorRolloutHandoffCheck Check, byte[] Certificate, byte[] Signature,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] byte[]? HistorySupport = null);

internal sealed partial class CoordinatorTopology
{
    internal const string RolloutCheckRequest = "coordinator-rollout-handoff-check";
    internal const string RolloutStageRequest = "coordinator-rollout-handoff-stage";
    internal const string RolloutActivateRequest = "coordinator-rollout-handoff-activate";
    internal const string RolloutCancelRequest = "local-coordinator-rollout-handoff-cancel";
    const string RolloutCheckReply = "coordinator-rollout-handoff-checked";
    const string RolloutHandoffReply = "coordinator-rollout-handoff-receipt";

    internal async Task<Message> CheckRolloutHandoff(Message request, CoordinatorMigration migration, StorageControl? storage,
        ComponentCache components, CancellationToken token)
    {
        try
        {
            if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } state ||
                request.Target != self || request.Id != state.Coordinator ||
                request.StoreData?.Deserialize<CoordinatorRolloutHandoffCheck>(App.Json) is not { } check ||
                check.Cluster != state.Cluster || check.Authority != state.Revision || check.Coordinator != state.Coordinator ||
                check.Node != self || !ValidChallenge(check.Challenge) || storage is null)
                throw new IOException("Узел не подтвердил совместимость с передачей плана и локальную подготовку.");

            await CheckHandoffFiles(check, storage, components, token);
            var signed = new SignedCoordinatorRolloutHandoffCheck(check, identity.RawData,
                CoordinatorMigration.Sign(CheckBytes(check), identity), CoordinatorMigration.Sign(HistoryCapabilityBytes(check), identity));
            return new Message(RolloutCheckReply, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or ArgumentException or
            UnauthorizedAccessException or JsonException)
        {
            return new Message(RolloutCheckReply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message);
        }
    }

    internal void CancelRolloutHandoff(CoordinatorMigration migration)
    {
        if (!migration.SystemWrites || CoordinatorRolloutHandoffState.Pending(db) is not { } intent ||
            !CoordinatorRolloutHandoffState.Cancel(db, identity, intent.ProposedAuthority))
            throw new IOException("Нет ожидающей передачи, которую ещё можно отменить.");
    }

    internal Message ReceiveRolloutHandoff(Message request, CoordinatorMigration migration)
    {
        try
        {
            if (request.Target != self || !ValidChallenge(request.Secret))
                throw new IOException("Некорректное назначение передачи плана обновления.");
            if (request.Type == RolloutStageRequest &&
                request.StoreData?.Deserialize<SignedCoordinatorRolloutCheckpoint>(App.Json) is { Checkpoint: { Intent: { } intent } } checkpoint &&
                intent.From == request.Id && intent.To == self && CoordinatorRolloutRuntime.IsPreparedForHandoff(db, checkpoint.Checkpoint.Plan, self))
            {
                CoordinatorRolloutHandoffState.SaveStage(db, identity, checkpoint);
                return HandoffReceipt(request, intent.ProposedAuthority, intent.Operation, CoordinatorRolloutHandoffState.Digest(checkpoint), "staged");
            }
            if (request.Type == RolloutActivateRequest &&
                request.StoreData?.Deserialize<CoordinatorRolloutCommitNotice>(App.Json) is
                    { Authority: { Configuration: { } incoming, Authority.Rollout: { } marker } } notice && incoming.Coordinator == self)
            {
                if (request.Id is null || !incoming.Members.Any(member => member.Node == request.Id))
                    throw new UnauthorizedAccessException("Узел не входит в подтверждённый состав PNT.");
                var activated = CoordinatorRolloutHandoffState.Activate(db, identity, notice);
                migration.Refresh();
                return HandoffReceipt(request, activated.Configuration.Revision, marker.Operation, notice.CheckpointDigest, "activated");
            }
            throw new IOException("Назначение или подготовка передачи плана не подтверждена.");
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        {
            return new Message(RolloutHandoffReply, Id: self, RequestId: request.RequestId,
                Name: error is CoordinatorRolloutHandoffMissingStageException ? "stage-required" : null,
                Error: error.GetBaseException().Message);
        }
    }

    Message HandoffReceipt(Message request, Guid revision, Guid operation, string digest, string phase)
    {
        var receipt = new CoordinatorRolloutHandoffReceipt(revision, operation, digest, self, phase, request.Secret!);
        var signed = new SignedCoordinatorRolloutHandoffReceipt(receipt, identity.RawData,
            CoordinatorMigration.Sign(CoordinatorRolloutHandoffState.ReceiptBytes(receipt), identity));
        return new Message(RolloutHandoffReply, Id: self, RequestId: request.RequestId,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
    }

    async Task AdvanceRolloutHandoff(CoordinatorMigration migration, StorageControl storage, ComponentCache components,
        RouteTransport routing, CancellationToken token)
    {
        if (CoordinatorRolloutHandoffState.PendingActivation(db) is { } activation)
        {
            await DeliverActivation(activation, routing, token);
            return;
        }
        if (!migration.SystemWrites || migration.Current?.Configuration is not { } state ||
            CoordinatorRolloutHandoffState.Pending(db) is not { } intent) return;
        if (CoordinatorRolloutState.Load(db) is { Phase: CoordinatorRolloutState.Completing or CoordinatorRolloutState.Ready
            or CoordinatorRolloutState.AuditAdministrator } final && final.Id == intent.Operation)
        {
            if (CoordinatorRolloutHandoffState.Cancel(db, identity, intent.ProposedAuthority))
                Console.Error.WriteLine("pnt: план перешёл к завершению до передачи. Полномочия сохранены за действующим координатором.");
            return;
        }
        if (CoordinatorRolloutHandoffState.Checkpoint(db, identity, intent) is not { } checkpoint) return;

        if (await RequireHandoffPeers(checkpoint.Checkpoint, state, storage, components, routing, token))
        {
            if (CoordinatorRolloutHandoffState.Checkpoint(db, identity, intent, includeHistory: true) is not { } withHistory) return;
            checkpoint = withHistory;
        }
        var successor = state.Members.Single(member => member.Node == intent.To);
        var staged = await ConfirmReceipt(successor, RolloutStageRequest, checkpoint, intent,
            CoordinatorRolloutHandoffState.Digest(checkpoint), "staged", routing, token);
        var committed = CoordinatorRolloutHandoffState.Commit(db, identity, checkpoint, staged);
        migration.Refresh();
        await DeliverActivation(committed, routing, token);
    }

    async Task DeliverActivation(CoordinatorRolloutActivation activation, RouteTransport routing, CancellationToken token)
    {
        var intent = activation.Checkpoint.Checkpoint.Intent;
        var successor = activation.Authority.Configuration.Members.Single(member => member.Node == intent.To);
        var digest = CoordinatorRolloutHandoffState.Digest(activation.Checkpoint);
        var notice = new CoordinatorRolloutCommitNotice(activation.Authority, digest);
        try { await ConfirmReceipt(successor, RolloutActivateRequest, notice, intent, digest, "activated", routing, token); }
        catch (CoordinatorRolloutHandoffMissingStageException)
        {
            await ConfirmReceipt(successor, RolloutStageRequest, activation.Checkpoint, intent, digest, "staged", routing, token);
            await ConfirmReceipt(successor, RolloutActivateRequest, notice, intent, digest, "activated", routing, token);
        }
        CoordinatorRolloutHandoffState.Acknowledge(db, intent.ProposedAuthority);
    }

    async Task<SignedCoordinatorRolloutHandoffReceipt> ConfirmReceipt<T>(CoordinatorMember member, string request,
        T payload, CoordinatorRolloutHandoffIntent intent, string digest, string phase, RouteTransport routing, CancellationToken token)
    {
        var challenge = Guid.NewGuid().ToString("N");
        var reply = await SendHandoff(member, request, payload, routing, token, challenge);
        var expected = new CoordinatorRolloutHandoffReceipt(intent.ProposedAuthority, intent.Operation, digest, member.Node, phase, challenge);
        if (reply.Type != RolloutHandoffReply ||
            reply.StoreData?.Deserialize<SignedCoordinatorRolloutHandoffReceipt>(App.Json) is not { } signed || signed.Receipt != expected ||
            !CoordinatorMigration.Verify(CoordinatorRolloutHandoffState.ReceiptBytes(expected), member.Node, member.Fingerprint,
                signed.Certificate, signed.Signature))
            throw new IOException("Преемник не подтвердил точный снимок передаваемого плана обновления.");
        return signed;
    }

    internal async Task RunRolloutHandoff(CoordinatorMigration migration, StorageControl storage, ComponentCache components,
        RouteTransport routing, CancellationToken token)
    {
        string? previousError = null;
        try
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await AdvanceRolloutHandoff(migration, storage, components, routing, token);
                    previousError = null;
                }
                catch (Exception error) when (!token.IsCancellationRequested)
                {
                    var detail = error.GetBaseException().Message;
                    if (detail != previousError) Console.Error.WriteLine("pnt: передача плана обновления: " + detail);
                    previousError = detail;
                }
                await Task.Delay(TimeSpan.FromSeconds(5), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    async Task<bool> RequireHandoffPeers(CoordinatorRolloutCheckpoint checkpoint, CoordinatorConfiguration state,
        StorageControl storage, ComponentCache components, RouteTransport routing, CancellationToken token)
    {
        using var parallel = new SemaphoreSlim(8);
        var checkedNodes = await Task.WhenAll(checkpoint.Plan.Members.Select(async participant =>
        {
            await parallel.WaitAsync(token);
            try
            {
                var node = state.Members.Single(member => member.Node == participant.Node);
                var check = new CoordinatorRolloutHandoffCheck(state.Cluster, state.Revision, self, participant.Node,
                    checkpoint.Plan.Id, checkpoint.Plan.Revision, checkpoint.Plan.Release, participant.Target, participant.Sha256,
                    participant.Status, participant.Grant, participant.FailedAttempts, Guid.NewGuid().ToString("N"));
                try
                {
                    if (node.Node == self)
                    {
                        await CheckHandoffFiles(check, storage, components, token);
                        return (node.Node, History: true, Error: (string?)null);
                    }
                    var reply = await SendHandoff(node, RolloutCheckRequest, check, routing, token);
                    if (reply.Type != RolloutCheckReply ||
                        reply.StoreData?.Deserialize<SignedCoordinatorRolloutHandoffCheck>(App.Json) is not { } proof || proof.Check != check ||
                        !CoordinatorMigration.Verify(CheckBytes(check), node.Node, node.Fingerprint, proof.Certificate, proof.Signature))
                        throw new IOException("Узел не подтвердил точные параметры проверенного комплекта.");
                    var history = node.Node == checkpoint.Intent.To && proof.HistorySupport is { } signature &&
                        CoordinatorMigration.Verify(HistoryCapabilityBytes(check), node.Node, node.Fingerprint, proof.Certificate, signature);
                    return (node.Node, History: history, Error: (string?)null);
                }
                catch (Exception error) when (!token.IsCancellationRequested && error is IOException or InvalidDataException or TimeoutException
                    or UnauthorizedAccessException or OperationCanceledException or System.Net.Sockets.SocketException or
                    System.Security.Authentication.AuthenticationException or JsonException)
                { return (node.Node, History: false, Error: error.GetBaseException().Message); }
            }
            finally { parallel.Release(); }
        }));
        var missing = checkedNodes.Where(result => result.Error is not null).ToArray();
        if (missing.Length != 0)
            throw new IOException($"Проверку передачи ещё не подтвердили {missing.Length} узлов. {string.Join(" | ", missing.Take(4).Select(result => $"{result.Node} {result.Error}"))}");
        return checkedNodes.Single(node => node.Node == checkpoint.Intent.To).History;
    }

    async Task CheckHandoffFiles(CoordinatorRolloutHandoffCheck check, StorageControl storage, ComponentCache components, CancellationToken token)
    {
        if (!storage.AuditReady(token)) throw new IOException("Хранилище ещё не подтвердило аудит обновления.");
        var spec = new CoordinatorUpdatePackageSpec(check.Operation, check.Revision, check.Release, check.Target, check.Digest);
        await CoordinatorRolloutRuntime.VerifyHandoffFiles(db, components, spec, check.Status, check.Grant, check.FailedAttempts, token);
    }

    async Task<Message> SendHandoff<T>(CoordinatorMember member, string type, T payload, RouteTransport routing,
        CancellationToken token, string? challenge = null)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        var timeout = type == RolloutCheckRequest ? TimeSpan.FromMinutes(2) : ProbeTimeout;
        budget.CancelAfter(timeout);
        using var peer = await routing.Connect(member.Node, cancellation: budget.Token);
        var task = await RouteTransport.SendTask(peer, new Message(type, Id: self, Target: member.Node, Secret: challenge,
            StoreData: JsonSerializer.SerializeToElement(payload, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, task.RequestId, timeout, budget.Token);
        if (reply.Id == member.Node && reply.Type == RolloutHandoffReply && type == RolloutActivateRequest && reply.Name == "stage-required")
            throw new CoordinatorRolloutHandoffMissingStageException();
        if (reply.Id != member.Node || reply.Error is not null)
            throw new IOException(reply.Error ?? "Ответ о передаче плана получен от другого узла.");
        return reply;
    }

    static bool ValidChallenge(string? challenge) => challenge is { Length: 32 } && challenge.All(char.IsAsciiHexDigitLower);

    static byte[] CheckBytes(CoordinatorRolloutHandoffCheck check) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rollout-handoff-check-v1", Check = check }, App.Json);

    static byte[] HistoryCapabilityBytes(CoordinatorRolloutHandoffCheck check) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rollout-history-capability-v1", Check = check }, App.Json);
}
