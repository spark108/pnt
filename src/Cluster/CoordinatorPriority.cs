using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Cli;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Cluster;

internal sealed record CoordinatorParentEdit(string Child, string? Parent, string? ExpectedParent);
internal sealed record CoordinatorRelayEdit(string Node, bool Enabled);
internal sealed record CoordinatorRelayEditProof(int Protocol, SignedCoordinatorRelayReadiness? Readiness);
internal sealed record CoordinatorTopologyEdit(CoordinatorPriorityMove? Rank, CoordinatorParentEdit? Placement,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRelayEdit? Relay = null);
internal sealed record CoordinatorTopologyIntent(string Cluster, Guid Revision, string Sender, Guid Nonce, CoordinatorTopologyEdit Edit,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRelayEditProof? RelayProof = null);
internal sealed record SignedCoordinatorTopologyIntent(CoordinatorTopologyIntent Intent, byte[] Certificate, byte[] Signature);

internal sealed partial class CoordinatorTopology
{
    internal const string LocalPriorityRequest = "local-coordinator-priority";
    internal const string LocalPlacementRequest = "local-coordinator-placement";
    internal const string LocalRelayRequest = "local-coordinator-relay-v2";
    internal const string EditRequest = "coordinator-topology-edit";
    const string EditReply = "coordinator-topology-edit-result";
    const int RelayEditProtocol = 2;

    internal Task<bool> Place(string[] selectors, CoordinatorMigration migration, StorageControl storage,
        RouteTransport routing, CancellationToken token)
    {
        if (selectors.Length != 3) throw new ArgumentException("Укажите ID узла и две соседние позиции.");
        var ids = selectors.Select(selector => db.Resolve(selector)?.Id ??
            throw new IOException($"Участник PNT не найден: {selector}.")).ToArray();
        return Edit(new(new(ids[0], ids[1], ids[2]), null), migration, storage, routing, token);
    }

    internal async Task<bool> Edit(CoordinatorTopologyEdit edit, CoordinatorMigration migration, StorageControl storage,
        RouteTransport routing, CancellationToken token)
    {
        if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } state || !ValidEdit(edit))
            throw new IOException("Изменение топологии требует действующего координатора и корректной команды.");
        if (edit.Relay is not null) DemandRelayEditing();
        if (state.Coordinator == self)
        {
            if (edit.Relay is not { } localRelay) return Apply(migration, state, edit).Configuration.Revision != state.Revision;
            var operation = Guid.NewGuid();
            var proof = PrepareOwnRelay(state, self, null, localRelay, operation);
            (SignedCoordinatorConfiguration State, SignedCoordinatorRelayReadiness Proof) result;
            try { result = await ApplyRelay(migration, state, localRelay, operation, proof, routing, token); }
            catch (Exception error) when (ReportLocalRelayFailure(proof, token)) { throw LocalRelayFailure(error); }
            DemandRelayReady(result.Proof.Readiness);
            return result.State.Configuration.Revision != state.Revision;
        }
        if (CoordinatorPartitionState.Load(db) is { } partition && partition.Observation.Revision == state.Revision)
        {
            if (edit.Relay is { } relay) return await EditPartitionRelay(partition, relay, migration, storage, routing, token);
            if (edit.Rank is { } rank) return await EditPartitionRank(partition, rank, migration, storage, routing, token);
        }

        var nonce = Guid.NewGuid();
        var relayProof = edit.Relay is { } relayEdit ? PrepareOwnRelay(state, state.Coordinator, null, relayEdit, nonce) : null;
        var request = new CoordinatorTopologyIntent(state.Cluster, state.Revision, self, nonce, edit, relayProof);
        (bool Changed, CoordinatorRelayReadiness? Readiness) response;
        try { response = await SendEdit(request, state, migration, storage, routing, token); }
        catch (Exception error) when (ReportLocalRelayFailure(relayProof, token)) { throw LocalRelayFailure(error); }
        DemandRelayReady(response.Readiness);
        return response.Changed;
    }

    async Task<(bool Changed, CoordinatorRelayReadiness? Readiness)> SendEdit(CoordinatorTopologyIntent request,
        CoordinatorConfiguration state, CoordinatorMigration migration, StorageControl storage, RouteTransport routing, CancellationToken token)
    {
        var edit = request.Edit;
        var signed = new SignedCoordinatorTopologyIntent(request, identity.RawData, CoordinatorMigration.Sign(EditBytes(request), identity));
        var coordinator = state.Members.Single(member => member.Node == state.Coordinator);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(request.RelayProof is null ? 25 : 70));
        using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
        var task = await RouteTransport.SendTask(peer, new Message(EditRequest, Id: self, Target: coordinator.Node,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(request.RelayProof is null ? 8 : 36), budget.Token);
        if (reply.Type != EditReply || reply.Id != coordinator.Node || reply.Error is not null ||
            reply.Coordinator is not { Configuration: { } updated } stateReply)
            throw new IOException(reply.Error ?? "Координатор не подтвердил изменение топологии.");
        var readiness = edit.Relay is { } relay ? VerifyRelayReadiness(
            reply.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json), state, coordinator.Node, null, relay, request.Nonce) : null;
        var appliedEdit = edit.Relay is { } requestedRelay && readiness is not null
            ? edit with { Relay = requestedRelay with { Enabled = readiness.Ready && requestedRelay.Enabled } }
            : edit;
        if (updated.Revision == state.Revision && Applied(state, appliedEdit)) return (false, readiness);
        if (updated.Previous != state.Revision || updated.Coordinator != state.Coordinator || !Applied(updated, appliedEdit) ||
            edit.Rank is not null && stateReply.Authority?.Move != edit.Rank ||
            edit.Placement is { } placement && stateReply.Authority?.ParentMove != new CoordinatorParentMove(placement.Child, placement.Parent) ||
            appliedEdit.Relay is { } requested && (stateReply.Authority?.Relay?.Node != requested.Node || stateReply.Authority?.Relay?.Enabled != requested.Enabled))
            throw new IOException("Ответ координатора относится к другому изменению топологии.");
        migration.Accept(stateReply, storage);
        if (migration.Current?.Configuration.Revision != updated.Revision)
            throw new IOException("Подписанная таблица не принята.");
        return (true, readiness);
    }

    internal async Task<Message> ReceiveEdit(Message message, CoordinatorMigration migration, StorageControl? storage,
        RouteTransport routing, CancellationToken token)
    {
        try
        {
            if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } state ||
                state.Coordinator != self || !migration.SystemWrites || message.Target != self ||
                message.StoreData?.Deserialize<SignedCoordinatorTopologyIntent>(App.Json) is not { Intent: { } request } proof ||
                request.Cluster != state.Cluster || request.Revision != state.Revision || request.Nonce == Guid.Empty ||
                request.Sender != message.Id || !ValidEdit(request.Edit) ||
                (request.Edit.Relay is { } requested ? !ValidRelayProof(request.RelayProof, request.Sender, requested) : request.RelayProof is not null) ||
                state.Members.FirstOrDefault(member => member.Node == request.Sender) is not { } sender ||
                db.Resolve(sender.Node)?.Cert != sender.Fingerprint ||
                !CoordinatorMigration.Verify(EditBytes(request), sender.Node, sender.Fingerprint, proof.Certificate, proof.Signature))
                throw new UnauthorizedAccessException("Изменение топологии не подписано участником для действующего координатора PNT.");
            if (request.Edit.Relay is { } relay)
            {
                var prepared = await ApplyRelay(migration, state, relay, request.Nonce, request.RelayProof!, routing, token);
                return new Message(EditReply, Id: self, RequestId: message.RequestId, Coordinator: prepared.State,
                    StoreData: JsonSerializer.SerializeToElement(prepared.Proof, App.Json));
            }
            return new Message(EditReply, Id: self, RequestId: message.RequestId, Coordinator: Apply(migration, state, request.Edit));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(EditReply, Id: self, RequestId: message.RequestId, Error: error.GetBaseException().Message); }
    }

    CoordinatorRelayEditProof PrepareOwnRelay(CoordinatorConfiguration state, string coordinator, string? scope,
        CoordinatorRelayEdit edit, Guid operation) => new(RelayEditProtocol,
        edit.Node == self ? LocalRelayReadiness(state, coordinator, scope, edit, operation) : null);

    static bool ValidRelayProof(CoordinatorRelayEditProof? proof, string sender, CoordinatorRelayEdit edit) =>
        proof is { Protocol: RelayEditProtocol } && (proof.Readiness is not null) == (sender == edit.Node);

    async Task<SignedCoordinatorRelayReadiness> ConfirmRelay(CoordinatorConfiguration state, string? scope, CoordinatorRelayEdit relay,
        Guid operation, CoordinatorRelayEditProof proof, RouteTransport routing, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        DemandRelayEditing();
        SignedCoordinatorRelayReadiness receipt;
        try { receipt = proof.Readiness ?? await RequestRelayReadiness(state, relay, operation, routing, token, scope); }
        catch (Exception error) when (!token.IsCancellationRequested && error is OperationCanceledException or TimeoutException or
            System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException)
        {
            throw new IOException("Не получено подписанное подтверждение готовности реле PNT. " + error.GetBaseException().Message);
        }
        VerifyRelayReadiness(receipt, state, self, scope, relay, operation);
        token.ThrowIfCancellationRequested();
        DemandRelayEditing();
        return receipt;
    }

    async Task<(SignedCoordinatorConfiguration State, SignedCoordinatorRelayReadiness Proof)> ApplyRelay(CoordinatorMigration migration,
        CoordinatorConfiguration state, CoordinatorRelayEdit relay, Guid operation, CoordinatorRelayEditProof proof,
        RouteTransport routing, CancellationToken token)
    {
        var receipt = await ConfirmRelay(state, null, relay, operation, proof, routing, token);
        var updated = migration.SetRelay(state.Revision, relay.Node, receipt.Readiness.Ready && relay.Enabled);
        return (updated, receipt);
    }

    void DemandRelayEditing()
    {
        if (!RelayPreparationAllowed()) throw new IOException("Изменение реле приостановлено на время обновления PNT.");
    }

    static void DemandRelayReady(CoordinatorRelayReadiness? readiness, bool partition = false)
    {
        if (readiness is { Ready: false } rejected)
        {
            var scope = partition ? "в журнале связной части PNT" : "в подписанной таблице PNT";
            throw new IOException($"Узел не подтвердил готовность реле. Опубликован резервный режим {scope}. " + CliOutput.Clean(rejected.Error!));
        }
    }

    static bool ReportLocalRelayFailure(CoordinatorRelayEditProof? proof, CancellationToken token) =>
        proof?.Readiness?.Readiness.Ready == true && !token.IsCancellationRequested;

    static IOException LocalRelayFailure(Exception error) => new(
        "Локальная настройка реле сохранена. Подтверждение кластера не получено. " + error.GetBaseException().Message);

    static SignedCoordinatorConfiguration Apply(CoordinatorMigration migration, CoordinatorConfiguration state, CoordinatorTopologyEdit edit)
    {
        if (edit.Rank is { } rank) return migration.Place(state.Revision, rank);
        var placement = edit.Placement!;
        if (placement.ExpectedParent is not null && !state.Members.Any(member =>
            member.Node == placement.Child && member.Parent == placement.ExpectedParent))
            throw new ArgumentException("Указанный узел не является текущим родителем.");
        return migration.PlaceParent(state.Revision, placement.Child, placement.Parent);
    }

    static bool Applied(CoordinatorConfiguration state, CoordinatorTopologyEdit edit)
    {
        if (edit.Placement is { } placement)
            return state.Members.Any(member => member.Node == placement.Child && member.Parent == placement.Parent);
        if (edit.Relay is { } relay)
            return state.Members.Any(member => member.Node == relay.Node && member.RelayEnabled == relay.Enabled);
        var move = edit.Rank!;
        var ordered = state.Members.OrderByDescending(member => member.Priority).Select(member => member.Node).ToArray();
        var index = Array.IndexOf(ordered, move.Node);
        return index > 0 && index < ordered.Length - 1 && ordered[index - 1] == move.After && ordered[index + 1] == move.Before;
    }

    static bool ValidEdit(CoordinatorTopologyEdit? edit) => edit is
        { Rank: not null, Placement: null, Relay: null } or { Rank: null, Placement: not null, Relay: null } or
        { Rank: null, Placement: null, Relay: { Node: { Length: 16 } } };

    static byte[] EditBytes(CoordinatorTopologyIntent request) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            Purpose = request.Edit.Relay is null ? "pnt-coordinator-topology-edit-v1" : "pnt-coordinator-relay-edit-v2",
            Intent = request
        }, App.Json);
}
