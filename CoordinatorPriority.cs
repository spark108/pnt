using System.Text.Json;
using System.Text.Json.Serialization;

namespace Pnt;

internal sealed record CoordinatorParentEdit(string Child, string? Parent, string? ExpectedParent);
internal sealed record CoordinatorRelayEdit(string Node, bool Enabled);
internal sealed record CoordinatorTopologyEdit(CoordinatorPriorityMove? Rank, CoordinatorParentEdit? Placement,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRelayEdit? Relay = null);
internal sealed record CoordinatorTopologyIntent(string Cluster, Guid Revision, string Sender, Guid Nonce, CoordinatorTopologyEdit Edit);
internal sealed record SignedCoordinatorTopologyIntent(CoordinatorTopologyIntent Intent, byte[] Certificate, byte[] Signature);

internal sealed partial class CoordinatorTopology
{
    internal const string LocalPriorityRequest = "local-coordinator-priority";
    internal const string LocalPlacementRequest = "local-coordinator-placement";
    internal const string LocalRelayRequest = "local-coordinator-relay";
    internal const string EditRequest = "coordinator-topology-edit";
    const string EditReply = "coordinator-topology-edit-result";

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
        if (state.Coordinator == self)
            return Apply(migration, state, edit).Configuration.Revision != state.Revision;
        if (CoordinatorPartitionState.Load(db) is { } partition && partition.Observation.Revision == state.Revision)
        {
            if (edit.Relay is { } relay) return await EditPartitionRelay(partition, relay, migration, storage, routing, token);
            if (edit.Rank is { } rank) return await EditPartitionRank(partition, rank, migration, storage, routing, token);
        }

        var request = new CoordinatorTopologyIntent(state.Cluster, state.Revision, self, Guid.NewGuid(), edit);
        var signed = new SignedCoordinatorTopologyIntent(request, identity.RawData, CoordinatorMigration.Sign(EditBytes(request), identity));
        var coordinator = state.Members.Single(member => member.Node == state.Coordinator);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(25));
        using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
        var task = await RouteTransport.SendTask(peer, new Message(EditRequest, Id: self, Target: coordinator.Node,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(8), budget.Token);
        if (reply.Type != EditReply || reply.Id != coordinator.Node || reply.Error is not null ||
            reply.Coordinator is not { Configuration: { } updated } stateReply)
            throw new IOException(reply.Error ?? "Координатор не подтвердил изменение топологии.");
        if (updated.Revision == state.Revision && Applied(state, edit)) return false;
        if (updated.Previous != state.Revision || updated.Coordinator != state.Coordinator || !Applied(updated, edit) ||
            edit.Rank is not null && stateReply.Authority?.Move != edit.Rank ||
            edit.Placement is { } placement && stateReply.Authority?.ParentMove != new CoordinatorParentMove(placement.Child, placement.Parent) ||
            edit.Relay is { } requested && (stateReply.Authority?.Relay?.Node != requested.Node || stateReply.Authority?.Relay?.Enabled != requested.Enabled))
            throw new IOException("Ответ координатора относится к другому изменению топологии.");
        migration.Accept(stateReply, storage);
        if (migration.Current?.Configuration.Revision != updated.Revision)
            throw new IOException("Подписанная таблица не принята.");
        return true;
    }

    internal Message ReceiveEdit(Message message, CoordinatorMigration migration)
    {
        try
        {
            if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } state ||
                state.Coordinator != self || !migration.SystemWrites || message.Target != self ||
                message.StoreData?.Deserialize<SignedCoordinatorTopologyIntent>(App.Json) is not { Intent: { } request } proof ||
                request.Cluster != state.Cluster || request.Revision != state.Revision || request.Nonce == Guid.Empty ||
                request.Sender != message.Id || !ValidEdit(request.Edit) ||
                state.Members.FirstOrDefault(member => member.Node == request.Sender) is not { } sender ||
                db.Resolve(sender.Node)?.Cert != sender.Fingerprint ||
                !CoordinatorMigration.Verify(EditBytes(request), sender.Node, sender.Fingerprint, proof.Certificate, proof.Signature))
                throw new UnauthorizedAccessException("Изменение топологии не подписано участником для действующего координатора PNT.");
            return new Message(EditReply, Id: self, RequestId: message.RequestId, Coordinator: Apply(migration, state, request.Edit));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(EditReply, Id: self, RequestId: message.RequestId, Error: error.GetBaseException().Message); }
    }

    static SignedCoordinatorConfiguration Apply(CoordinatorMigration migration, CoordinatorConfiguration state, CoordinatorTopologyEdit edit)
    {
        if (edit.Rank is { } rank) return migration.Place(state.Revision, rank);
        if (edit.Relay is { } relay) return migration.SetRelay(state.Revision, relay.Node, relay.Enabled);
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
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-topology-edit-v1", Intent = request }, App.Json);
}
