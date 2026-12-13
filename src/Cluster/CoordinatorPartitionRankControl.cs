using System.Text.Json;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Cluster;

internal sealed record CoordinatorPartitionRankIntent(Guid Revision, string Candidate, string Sender, Guid Operation,
    string Scope, string[] Reachable, CoordinatorPriorityMove Move);
internal sealed record SignedCoordinatorPartitionRankIntent(CoordinatorPartitionRankIntent Intent, byte[] Certificate, byte[] Signature);

internal sealed partial class CoordinatorTopology
{
    internal const string PartitionRankRequest = "coordinator-partition-rank";
    const string PartitionRankReply = "coordinator-partition-rank-result";

    async Task<bool> EditPartitionRank(CoordinatorPartitionProof proof, CoordinatorPriorityMove move, CoordinatorMigration migration,
        StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        var view = proof.Observation;
        var intent = new CoordinatorPartitionRankIntent(view.Revision, view.Candidate, self, Guid.NewGuid(),
            CoordinatorPartitionEdits.ScopeDigest(proof), view.Reachable, move);
        if (view.Candidate == self)
        {
            await ApplyPartitionRank(proof, intent, migration, storage, routing, token);
            return true;
        }

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(40));
        var candidate = proof.Baseline.Configuration.Members.Single(member => member.Node == view.Candidate);
        intent = intent with { Scope = await RequestPartitionEditScope(view.Revision, candidate, routing, budget.Token) };
        var signed = new SignedCoordinatorPartitionRankIntent(intent, identity.RawData, CoordinatorMigration.Sign(PartitionRankBytes(intent), identity));
        using var peer = await routing.Connect(candidate.Node, cancellation: budget.Token);
        var task = await RouteTransport.SendTask(peer, new Message(PartitionRankRequest, Id: self, Target: candidate.Node,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(18), budget.Token);
        if (reply.Type != PartitionRankReply || reply.Id != candidate.Node || reply.Error is not null ||
            reply.StoreData?.Deserialize<CoordinatorPartitionRankBundle>(App.Json) is not { } bundle ||
            !CoordinatorPartitionRankState.Verify(db, bundle) || CoordinatorPartitionRankState.Observation(bundle).Candidate != candidate.Node ||
            !CoordinatorPartitionRankState.Operations(bundle).Any(value => value.Id == intent.Operation && value.Move == move) ||
            !CoordinatorPartitionRankState.AcceptReplica(db, bundle))
            throw new IOException(reply.Error ?? "Временный координатор не подтвердил изменение приоритета PNT.");
        return true;
    }

    internal async Task<Message> ReceivePartitionRank(Message request, CoordinatorMigration migration, StorageControl? storage,
        RouteTransport routing, CancellationToken token)
    {
        try
        {
            if (request.Target != self || CoordinatorPartitionState.Load(db) is not { } proof ||
                request.StoreData?.Deserialize<SignedCoordinatorPartitionRankIntent>(App.Json) is not { Intent: { } intent } signed ||
                intent.Sender != request.Id || !ValidPartitionRank(proof, intent) || db.Resolve(intent.Sender) is not { } sender ||
                !CoordinatorMigration.Verify(PartitionRankBytes(intent), sender.Id, sender.Cert, signed.Certificate, signed.Signature))
                throw new UnauthorizedAccessException("Заявка на изменение приоритетов связной части PNT не подтверждена.");
            var bundle = await ApplyPartitionRank(proof, intent, migration, storage, routing, token);
            return new Message(PartitionRankReply, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(bundle, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(PartitionRankReply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    async Task<CoordinatorPartitionRankBundle> ApplyPartitionRank(CoordinatorPartitionProof proof, CoordinatorPartitionRankIntent intent,
        CoordinatorMigration migration, StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        if (!ValidPartitionRank(proof, intent) || intent.Candidate != self ||
            migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || current.Revision != intent.Revision)
            throw new IOException("Связная часть PNT изменилась. Повторите команду.");
        var coordinator = current.Members.Single(member => member.Node == current.Coordinator);
        if (await Confirm(current, coordinator, routing, token, observeNewer: latest => migration.Accept(latest, storage)))
        {
            CoordinatorPartitionState.Observe(db, identity, [self, coordinator.Node], expectedRevision: current.Revision);
            throw new IOException("Связь с действующим координатором восстановлена. Повторите команду.");
        }
        return CoordinatorPartitionRankState.Append(db, identity, proof.Observation.Id, intent.Revision, intent.Operation, intent.Scope, intent.Move);
    }

    static bool ValidPartitionRank(CoordinatorPartitionProof proof, CoordinatorPartitionRankIntent intent) =>
        intent.Operation != Guid.Empty && intent.Revision == proof.Observation.Revision && intent.Candidate == proof.Observation.Candidate &&
        intent.Scope == CoordinatorPartitionEdits.ScopeDigest(proof) && intent.Reachable is not null &&
        intent.Reachable.SequenceEqual(proof.Observation.Reachable) && intent.Reachable.Contains(intent.Sender, StringComparer.Ordinal) &&
        intent.Move is { Node.Length: 16, After.Length: 16, Before.Length: 16 } move &&
        intent.Reachable.Contains(move.Node, StringComparer.Ordinal) && intent.Reachable.Contains(move.After, StringComparer.Ordinal) &&
        intent.Reachable.Contains(move.Before, StringComparer.Ordinal);

    static byte[] PartitionRankBytes(CoordinatorPartitionRankIntent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-rank-request-v1", Intent = intent }, App.Json);
}
