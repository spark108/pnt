using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorPartitionRelayIntent(Guid Revision, string Candidate, string Sender, Guid Operation,
    string Scope, string[] Reachable, CoordinatorRelayEdit Edit);
internal sealed record SignedCoordinatorPartitionRelayIntent(CoordinatorPartitionRelayIntent Intent, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorPartitionRelayScope(Guid Revision, string Candidate, string Sender, string Challenge, string Scope);
internal sealed record SignedCoordinatorPartitionRelayScope(CoordinatorPartitionRelayScope Scope, byte[] Certificate, byte[] Signature);

internal sealed partial class CoordinatorTopology
{
    internal const string PartitionRelayRequest = "coordinator-partition-relay";
    const string PartitionRelayReply = "coordinator-partition-relay-result";
    internal const string PartitionRelayScopeRequest = "coordinator-partition-relay-scope";
    const string PartitionRelayScopeReply = "coordinator-partition-relay-scope-result";

    async Task<bool> EditPartitionRelay(CoordinatorPartitionProof scope, CoordinatorRelayEdit edit,
        CoordinatorMigration migration, StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        var observation = scope.Observation;
        var intent = new CoordinatorPartitionRelayIntent(observation.Revision, observation.Candidate, self,
            Guid.NewGuid(), CoordinatorPartitionEdits.ScopeDigest(scope), observation.Reachable, edit);
        if (observation.Candidate == self)
        {
            await ApplyPartitionRelay(scope, intent, migration, storage, routing, token);
            return true;
        }

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(40));
        var candidate = scope.Baseline.Configuration.Members.Single(member => member.Node == observation.Candidate);
        intent = intent with { Scope = await RequestPartitionRelayScope(intent, candidate, routing, budget.Token) };
        var signed = new SignedCoordinatorPartitionRelayIntent(intent, identity.RawData,
            CoordinatorMigration.Sign(PartitionRelayBytes(intent), identity));
        using var peer = await routing.Connect(intent.Candidate, cancellation: budget.Token);
        var request = await RouteTransport.SendTask(peer, new Message(PartitionRelayRequest, Id: self, Target: intent.Candidate,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(18), budget.Token);
        if (reply.Type != PartitionRelayReply || reply.Id != intent.Candidate || reply.Error is not null ||
            reply.StoreData?.Deserialize<CoordinatorPartitionRelayJournal>(App.Json) is not { } journal ||
            !CoordinatorPartitionEdits.Verify(db, journal) || journal.Proof.Observation.Candidate != intent.Candidate ||
            !journal.Operations.Any(item => item.Operation.Id == intent.Operation && item.Operation.Node == edit.Node &&
                item.Operation.Enabled == edit.Enabled) || !CoordinatorPartitionEdits.AcceptReplica(db, journal))
            throw new IOException(reply.Error ?? "Временный координатор не подтвердил изменение транзита.");
        return true;
    }

    async Task<string> RequestPartitionRelayScope(CoordinatorPartitionRelayIntent intent, CoordinatorMember candidate,
        RouteTransport routing, CancellationToken token)
    {
        var challenge = Guid.NewGuid().ToString("N");
        using var peer = await routing.Connect(candidate.Node, cancellation: token);
        var request = await RouteTransport.SendTask(peer, new Message(PartitionRelayScopeRequest, Id: self, Target: candidate.Node,
            Name: intent.Revision.ToString("N"), Secret: challenge)).WaitAsync(token);
        var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), token);
        if (reply.Type != PartitionRelayScopeReply || reply.Id != candidate.Node || reply.Error is not null ||
            reply.StoreData?.Deserialize<SignedCoordinatorPartitionRelayScope>(App.Json) is not { Scope: { } received } signed ||
            received.Revision != intent.Revision || received.Candidate != candidate.Node || received.Sender != self ||
            received.Challenge != challenge || received.Scope is not { Length: 64 } || !received.Scope.All(char.IsAsciiHexDigitLower) ||
            !CoordinatorMigration.Verify(PartitionRelayScopeBytes(received), candidate.Node, candidate.Fingerprint, signed.Certificate, signed.Signature))
            throw new IOException(reply.Error ?? "Временный координатор не подтвердил текущую связную часть PNT.");
        return received.Scope;
    }

    internal Message ReceivePartitionRelayScope(Message request, CoordinatorMigration migration)
    {
        if (request.Target != self || request.Secret is not { Length: 32 } challenge || !challenge.All(char.IsAsciiHexDigitLower) ||
            CoordinatorPartitionState.Load(db) is not { Observation: { } view } proof || view.Candidate != self ||
            migration.Current?.Configuration.Revision != view.Revision || request.Name != view.Revision.ToString("N") ||
            request.Id is not { } sender || !view.Reachable.Contains(sender, StringComparer.Ordinal) || db.Resolve(sender) is null)
            return new Message(PartitionRelayScopeReply, Id: self, RequestId: request.RequestId, Error: "Связная часть PNT изменилась.");
        var scope = new CoordinatorPartitionRelayScope(view.Revision, self, sender, challenge, CoordinatorPartitionEdits.ScopeDigest(proof));
        var signed = new SignedCoordinatorPartitionRelayScope(scope, identity.RawData,
            CoordinatorMigration.Sign(PartitionRelayScopeBytes(scope), identity));
        return new Message(PartitionRelayScopeReply, Id: self, RequestId: request.RequestId,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
    }

    internal async Task<Message> ReceivePartitionRelay(Message request, CoordinatorMigration migration, StorageControl? storage,
        RouteTransport routing, CancellationToken token)
    {
        try
        {
            if (request.Target != self || CoordinatorPartitionState.Load(db) is not { } scope ||
                request.StoreData?.Deserialize<SignedCoordinatorPartitionRelayIntent>(App.Json) is not { Intent: { } intent } proof ||
                intent.Sender != request.Id || !ValidPartitionRelay(scope, intent) ||
                db.Resolve(intent.Sender) is not { } sender ||
                !CoordinatorMigration.Verify(PartitionRelayBytes(intent), sender.Id, sender.Cert, proof.Certificate, proof.Signature))
                throw new UnauthorizedAccessException("Не подтверждена заявка на изменение транзита связной части PNT.");
            var journal = await ApplyPartitionRelay(scope, intent, migration, storage, routing, token);
            return new Message(PartitionRelayReply, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(journal, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(PartitionRelayReply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    async Task<CoordinatorPartitionRelayJournal> ApplyPartitionRelay(CoordinatorPartitionProof scope, CoordinatorPartitionRelayIntent intent,
        CoordinatorMigration migration, StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        if (!ValidPartitionRelay(scope, intent) || intent.Candidate != self || intent.Scope != CoordinatorPartitionEdits.ScopeDigest(scope) ||
            migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || current.Revision != intent.Revision)
            throw new IOException("Изменилась связная часть PNT. Повторите команду.");

        var coordinator = current.Members.Single(member => member.Node == current.Coordinator);
        if (await Confirm(current, coordinator, routing, token, observeNewer: latest => migration.Accept(latest, storage)))
        {
            CoordinatorPartitionState.Observe(db, identity, [self, coordinator.Node], expectedRevision: current.Revision);
            throw new IOException("Связь с действующим координатором восстановлена. Повторите команду.");
        }
        return CoordinatorPartitionEdits.AppendRelay(db, identity, scope.Observation.Id, current.Revision,
            intent.Operation, intent.Edit.Node, intent.Edit.Enabled, intent.Scope);
    }

    static bool ValidPartitionRelay(CoordinatorPartitionProof scope, CoordinatorPartitionRelayIntent intent) =>
        intent.Operation != Guid.Empty && intent.Revision == scope.Observation.Revision && intent.Candidate == scope.Observation.Candidate &&
        intent.Reachable is not null && intent.Reachable.SequenceEqual(scope.Observation.Reachable) &&
        intent.Edit is { Node: { Length: 16 } node } && intent.Reachable.Contains(node, StringComparer.Ordinal) &&
        intent.Reachable.Contains(intent.Sender, StringComparer.Ordinal);

    static byte[] PartitionRelayBytes(CoordinatorPartitionRelayIntent request) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-relay-request-v1", Intent = request }, App.Json);

    static byte[] PartitionRelayScopeBytes(CoordinatorPartitionRelayScope scope) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-relay-scope-reply-v1", Scope = scope }, App.Json);
}
