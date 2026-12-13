using System.Text.Json;
using System.Security.Cryptography.X509Certificates;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Cluster;

internal sealed partial class CoordinatorTopology
{
    internal const string PartitionSettingsRequest = "coordinator-partition-settings";
    internal const string PartitionSettingsReport = "coordinator-partition-settings-report";
    const string PartitionSettingsReply = "coordinator-partition-settings-result";

    internal async Task<bool> EditPartitionSettings(CoordinatorPartitionProof scope, CoordinatorSettingEdit[] edits,
        CoordinatorMigration migration, StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        var view = scope.Observation;
        var request = new CoordinatorPartitionSettingRequest(Guid.NewGuid(), self, CoordinatorPartitionEdits.ScopeDigest(scope), edits);
        if (view.Candidate == self)
        {
            await AppendPartitionSettings(scope, request, migration, storage, routing, token);
            return true;
        }
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(25));
        var candidate = scope.Baseline.Configuration.Members.Single(member => member.Node == view.Candidate);
        request = request with { Scope = await RequestPartitionEditScope(view.Revision, candidate, routing, budget.Token) };
        var signed = new SignedCoordinatorPartitionSettingRequest(request, identity.RawData, CoordinatorMigration.Sign(PartitionSettingRequestBytes(request), identity));
        using var peer = await routing.Connect(view.Candidate, cancellation: budget.Token);
        var message = await RouteTransport.SendTask(peer, new Message(PartitionSettingsRequest, Id: self, Target: view.Candidate,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, message.RequestId, TimeSpan.FromSeconds(18), budget.Token);
        return reply.Type == PartitionSettingsReply && reply.Error is null && reply.Id == view.Candidate &&
            reply.StoreData?.Deserialize<CoordinatorPartitionSettingsJournal>(App.Json) is { } journal &&
            journal.Requests.Any(value => value.Request == request.Request && CoordinatorClusterSettings.Digest(value) == CoordinatorClusterSettings.Digest(request)) &&
            CoordinatorPartitionSettings.AcceptReplica(db, journal);
    }

    internal async Task<Message> ReceivePartitionSettings(Message message, CoordinatorMigration migration, StorageControl? storage,
        RouteTransport routing, CancellationToken token)
    {
        try
        {
            if (message.Target != self || CoordinatorPartitionSettings.LocalView(db) is not { Observation: { } view } proof || view.Candidate != self ||
                message.StoreData?.Deserialize<SignedCoordinatorPartitionSettingRequest>(App.Json) is not { Request: { } request } signed ||
                request.Sender != message.Id || !CoordinatorPartitionSettings.ValidRequest(view, request) || db.Resolve(request.Sender) is not { } sender ||
                !CoordinatorMigration.Verify(PartitionSettingRequestBytes(request), sender.Id, sender.Cert, signed.Certificate, signed.Signature))
                throw new UnauthorizedAccessException("Не подтверждена заявка настроек связной части PNT.");
            var journal = await AppendPartitionSettings(proof, request, migration, storage, routing, token);
            return new Message(PartitionSettingsReply, Id: self, RequestId: message.RequestId, StoreData: JsonSerializer.SerializeToElement(journal, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(PartitionSettingsReply, Id: self, RequestId: message.RequestId, Error: error.GetBaseException().Message); }
    }

    async Task<CoordinatorPartitionSettingsJournal> AppendPartitionSettings(CoordinatorPartitionProof proof, CoordinatorPartitionSettingRequest request,
        CoordinatorMigration migration, StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        if (request.Scope != CoordinatorPartitionEdits.ScopeDigest(proof)) throw new IOException("Связная часть PNT изменилась.");
        var current = proof.Baseline.Configuration;
        var coordinator = current.Members.Single(member => member.Node == current.Coordinator);
        if (await Confirm(current, coordinator, routing, token, observeNewer: latest => migration.Accept(latest, storage)))
        {
            CoordinatorPartitionState.Observe(db, identity, [self, coordinator.Node], expectedRevision: current.Revision);
            throw new IOException("Связь с действующим координатором PNT восстановлена. Повторите команду.");
        }
        return CoordinatorPartitionSettings.Append(db, identity, proof, request);
    }

    internal Message ReceivePartitionSettingsReport(Message request, CoordinatorMigration migration)
    {
        try
        {
            if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || current.Coordinator != self ||
                !migration.SystemWrites || request.Target != self || request.Name != current.Revision.ToString("N") ||
                request.StoreData?.Deserialize<SignedCoordinatorPartitionSettingsReport>(App.Json) is not
                    { Intent: { } intent, Journal: { Proof.Observation: { } view } journal } report ||
                view.Candidate != request.Id || intent.Reporter != view.Candidate || intent.Revision != current.Revision || intent.Coordinator != self ||
                current.Members.FirstOrDefault(member => member.Node == request.Id) is not { } writer ||
                !CoordinatorMigration.Verify(PartitionSettingsReportBytes(intent), writer.Node, writer.Fingerprint, report.Certificate, report.Signature) ||
                !CoordinatorPartitionSettings.Verify(db, journal) || intent.Digest != CoordinatorPartitionSettings.Digest(journal))
                throw new UnauthorizedAccessException("Не подтверждена сверка временных настроек PNT.");
            var receipt = CoordinatorState.MergePartitionSettings(db, identity, current.Revision, journal);
            migration.Refresh();
            var signed = new SignedCoordinatorPartitionSettingsReceipt(receipt, identity.RawData, CoordinatorMigration.Sign(PartitionSettingReceiptBytes(receipt), identity));
            return new Message(PartitionSettingsReply, Id: self, RequestId: request.RequestId, StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(PartitionSettingsReply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    async Task ReportPartitionSettings(CoordinatorConfiguration state, CoordinatorMember coordinator, CoordinatorMigration migration,
        RouteTransport routing, CancellationToken token)
    {
        if (CoordinatorPartitionState.Load(db) is not null || CoordinatorPartitionSettings.Pending(db).FirstOrDefault() is not { } journal) return;
        if (coordinator.Node == self)
        {
            CoordinatorState.MergePartitionSettings(db, identity, state.Revision, journal);
            migration.Refresh();
        }
        else
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(12));
            using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
            var request = await RouteTransport.SendTask(peer, new Message(PartitionSettingsReport, Id: self, Target: coordinator.Node,
                Name: state.Revision.ToString("N"), StoreData: JsonSerializer.SerializeToElement(SignPartitionSettingsReport(journal, state, identity), App.Json))).WaitAsync(budget.Token);
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), budget.Token);
            if (reply.Type != PartitionSettingsReply || reply.Error is not null || reply.Id != coordinator.Node ||
                reply.StoreData?.Deserialize<SignedCoordinatorPartitionSettingsReceipt>(App.Json) is not { Receipt: { } receipt } signed ||
                receipt.Snapshot != journal.Proof.Observation.Id || receipt.Coordinator != coordinator.Node || receipt.Digest != CoordinatorPartitionSettings.Digest(journal) ||
                !CoordinatorMigration.Verify(PartitionSettingReceiptBytes(receipt), coordinator.Node, coordinator.Fingerprint, signed.Certificate, signed.Signature)) return;
        }
        CoordinatorPartitionSettings.Remove(db, journal);
    }

    static byte[] PartitionSettingRequestBytes(CoordinatorPartitionSettingRequest request) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-settings-request-v1", Request = request }, App.Json);

    static byte[] PartitionSettingReceiptBytes(CoordinatorPartitionSettingsReceipt receipt) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-settings-receipt-v1", Receipt = receipt }, App.Json);

    internal static SignedCoordinatorPartitionSettingsReport SignPartitionSettingsReport(CoordinatorPartitionSettingsJournal journal,
        CoordinatorConfiguration state, X509Certificate2 identity)
    {
        var intent = new CoordinatorPartitionSettingsReportIntent(state.Revision, state.Coordinator, Certificate.Id(identity), CoordinatorPartitionSettings.Digest(journal));
        return new(intent, journal, identity.RawData, CoordinatorMigration.Sign(PartitionSettingsReportBytes(intent), identity));
    }

    static byte[] PartitionSettingsReportBytes(CoordinatorPartitionSettingsReportIntent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-settings-report-v1", Intent = intent }, App.Json);
}
