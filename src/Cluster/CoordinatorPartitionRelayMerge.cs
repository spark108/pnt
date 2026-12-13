using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorPartitionRelayResolution(string Node, bool Requested, string Status, bool? Current);
internal sealed record CoordinatorPartitionRelayResult(string Digest, Guid Revision, Guid Snapshot, string Candidate,
    CoordinatorPartitionRelayResolution[] Entries);
internal sealed record CoordinatorPartitionRelayReceipt(string Cluster, Guid Authority, string Coordinator, CoordinatorPartitionRelayResult Result);
internal sealed record SignedCoordinatorPartitionRelayReceipt(CoordinatorPartitionRelayReceipt Receipt, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorPartitionRelayReportIntent(Guid Authority, string Coordinator, string Candidate, string Digest);
internal sealed record SignedCoordinatorPartitionRelayReport(CoordinatorPartitionRelayReportIntent Intent,
    CoordinatorPartitionRelayBundle Bundle, byte[] Certificate, byte[] Signature);

internal static partial class CoordinatorState
{
    const string PartitionRelayLast = "coordinator:partition-relay-last";

    internal static CoordinatorPartitionRelayResult? LastPartitionRelayResult(Store db) =>
        db.Get(PartitionRelayLast) is { } value ? JsonSerializer.Deserialize<CoordinatorPartitionRelayResult>(value, App.Json) : null;

    internal static CoordinatorPartitionRelayResult MergePartitionRelay(Store db, X509Certificate2 identity, Guid revision,
        CoordinatorPartitionRelayBundle bundle)
    {
        if (!CoordinatorPartitionEdits.VerifyBundle(db, bundle))
            throw new UnauthorizedAccessException("Не подтверждён журнал транзита связной части PNT.");
        var digest = CoordinatorPartitionEdits.BundleDigest(bundle);
        var journals = CoordinatorPartitionEdits.Journals(bundle);
        var observation = journals[0].Proof.Observation;
        return db.WriteCoordinatorMetadata((read, write) =>
        {
            var local = RequireChange(db, identity, revision, read(Key));
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db) || !CoordinatorPartitionEdits.VerifyBundle(db, bundle) ||
                !Verify(local.State, out var history))
                throw new InvalidOperationException("Сверка транзита PNT требует действующих полномочий вне аудита обновления.");

            var receiptKey = $"coordinator:partition-relay-result:{observation.Candidate}:{observation.Id:N}";
            if (read(receiptKey) is { } receipt)
            {
                var saved = JsonSerializer.Deserialize<CoordinatorPartitionRelayResult>(receipt, App.Json);
                if (saved?.Digest != digest) throw new UnauthorizedAccessException("Снимок разделения уже закрыт с другим журналом транзита.");
                return saved;
            }

            var baseline = journals[0].Proof.Baseline.Configuration;
            var authority = local.State;
            var outcomes = new List<CoordinatorPartitionRelayResolution>();
            foreach (var operation in journals.SelectMany(journal => journal.Operations).Select(entry => entry.Operation)
                .GroupBy(entry => entry.Node, StringComparer.Ordinal).Select(entries => entries.MaxBy(entry => entry.Sequence)!)
                .OrderBy(entry => entry.Node, StringComparer.Ordinal))
            {
                var prior = baseline.Members.Single(member => member.Node == operation.Node);
                var current = authority.Configuration;
                var live = current.Members.FirstOrDefault(member => member.Node == prior.Node);
                if (live is null || live.Fingerprint != prior.Fingerprint || CoordinatorRevocations.Contains(db, live.Node, live.Fingerprint))
                {
                    outcomes.Add(new(operation.Node, operation.Enabled, "identity-conflict", live?.RelayEnabled));
                    continue;
                }
                if (live.RelayEnabled == operation.Enabled)
                {
                    outcomes.Add(new(operation.Node, operation.Enabled, "already-applied", live.RelayEnabled));
                    continue;
                }
                if (history.Where(entry => entry.Sequence > baseline.Sequence).Any(entry =>
                    entry.Members.FirstOrDefault(member => member.Node == prior.Node)?.RelayEnabled != prior.RelayEnabled))
                {
                    outcomes.Add(new(operation.Node, operation.Enabled, "policy-conflict", live.RelayEnabled));
                    continue;
                }

                if (current.Sequence >= 2 + MaximumAuthoritySteps)
                    throw new InvalidOperationException("Достигнут предел цепочки изменений координатора PNT.");
                var change = new CoordinatorRelayChange(operation.Node, operation.Enabled);
                var next = BuildRelayStep(current, Guid.NewGuid(), change) ??
                    throw new InvalidOperationException("Невозможно применить изменение транзита из журнала PNT.");
                authority = Sign(next, identity, relay: change) with { Authority = AdvanceProof(authority, null, relay: change) };
                outcomes.Add(new(operation.Node, operation.Enabled, "applied", operation.Enabled));
            }

            var result = new CoordinatorPartitionRelayResult(digest, authority.Configuration.Revision,
                observation.Id, observation.Candidate, outcomes.ToArray());
            CoordinatorTickets.RecordPartition(read, write, db, identity, local.State.Configuration, result, baseline);
            if (authority != local.State) write(Key, local with { State = authority });
            write(receiptKey, result);
            write(PartitionRelayLast, result);
            return result;
        });
    }
}

internal sealed partial class CoordinatorTopology
{
    internal const string PartitionRelayReport = "coordinator-partition-relay-report";
    const string PartitionRelayReceiptType = "coordinator-partition-relay-receipt";

    internal Message ReceivePartitionRelayReport(Message request, CoordinatorMigration migration)
    {
        try
        {
            if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || current.Coordinator != self ||
                !migration.SystemWrites || request.Target != self || request.Name != current.Revision.ToString("N") ||
                request.StoreData?.Deserialize<SignedCoordinatorPartitionRelayReport>(App.Json) is not
                    { Intent: { } intent, Bundle: { } bundle } report ||
                intent.Authority != current.Revision || intent.Coordinator != self || intent.Candidate != request.Id ||
                current.Members.FirstOrDefault(member => member.Node == intent.Candidate) is not { } writer ||
                !CoordinatorMigration.Verify(PartitionRelayReportBytes(intent), writer.Node, writer.Fingerprint, report.Certificate, report.Signature) ||
                !CoordinatorPartitionEdits.VerifyBundle(db, bundle) ||
                CoordinatorPartitionEdits.Journals(bundle)[0].Proof.Observation.Candidate != request.Id ||
                intent.Digest != CoordinatorPartitionEdits.BundleDigest(bundle))
                throw new UnauthorizedAccessException("Сверка транзита допустима только между действующими координаторами PNT.");

            var result = CoordinatorState.MergePartitionRelay(db, identity, current.Revision, bundle);
            migration.Refresh();
            var receipt = new CoordinatorPartitionRelayReceipt(current.Cluster, current.Revision, self, result);
            var signed = new SignedCoordinatorPartitionRelayReceipt(receipt, identity.RawData,
                CoordinatorMigration.Sign(PartitionRelayReceiptBytes(receipt), identity));
            return new Message(PartitionRelayReceiptType, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(PartitionRelayReceiptType, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    async Task ReportPartitionRelay(CoordinatorConfiguration state, CoordinatorMember coordinator, CoordinatorMigration migration,
        RouteTransport routing, CancellationToken token)
    {
        if (CoordinatorPartitionState.Load(db) is not null || CoordinatorPartitionEdits.PendingBundle(db) is not { } bundle)
            return;
        var digest = CoordinatorPartitionEdits.BundleDigest(bundle);
        var snapshot = CoordinatorPartitionEdits.Journals(bundle)[0].Proof.Observation.Id;
        if (coordinator.Node == self)
        {
            CoordinatorState.MergePartitionRelay(db, identity, state.Revision, bundle);
            migration.Refresh();
        }
        else
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(12));
            using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
            var report = SignPartitionRelayReport(bundle, state, identity);
            var request = await RouteTransport.SendTask(peer, new Message(PartitionRelayReport, Id: self, Target: coordinator.Node,
                Name: state.Revision.ToString("N"), StoreData: JsonSerializer.SerializeToElement(report, App.Json))).WaitAsync(budget.Token);
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), budget.Token);
            if (reply.Type != PartitionRelayReceiptType || reply.Id != coordinator.Node || reply.Error is not null ||
                reply.StoreData?.Deserialize<SignedCoordinatorPartitionRelayReceipt>(App.Json) is not { Receipt: { Result: { } outcome } receipt } signed ||
                receipt.Cluster != state.Cluster || receipt.Authority != state.Revision || receipt.Coordinator != coordinator.Node ||
                outcome.Digest != digest || outcome.Snapshot != snapshot || outcome.Candidate != self || !CoordinatorMigration.Verify(PartitionRelayReceiptBytes(receipt),
                    coordinator.Node, coordinator.Fingerprint, signed.Certificate, signed.Signature)) return;
        }
        CoordinatorPartitionEdits.AcknowledgeBundle(db, bundle);
    }

    static byte[] PartitionRelayReceiptBytes(CoordinatorPartitionRelayReceipt receipt) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-relay-receipt-v1", Receipt = receipt }, App.Json);

    internal static SignedCoordinatorPartitionRelayReport SignPartitionRelayReport(CoordinatorPartitionRelayBundle bundle,
        CoordinatorConfiguration current, X509Certificate2 identity)
    {
        var intent = new CoordinatorPartitionRelayReportIntent(current.Revision, current.Coordinator,
            Certificate.Id(identity), CoordinatorPartitionEdits.BundleDigest(bundle));
        return new(intent, bundle, identity.RawData, CoordinatorMigration.Sign(PartitionRelayReportBytes(intent), identity));
    }

    static byte[] PartitionRelayReportBytes(CoordinatorPartitionRelayReportIntent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-relay-report-v1", Intent = intent }, App.Json);
}
