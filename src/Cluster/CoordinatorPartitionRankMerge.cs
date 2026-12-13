using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorPartitionRankOutcome(Guid Operation, CoordinatorPriorityMove Move, string Status, int? Before, int? After);
internal sealed record CoordinatorPartitionRankResult(string Digest, Guid Revision, Guid Snapshot, string Candidate,
    CoordinatorPartitionRankOutcome[] Entries);
internal sealed record CoordinatorPartitionRankReportIntent(Guid Authority, string Coordinator, string Candidate, string Digest);
internal sealed record SignedCoordinatorPartitionRankReport(CoordinatorPartitionRankReportIntent Intent,
    CoordinatorPartitionRankBundle Bundle, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorPartitionRankReceipt(string Cluster, Guid Authority, string Coordinator, CoordinatorPartitionRankResult Result);
internal sealed record SignedCoordinatorPartitionRankReceipt(CoordinatorPartitionRankReceipt Receipt, byte[] Certificate, byte[] Signature);

internal static partial class CoordinatorState
{
    const string LastRankResult = "coordinator:partition-rank-last";

    internal static CoordinatorPartitionRankResult? LastPartitionRankResult(Store db) =>
        db.Get(LastRankResult) is { } json ? JsonSerializer.Deserialize<CoordinatorPartitionRankResult>(json, App.Json) : null;

    internal static CoordinatorPartitionRankResult MergePartitionRank(Store db, X509Certificate2 identity, Guid revision,
        CoordinatorPartitionRankBundle bundle)
    {
        if (!CoordinatorPartitionRankState.Verify(db, bundle)) throw new UnauthorizedAccessException("Не подтверждён журнал приоритетов части PNT.");
        var snapshot = CoordinatorPartitionRankState.Observation(bundle);
        var digest = CoordinatorPartitionRankState.Digest(bundle);
        return db.WriteCoordinatorMetadata((read, write) =>
        {
            var local = RequireChange(db, identity, revision, read(Key));
            var current = local.State.Configuration;
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db) || !CoordinatorPartitionRankState.Verify(db, bundle))
                throw new InvalidOperationException("Сверка приоритетов PNT требует действующих полномочий вне аудита обновления.");
            var receiptKey = $"coordinator:partition-rank-result:{snapshot.Candidate}:{snapshot.Id:N}";
            if (read(receiptKey) is { } receipt)
            {
                var prior = JsonSerializer.Deserialize<CoordinatorPartitionRankResult>(receipt, App.Json);
                return prior?.Digest == digest ? prior : throw new UnauthorizedAccessException("Снимок уже закрыт с другим журналом приоритетов PNT.");
            }

            var baseline = bundle.Baseline.Configuration;
            var oldMembers = baseline.Members.ToDictionary(member => member.Node, StringComparer.Ordinal);
            var receiver = oldMembers.GetValueOrDefault(current.Coordinator);
            var candidate = oldMembers[snapshot.Candidate];
            var senior = receiver is not null && (receiver.Node == candidate.Node || receiver.Priority > candidate.Priority ||
                receiver.Priority == candidate.Priority && string.CompareOrdinal(receiver.Node, candidate.Node) < 0);
            var seniorMoves = PriorGlobalRankTargets(local.State, baseline.Sequence);
            var authority = local.State;
            var outcomes = new List<CoordinatorPartitionRankOutcome>();
            foreach (var operation in CoordinatorPartitionRankState.Operations(bundle))
            {
                var configuration = authority.Configuration;
                var move = operation.Move;
                var currentMembers = configuration.Members.ToDictionary(member => member.Node, StringComparer.Ordinal);
                var target = currentMembers.GetValueOrDefault(move.Node);
                var previous = target?.Priority;
                string status;
                if (!senior) status = "seniority-conflict";
                else if (new[] { move.Node, move.After, move.Before }.Any(node =>
                    !currentMembers.TryGetValue(node, out var member) || member.Fingerprint != oldMembers[node].Fingerprint ||
                    CoordinatorRevocations.Contains(db, node, member.Fingerprint))) status = "identity-conflict";
                else if (currentMembers[move.After].Priority <= currentMembers[move.Before].Priority) status = "order-conflict";
                else if (currentMembers[move.After].Priority > previous && previous > currentMembers[move.Before].Priority) status = "already-applied";
                else if (seniorMoves.Contains(move.Node)) status = "order-conflict";
                else if (configuration.Sequence >= 2 + MaximumAuthoritySteps) status = "authority-capacity";
                else
                {
                    var applied = InsertBelow(configuration, move);
                    if (PlaceMembers(configuration, applied) is not { Changed: true } placement) status = "rank-capacity";
                    else
                    {
                        var next = NextAuthority(configuration, configuration.Coordinator, Guid.NewGuid()) with { Members = placement.Members };
                        if (!Valid(next)) status = "hierarchy-conflict";
                        else if (CrossesSenior(configuration, next, snapshot.Candidate)) status = "seniority-conflict";
                        else
                        {
                            authority = Sign(next, identity, applied) with { Authority = AdvanceProof(authority, applied) };
                            outcomes.Add(new(operation.Id, move, "applied", previous, placement.Members.First(member => member.Node == move.Node).Priority));
                            continue;
                        }
                    }
                }
                outcomes.Add(new(operation.Id, move, status, previous, previous));
            }

            var result = new CoordinatorPartitionRankResult(digest, authority.Configuration.Revision, snapshot.Id, snapshot.Candidate, [.. outcomes]);
            RecordPartitionRankTickets(read, write, db, identity, current, baseline, result);
            if (authority != local.State) write(Key, local with { State = authority });
            write(receiptKey, result);
            write(LastRankResult, result);
            return result;
        });
    }

    static HashSet<string> PriorGlobalRankTargets(SignedCoordinatorConfiguration state, long after)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        if (state.Authority is not { } proof) return result;
        for (var i = 0; i < proof.Steps.Length; i++)
            if (i + 3 > after && proof.Steps[i].Move is { } move) result.Add(move.Node);
        if (state.Configuration.Sequence > after && proof.Move is { } head) result.Add(head.Node);
        return result;
    }

    static CoordinatorPriorityMove InsertBelow(CoordinatorConfiguration current, CoordinatorPriorityMove move)
    {
        var remaining = current.Members.Where(member => member.Node != move.Node).OrderByDescending(member => member.Priority).ToArray();
        var after = Array.FindIndex(remaining, member => member.Node == move.After);
        return move with { Before = remaining[after + 1].Node };
    }

    static bool CrossesSenior(CoordinatorConfiguration before, CoordinatorConfiguration after, string candidate)
    {
        if (before.Coordinator == candidate) return false;
        bool RanksBelow(CoordinatorConfiguration state) => state.Members.First(member => member.Node == candidate).Priority < AuthorityMember(state).Priority;
        return RanksBelow(before) && !RanksBelow(after);
    }

    static void RecordPartitionRankTickets(Func<string, string?> read, Action<string, object?> write, Store db, X509Certificate2 identity,
        CoordinatorConfiguration current, CoordinatorConfiguration baseline, CoordinatorPartitionRankResult result)
    {
        var scope = $"{result.Candidate}/{result.Snapshot:N}";
        CoordinatorTickets.RecordAll(read, write, db, identity, current, result.Entries.Select(entry =>
        {
            var rank = baseline.Members.First(member => member.Node == entry.Move.Node).Priority;
            var evidence = new CoordinatorTicketEvidence("partition-rank", scope, entry.Move.Node, entry.Status,
                $"{rank}", $"{entry.Move.After}/{entry.Move.Before}", entry.After?.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return (evidence, entry.Status is "applied" or "already-applied");
        }));
    }
}

internal sealed partial class CoordinatorTopology
{
    internal const string PartitionRankReport = "coordinator-partition-rank-report";
    const string PartitionRankReceiptType = "coordinator-partition-rank-receipt";

    internal Message ReceivePartitionRankReport(Message request, CoordinatorMigration migration)
    {
        try
        {
            if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || current.Coordinator != self ||
                !migration.SystemWrites || request.Target != self || request.Name != current.Revision.ToString("N") ||
                request.StoreData?.Deserialize<SignedCoordinatorPartitionRankReport>(App.Json) is not { Intent: { } intent, Bundle: { } bundle } report ||
                intent.Authority != current.Revision || intent.Coordinator != self || intent.Candidate != request.Id ||
                current.Members.FirstOrDefault(member => member.Node == intent.Candidate) is not { } sender ||
                !CoordinatorMigration.Verify(PartitionRankReportBytes(intent), sender.Node, sender.Fingerprint, report.Certificate, report.Signature) ||
                !CoordinatorPartitionRankState.Verify(db, bundle) || CoordinatorPartitionRankState.Observation(bundle).Candidate != intent.Candidate ||
                intent.Digest != CoordinatorPartitionRankState.Digest(bundle))
                throw new UnauthorizedAccessException("Сверка приоритетов требует подписанного журнала действующего участника PNT.");
            var result = CoordinatorState.MergePartitionRank(db, identity, current.Revision, bundle);
            migration.Refresh();
            var receipt = new CoordinatorPartitionRankReceipt(current.Cluster, current.Revision, self, result);
            var signed = new SignedCoordinatorPartitionRankReceipt(receipt, identity.RawData,
                CoordinatorMigration.Sign(PartitionRankReceiptBytes(receipt), identity));
            return new Message(PartitionRankReceiptType, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(PartitionRankReceiptType, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    async Task ReportPartitionRank(CoordinatorConfiguration state, CoordinatorMember coordinator, CoordinatorMigration migration,
        RouteTransport routing, CancellationToken token)
    {
        if (CoordinatorPartitionState.Load(db) is not null || CoordinatorPartitionRankState.Pending(db) is not { } bundle) return;
        var digest = CoordinatorPartitionRankState.Digest(bundle);
        var snapshot = CoordinatorPartitionRankState.Observation(bundle).Id;
        if (coordinator.Node == self)
        {
            CoordinatorState.MergePartitionRank(db, identity, state.Revision, bundle);
            migration.Refresh();
        }
        else
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(12));
            using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
            var intent = new CoordinatorPartitionRankReportIntent(state.Revision, coordinator.Node, self, digest);
            var report = new SignedCoordinatorPartitionRankReport(intent, bundle, identity.RawData,
                CoordinatorMigration.Sign(PartitionRankReportBytes(intent), identity));
            var task = await RouteTransport.SendTask(peer, new Message(PartitionRankReport, Id: self, Target: coordinator.Node,
                Name: state.Revision.ToString("N"), StoreData: JsonSerializer.SerializeToElement(report, App.Json))).WaitAsync(budget.Token);
            var reply = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(8), budget.Token);
            if (reply.Type != PartitionRankReceiptType || reply.Id != coordinator.Node || reply.Error is not null ||
                reply.StoreData?.Deserialize<SignedCoordinatorPartitionRankReceipt>(App.Json) is not { Receipt: { Result: { } result } receipt } signed ||
                receipt.Cluster != state.Cluster || receipt.Authority != state.Revision || receipt.Coordinator != coordinator.Node ||
                result.Digest != digest || result.Snapshot != snapshot || result.Candidate != self ||
                !CoordinatorMigration.Verify(PartitionRankReceiptBytes(receipt), coordinator.Node, coordinator.Fingerprint, signed.Certificate, signed.Signature)) return;
        }
        CoordinatorPartitionRankState.Acknowledge(db, bundle);
    }

    static byte[] PartitionRankReportBytes(CoordinatorPartitionRankReportIntent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-rank-report-v1", Intent = intent }, App.Json);

    static byte[] PartitionRankReceiptBytes(CoordinatorPartitionRankReceipt receipt) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-rank-receipt-v1", Receipt = receipt }, App.Json);
}
