using System.Text.Json;
using Pnt.Transport;

namespace Pnt.Cluster;

internal sealed record CoordinatorNodeOperationReport(Guid Id, string Cluster, string Node, string Kind, string IntentHash,
    long Completed, string? Error, JsonElement? Details, Guid? Revision = null, string? Coordinator = null, string? ResultHash = null);
internal sealed record SignedCoordinatorNodeOperationReport(CoordinatorNodeOperationReport Report, byte[] Certificate, byte[] Signature);

internal sealed partial class CoordinatorNodeOperations
{
    const string ExecutionsKey = "coordinator:node-operation-executions";
    const string QueueKey = "coordinator:node-operation-report-queue";
    const string ReportsKey = "coordinator:node-operation-reports";
    const int MaximumExecutions = 128;
    const int MaximumPendingReports = 256;
    const int MaximumRecordedReports = 1024;
    const long ReportLifetime = 30L * 24 * 60 * 60 * 1000;
    readonly SemaphoreSlim flushing = new(1, 1);
    readonly SemaphoreSlim recording = new(1, 1);

    sealed record Execution(Guid Id, string Hash, string Cluster, long RetainUntil, OperationResult? Result = null);
    sealed record ReportAcknowledgement(Guid Id, string Cluster, string Node, string Coordinator, Guid Revision, string Hash,
        Guid? DepartureRevision = null);
    sealed record SignedReportAcknowledgement(ReportAcknowledgement Receipt, byte[] Certificate, byte[] Signature);
    sealed record ReportResponse(SignedReportAcknowledgement Proof, SignedCoordinatorConfiguration? Departure);

    async Task<OperationResult> Execute(Intent intent, long replayUntil, CancellationToken token)
    {
        var hash = IntentHash(intent);
        var executionLimit = ExecutionLimit(intent.Operation.Kind);
        // Keep a started operation longer than the latest instruction the original signed intent can produce.
        var retainUntil = Math.Max(replayUntil, intent.Expires + StartWindow) + (long)executionLimit.TotalMilliseconds + 60_000;
        var previous = db.WriteCoordinatorMetadata((read, write) =>
        {
            var localMaintenanceCompletion = intent.Requester == self && IsLocalMaintenanceCompletion(intent.Operation);
            if (Active(allowDuringRollout: localMaintenanceCompletion).Revision != intent.Revision || !Live(replayUntil))
                throw new IOException("Команда изменения узла PNT устарела до начала выполнения.");
            var executions = ReadList<Execution>(read(ExecutionsKey)).Where(item => item.RetainUntil > App.Now).ToArray();
            if (executions.FirstOrDefault(item => item.Id == intent.Id) is { } saved)
            {
                if (saved.Hash != hash) throw new UnauthorizedAccessException("Идентификатор закреплён за другой операцией PNT.");
                return saved.Result ?? throw new IOException("Операция уже начата. Проверьте состояние узла перед повтором.");
            }
            if (executions.Length >= MaximumExecutions)
                throw new IOException("Узел PNT обрабатывает слишком много операций.");
            DemandReportRoom(intent.Cluster, read, executions);
            write(ExecutionsKey, executions.Append(new(intent.Id, hash, intent.Cluster, retainUntil)).ToArray());
            return null;
        });
        if (previous is not null) return previous;

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(executionLimit);
        JsonElement? value = null;
        string? failure = null;
        try
        {
            budget.Token.ThrowIfCancellationRequested();
            value = await execute(intent.Operation with { RequestId = intent.Id, Actor = intent.Requester }, budget.Token);
            if (!ValidData(value, MaximumResultChars)) throw new IOException("Результат операции PNT слишком большой.");
        }
        catch (Exception error) when (OperationalFailure(error, token))
        {
            failure = ErrorText(error);
            value = null;
        }

        var report = SignReport(new(intent.Id, intent.Cluster, self, intent.Operation.Kind, hash, App.Now,
            failure is null ? null : "Операция завершилась ошибкой.", null, intent.Revision, intent.Coordinator, ResultHash(value, failure)));
        var result = new OperationResult(report, value, failure);
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var executions = ReadList<Execution>(read(ExecutionsKey));
            if (executions.FirstOrDefault(item => item.Id == intent.Id) is not { } saved || saved.Hash != hash)
                throw new IOException("Не удалось сохранить подтверждение уже начатой операции PNT. Проверьте состояние узла.");
            write(ExecutionsKey, executions.Select(item => item.Id == intent.Id ? item with { Result = result } : item).ToArray());
            EnqueueReport(read, write, report);
            return true;
        });
        return result;
    }

    internal async Task<bool> ReportLocal(string kind, JsonElement? redactedPayload, CancellationToken token)
    {
        if (!ValidKind(kind) || IsDeparture(kind) || allowLocalReport?.Invoke(kind) != true || !ValidData(redactedPayload, MaximumReportChars))
            throw new ArgumentException("Локальный отчёт PNT содержит неподдерживаемую операцию или данные.");
        if (CoordinatorState.Load(db) is null) return true;
        var state = Active(allowDuringRollout: true);
        var hash = ResultHash(redactedPayload, null);
        var report = SignReport(new(Guid.NewGuid(), state.Cluster, self, kind, hash, App.Now, null, redactedPayload));
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var executions = ReadList<Execution>(read(ExecutionsKey)).Where(item => item.RetainUntil > App.Now);
            DemandReportRoom(state.Cluster, read, executions);
            EnqueueReport(read, write, report);
            return true;
        });
        return await TryDeliver(report, token);
    }

    internal async Task FlushPending(CancellationToken token)
    {
        if (!await flushing.WaitAsync(0, token)) return;
        try
        {
            if (CoordinatorState.Load(db)?.Configuration is not { Mode: CoordinatorState.Ready } state) return;
            var pending = PendingReports(db.Get(QueueKey), state.Cluster);
            foreach (var report in pending.Take(8))
                if (!await TryDeliver(report, token) && !SuccessfulDeparture(report.Report)) break;
        }
        finally { flushing.Release(); }
    }

    async Task<bool> TryDeliver(SignedCoordinatorNodeOperationReport proof, CancellationToken token)
    {
        var departure = SuccessfulDeparture(proof.Report);
        try
        {
            var state = Active(allowDuringRollout: true);
            var issuer = EffectiveReportCoordinator(state, proof.Report.Kind);
            var member = VerifyMember(state, issuer);
            ReportResponse response;
            if (issuer == self) response = await AcceptReport(state, proof, self, token);
            else
            {
                var reply = await Routed(issuer, ReportRequest, proof, TimeSpan.FromSeconds(8), token);
                response = new(Read<SignedReportAcknowledgement>(reply), reply.Coordinator);
            }
            var expected = new ReportAcknowledgement(proof.Report.Id, state.Cluster, self, issuer, state.Revision, ReportHash(proof),
                departure ? response.Departure?.Configuration.Revision : null);
            if (response.Proof.Receipt != expected || !CoordinatorMigration.Verify(AcknowledgementBytes(expected), issuer, member.Fingerprint,
                response.Proof.Certificate, response.Proof.Signature) ||
                (departure ? !ApplyDeparture(proof, response.Departure) : response.Departure is not null))
                throw new UnauthorizedAccessException("Подтверждение отчёта не подписано действующим координатором PNT.");
            RemovePending(proof.Report);
            return true;
        }
        catch (Exception error) when (OperationalFailure(error, token))
        {
            if (!departure) return false;
            try
            {
                var state = CoordinatorState.Load(db);
                var recovered = state is not null && CoordinatorState.HasDeparture(state, self, proof.Report.Id) ? state :
                    state is not null && fetchDeparture is not null ? await fetchDeparture(state.Configuration.Coordinator, proof.Report.Id, token) : null;
                if (!ApplyDeparture(proof, recovered)) return false;
                RemovePending(proof.Report);
                return true;
            }
            catch (Exception fallbackError) when (OperationalFailure(fallbackError, token)) { return false; }
        }
    }

    bool ApplyDeparture(SignedCoordinatorNodeOperationReport proof, SignedCoordinatorConfiguration? authority)
    {
        if (authority is null || authority.Configuration.Cluster != proof.Report.Cluster ||
            !CoordinatorState.HasDeparture(authority, self, proof.Report.Id)) return false;
        if (migration is not null) migration.Accept(authority, storage);
        else CoordinatorState.Accept(db, authority);
        return db.Self() is { Removed: true } && db.Get("left") == "1" && CoordinatorState.Load(db) is { } current &&
            CoordinatorState.HasDeparture(current, self, proof.Report.Id);
    }

    void RemovePending(CoordinatorNodeOperationReport report) => db.WriteCoordinatorMetadata((read, write) =>
    {
        var pending = PendingReports(read(QueueKey), report.Cluster);
        write(QueueKey, pending.Where(item => item.Report.Id != report.Id).ToArray());
        return true;
    });

    async Task<Message> ReplyToReport(CoordinatorConfiguration state, Message request, CancellationToken token)
    {
        var report = await AcceptReport(state, Read<SignedCoordinatorNodeOperationReport>(request), request.Id, token);
        return Reply(request, report.Proof) with { Coordinator = report.Departure };
    }

    async Task<ReportResponse> AcceptReport(CoordinatorConfiguration state, SignedCoordinatorNodeOperationReport proof,
        string? sender, CancellationToken token)
    {
        if (proof is not { Report: { } report } || !IsNodeId(sender) || report.Node != sender || report.Cluster != state.Cluster ||
            EffectiveReportCoordinator(state, report.Kind) != self || report.Completed < App.Now - ReportLifetime ||
            report.Completed > App.Now + 60_000)
            throw new UnauthorizedAccessException("Отчёт не относится к действующему составу PNT.");
        var member = VerifyMember(state, report.Node);
        if (self != state.Coordinator && (LocalView() is not { } local || !local.Observation.Reachable.Contains(report.Node, StringComparer.Ordinal)) ||
            !VerifyReport(proof, member.Node, member.Fingerprint) ||
            report.Revision is null && (IsDeparture(report.Kind) || allowLocalReport?.Invoke(report.Kind) != true))
            throw new UnauthorizedAccessException("Отчёт об операции не подписан узлом PNT.");

        await RecordReport(proof, token);
        var departure = SuccessfulDeparture(report) ? CoordinatorState.Load(db) : null;
        if (SuccessfulDeparture(report) && (departure is null || !CoordinatorState.HasDeparture(departure, report.Node, report.Id)))
            throw new IOException("Подписанная конфигурация ещё не подтверждает выход узла PNT.");
        var receipt = new ReportAcknowledgement(report.Id, state.Cluster, report.Node, self, state.Revision, ReportHash(proof),
            departure?.Configuration.Revision);
        return new(new(receipt, identity.RawData, CoordinatorMigration.Sign(AcknowledgementBytes(receipt), identity)), departure);
    }

    async Task RecordReport(SignedCoordinatorNodeOperationReport proof, CancellationToken token)
    {
        await recording.WaitAsync(token);
        try
        {
            var report = proof.Report;
            var reports = ReadList<CoordinatorNodeOperationReport>(db.Get(ReportsKey));
            if (reports.FirstOrDefault(saved => saved.Id == report.Id) is { } previous)
            {
                if (ReportValueHash(previous) != ReportValueHash(report))
                    throw new UnauthorizedAccessException("Идентификатор принадлежит другому отчёту PNT.");
                return;
            }
            if (reportReceived is not null) await reportReceived(proof, token);
            db.WriteCoordinatorMetadata((read, write) =>
            {
                var before = ReadList<CoordinatorNodeOperationReport>(read(ReportsKey));
                var recent = before.Where(item => item.Cluster == report.Cluster && item.Completed > App.Now - ReportLifetime)
                    .TakeLast(MaximumRecordedReports - 1);
                write(ReportsKey, recent.Append(report).ToArray());
                return true;
            });
        }
        finally { recording.Release(); }
    }

    string EffectiveReportCoordinator(CoordinatorConfiguration state, string kind) => IsDeparture(kind)
        ? state.Coordinator : LocalView()?.Observation.Candidate ?? state.Coordinator;

    static void DemandReportRoom(string cluster, Func<string, string?> read, IEnumerable<Execution> executions)
    {
        if (PendingReports(read(QueueKey), cluster).Length + executions.Count(item => item.Cluster == cluster && item.Result is null) >= MaximumPendingReports)
            throw new IOException("Очередь отчётов PNT заполнена. Дождитесь связи с координатором.");
    }

    static void EnqueueReport(Func<string, string?> read, Action<string, object?> write, SignedCoordinatorNodeOperationReport proof)
    {
        var pending = PendingReports(read(QueueKey), proof.Report.Cluster);
        if (pending.Length >= MaximumPendingReports) throw new IOException("Очередь отчётов PNT заполнена.");
        write(QueueKey, pending.Append(proof).ToArray());
    }

    static SignedCoordinatorNodeOperationReport[] PendingReports(string? raw, string cluster) =>
        ReadList<SignedCoordinatorNodeOperationReport>(raw).Where(item => item.Report.Cluster == cluster &&
            item.Report.Completed >= App.Now - ReportLifetime).ToArray();

    static T[] ReadList<T>(string? raw) => raw is null ? [] : JsonSerializer.Deserialize<T[]>(raw, App.Json) ?? [];

    SignedCoordinatorNodeOperationReport SignReport(CoordinatorNodeOperationReport report) =>
        new(report, identity.RawData, CoordinatorMigration.Sign(ReportBytes(report), identity));

    internal static bool VerifyReport(SignedCoordinatorNodeOperationReport? proof, string node, string fingerprint) =>
        proof is { Report: { } report } && report.Node == node && IsNodeId(node) && report.Id != Guid.Empty &&
        !string.IsNullOrWhiteSpace(report.Cluster) && report.Cluster.Length <= 256 && ValidKind(report.Kind) &&
        ValidHash(report.IntentHash) && report.Completed > 0 && (report.Error is null || report.Error is { Length: > 0 and <= MaximumErrorChars }) &&
        ValidData(report.Details, MaximumReportChars) && (report.Revision is null ? report.Coordinator is null && report.ResultHash is null :
            report.Revision != Guid.Empty && IsNodeId(report.Coordinator) && ValidHash(report.ResultHash) && report.Details is null) &&
        CoordinatorMigration.Verify(ReportBytes(report), node, fingerprint, proof.Certificate, proof.Signature);

    static bool ValidHash(string? hash) => hash is { Length: 64 } && hash.All(char.IsAsciiHexDigitLower);
    static bool IsDeparture(string kind) => kind == "node-leave";
    static bool SuccessfulDeparture(CoordinatorNodeOperationReport report) => IsDeparture(report.Kind) && report.Error is null;
    static string ReportHash(SignedCoordinatorNodeOperationReport proof) => ReportValueHash(proof.Report);
    static string ReportValueHash(CoordinatorNodeOperationReport report) => Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(ReportBytes(report)));
    static byte[] ReportBytes(CoordinatorNodeOperationReport report) => Bytes("pnt-node-operation-report-v1", report);
    static byte[] AcknowledgementBytes(ReportAcknowledgement receipt) => Bytes("pnt-node-operation-report-acknowledgement-v1", receipt);
}
