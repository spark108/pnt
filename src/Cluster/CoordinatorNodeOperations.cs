using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Core;
using Pnt.Platform;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorNodeOperation(string Target, string Kind, JsonElement? Payload)
{
    [JsonIgnore] internal Guid RequestId { get; init; }
    [JsonIgnore] internal string? Actor { get; init; }
}

internal sealed partial class CoordinatorNodeOperations(Store db, X509Certificate2 identity, CoordinatorMigration? migration,
    RouteTransport routing, Func<CoordinatorNodeOperation, CancellationToken, Task<JsonElement?>> execute,
    Func<string, TimeSpan>? executionTimeout = null, StorageControl? storage = null,
    Func<SignedCoordinatorNodeOperationReport, CancellationToken, Task>? reportReceived = null,
    Func<string, bool>? allowLocalReport = null,
    Func<string, Guid, CancellationToken, Task<SignedCoordinatorConfiguration?>>? fetchDeparture = null)
{
    internal const string LocalRequest = "local-coordinator-node-operation";
    internal const string SubmitRequest = "coordinator-node-operation-request";
    internal const string ApplyRequest = "coordinator-node-operation-apply";
    internal const string ReportRequest = "coordinator-node-operation-report";
    const string Pending = "report-pending";
    const int MaximumPayloadChars = Peer.MaxMessageBytes / 8;
    const int MaximumResultChars = 64 * 1024;
    const int MaximumReportChars = 2048;
    const int MaximumErrorChars = 512;
    const long StartWindow = 45_000;
    readonly string self = Certificate.Id(identity);

    sealed record Intent(Guid Id, string Cluster, Guid Revision, string Coordinator, string Requester, long Expires,
        CoordinatorNodeOperation Operation);
    sealed record SignedIntent(Intent Intent, byte[] Certificate, byte[] Signature);
    sealed record Instruction(Intent Intent, string? Scope, long Expires);
    sealed record SignedInstruction(Instruction Instruction, CoordinatorPartitionProof? Partition, byte[] Certificate, byte[] Signature);
    sealed record OperationResult(SignedCoordinatorNodeOperationReport Proof, JsonElement? Value, string? Failure);

    internal static bool RequiresLocalAdministrator(string? kind) => kind is not ("node-name" or "node-maintenance" or "proxy-settings" or "vpn-runtime");

    internal static async Task<JsonElement?> Request(X509Certificate2 identity, string target, string kind,
        JsonElement? payload = null, TimeSpan? timeout = null)
    {
        LocalAccess.Demand();
        string? secret = null;
        if (RequiresLocalAdministrator(kind))
        {
            LocalAccess.DemandAdministrator();
            secret = StorageControl.ReadLocalAuthority(App.Dir);
        }
        var reply = await CoordinatorMigration.Request(identity, new Message(LocalRequest, Target: target, Name: kind, StoreData: payload,
            Secret: secret), timeout ?? TimeSpan.FromMinutes(5));
        if (reply.Name == Pending) Console.Error.WriteLine("Локальное изменение применено. Отчёт координатору PNT поставлен в очередь.");
        return reply.StoreData;
    }

    internal async Task<Message> Command(Message request, CancellationToken token)
    {
        try
        {
            if (request.Type != LocalRequest) throw new ArgumentException("Неизвестный локальный запрос операции PNT.");
            var target = request.Target is null ? self : db.Resolve(request.Target)?.Id ?? throw new ArgumentException("Узел PNT не найден.");
            var operation = new CoordinatorNodeOperation(target, request.Name ?? "", request.StoreData);
            var result = await RunCommand(operation, token);
            return new(request.Type, Name: result.Delivered ? null : Pending, StoreData: result.Value);
        }
        catch (Exception error) when (OperationalFailure(error, token))
        { return new(request.Type, Error: ErrorText(error)); }
    }

    internal Task<JsonElement?> RunLocal(string kind, JsonElement? payload, CancellationToken token) =>
        Submit(new(self, kind, payload), token);

    internal async Task<JsonElement?> Submit(CoordinatorNodeOperation operation, CancellationToken token)
    {
        var (result, delivered) = await RunCommand(operation, token);
        if (!delivered) Console.Error.WriteLine("Локальное изменение применено. Отчёт координатору PNT поставлен в очередь.");
        return result;
    }

    async Task<(JsonElement? Value, bool Delivered)> RunCommand(CoordinatorNodeOperation operation, CancellationToken token)
    {
        if (!ValidOperation(operation)) throw new ArgumentException("Некорректная операция над узлом PNT.");
        if (CoordinatorState.Load(db) is null)
        {
            if (operation.Target != self || CoordinatorEnrollment.Bootstrap(db) is not null)
                throw new UnauthorizedAccessException("Операция требует действующего координатора PNT.");
            return (await execute(operation with { RequestId = Guid.NewGuid(), Actor = self }, token), true);
        }

        var state = Active(allowDuringRollout: IsLocalMaintenanceCompletion(operation));
        var partition = LocalView();
        var issuer = IsDeparture(operation.Kind) ? state.Coordinator : partition?.Observation.Candidate ?? state.Coordinator;
        VerifyMember(state, operation.Target);
        var intent = new Intent(Guid.NewGuid(), state.Cluster, state.Revision, issuer, self, App.Now + StartWindow, operation);
        if (operation.Target == self)
        {
            var receipt = await Execute(intent, replayUntil: intent.Expires, token);
            var delivered = await TryDeliver(receipt.Proof, token);
            return (Unwrap(receipt), delivered);
        }

        if (partition is not null && !partition.Observation.Reachable.Contains(operation.Target, StringComparer.Ordinal))
            throw new IOException("Целевой узел вне подтверждённой связной части PNT.");
        var signed = new SignedIntent(intent, identity.RawData, CoordinatorMigration.Sign(IntentBytes(intent), identity));
        if (issuer == self) return (Unwrap(await Issue(state, signed, token)), true);

        var reply = await Routed(issuer, SubmitRequest, signed, ExecutionLimit(operation.Kind) + TimeSpan.FromSeconds(55), token);
        var outcome = Read<OperationResult>(reply);
        VerifyOutcome(state, intent, outcome);
        return (Unwrap(outcome), true);
    }

    internal async Task<Message> Receive(Message request, CancellationToken token)
    {
        try
        {
            if (request.Target != self) throw new UnauthorizedAccessException("Операция предназначена другому узлу PNT.");
            var state = Active(allowDuringRollout: request.Type == ReportRequest);
            return request.Type switch
            {
                SubmitRequest => Reply(request, await Issue(state, Read<SignedIntent>(request), token, request.Id)),
                ApplyRequest => Reply(request, await Apply(state, Read<SignedInstruction>(request), token, request.Id)),
                ReportRequest => await ReplyToReport(state, request, token),
                _ => throw new ArgumentException("Неизвестный запрос операции PNT.")
            };
        }
        catch (Exception error) when (OperationalFailure(error, token))
        { return new(request.Type, Id: self, RequestId: request.RequestId, Error: ErrorText(error)); }
    }

    async Task<OperationResult> Issue(CoordinatorConfiguration state, SignedIntent proof, CancellationToken token, string? sender = null)
    {
        if (proof is not { Intent: { Operation: { } operation } intent } || intent.Coordinator != self || intent.Requester != (sender ?? self) ||
            intent.Requester == operation.Target || !ValidIntent(state, intent) || !Live(intent.Expires))
            throw new UnauthorizedAccessException("Недействительная заявка на изменение узла PNT.");
        var member = VerifyMember(state, intent.Requester);
        VerifyMember(state, operation.Target);
        if (!CoordinatorMigration.Verify(IntentBytes(intent), member.Node, member.Fingerprint, proof.Certificate, proof.Signature))
            throw new UnauthorizedAccessException("Заявка на изменение узла PNT не подписана инициатором.");

        CoordinatorPartitionProof? partition = null;
        if (state.Coordinator != self)
        {
            partition = LocalView();
            if (IsDeparture(operation.Kind) || partition?.Observation.Candidate != self || !InScope(partition, intent))
                throw new UnauthorizedAccessException("Команду выдаёт подтверждённый координатор связной части PNT.");
            var global = VerifyMember(state, state.Coordinator, allowRevoked: true);
            if (await new CoordinatorTopology(db, identity).Confirm(state, global, routing, token,
                observeNewer: latest => migration?.Accept(latest, storage)))
            {
                CoordinatorPartitionState.Observe(db, identity, [self, global.Node], expectedRevision: state.Revision);
                throw new IOException("Связь с действующим координатором восстановлена. Повторите команду.");
            }
            if (CurrentScope() != CoordinatorPartitionEdits.ScopeDigest(partition))
                throw new IOException("Состав связной части PNT изменился. Повторите команду.");
        }

        EnsureCurrent(state);
        var instruction = new Instruction(intent, partition is null ? null : CoordinatorPartitionEdits.ScopeDigest(partition), App.Now + StartWindow);
        var signed = new SignedInstruction(instruction, partition, identity.RawData, CoordinatorMigration.Sign(InstructionBytes(instruction), identity));
        var outcome = operation.Target == self ? await Apply(state, signed, token, self) :
            Read<OperationResult>(await Routed(operation.Target, ApplyRequest, signed, ExecutionLimit(operation.Kind) + TimeSpan.FromSeconds(12), token));
        VerifyOutcome(state, intent, outcome);
        await RecordReport(outcome.Proof, token);
        return outcome;
    }

    async Task<OperationResult> Apply(CoordinatorConfiguration state, SignedInstruction proof, CancellationToken token, string? sender)
    {
        if (proof is not { Instruction: { Intent: { Operation: { } operation } intent } instruction } || sender != intent.Coordinator ||
            intent.Requester == self || !ValidIntent(state, intent) || intent.Operation.Target != self || !Live(instruction.Expires))
            throw new UnauthorizedAccessException("Команда изменения узла PNT устарела или относится к другому узлу.");
        var signer = VerifyMember(state, intent.Coordinator);
        VerifyMember(state, intent.Requester);
        if (!CoordinatorMigration.Verify(InstructionBytes(instruction), signer.Node, signer.Fingerprint, proof.Certificate, proof.Signature))
            throw new UnauthorizedAccessException("Команда изменения узла не подписана координатором PNT.");
        if (instruction.Scope is null)
        {
            if (proof.Partition is not null || signer.Node != state.Coordinator)
                throw new UnauthorizedAccessException("Команду изменения узла выдаёт действующий координатор PNT.");
        }
        else if (IsDeparture(operation.Kind) || LocalView() is not { Observation: { } local } || proof.Partition is not { Observation: { } remote } partition ||
            remote.Observer != signer.Node || !CoordinatorPartitionState.Verify(db, partition) ||
            !CoordinatorPartitionEdits.SameView(local, remote) || !InScope(partition, intent) ||
            CoordinatorPartitionEdits.ScopeDigest(partition) != instruction.Scope)
            throw new UnauthorizedAccessException("Команда изменения узла относится к другой части PNT.");

        EnsureCurrent(state);
        var result = await Execute(intent, instruction.Expires, token);
        if (SuccessfulDeparture(result.Proof.Report) && !await TryDeliver(result.Proof, token))
            throw new IOException("Выход запрошен на узле. Подписанный состав ожидает подтверждения координатора PNT.");
        return result;
    }

    async Task<Message> Routed<T>(string target, string type, T proof, TimeSpan responseTimeout, CancellationToken token)
    {
        using var route = CancellationTokenSource.CreateLinkedTokenSource(token);
        route.CancelAfter(TimeSpan.FromSeconds(10));
        using var peer = await routing.Connect(target, cancellation: route.Token);
        var request = await RouteTransport.SendTask(peer, new Message(type, Id: self, Target: target,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json))).WaitAsync(route.Token);
        var response = await RouteTransport.ReadResult(peer, request.RequestId, responseTimeout, token);
        if (response.Type != type || response.Id != target || response.Error is not null)
            throw new IOException(response.Error ?? "Узел PNT не подтвердил операцию.");
        return response;
    }

    bool IsLocalMaintenanceCompletion(CoordinatorNodeOperation operation) =>
        operation.Target == self && operation.Kind == NodeManagement.MaintenanceOperation &&
        operation.Payload is { ValueKind: JsonValueKind.False };

    CoordinatorConfiguration Active(bool allowDuringRollout = false)
    {
        if (CoordinatorState.Load(db)?.Configuration is not { Mode: CoordinatorState.Ready } state ||
            !CoordinatorState.WasActivated(db) || state.Cluster != db.Get("cluster") || db.Get("left") == "1" ||
            db.Self() is not { Removed: false } own || own.Id != self || own.Cert != Certificate.Fingerprint(identity))
            throw new UnauthorizedAccessException("Операция требует действующего подписанного состава PNT.");
        VerifyMember(state, self);
        if (!allowDuringRollout && (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db) ||
            CoordinatorUpdateState.BlocksClusterChanges(db)))
            throw new IOException("Операции над узлами приостановлены на время обновления PNT.");
        return state;
    }

    void EnsureCurrent(CoordinatorConfiguration state)
    {
        if (Active().Revision != state.Revision)
            throw new IOException("Ревизия координатора PNT изменилась. Повторите команду.");
    }

    CoordinatorMember VerifyMember(CoordinatorConfiguration state, string id, bool allowRevoked = false)
    {
        if (state.Members.FirstOrDefault(member => member.Node == id) is not { } entry ||
            (!allowRevoked && (db.Resolve(id)?.Cert != entry.Fingerprint || CoordinatorRevocations.Contains(db, id, entry.Fingerprint))))
            throw new UnauthorizedAccessException("Узел вне действующего подписанного состава PNT.");
        return entry;
    }

    CoordinatorPartitionProof? LocalView() => CoordinatorPartitionEdits.LocalView(db, requireRelay: false);
    string? CurrentScope() => LocalView() is { } scope ? CoordinatorPartitionEdits.ScopeDigest(scope) : null;
    static bool InScope(CoordinatorPartitionProof partition, Intent intent) =>
        partition.Observation.Reachable.Contains(intent.Requester, StringComparer.Ordinal) &&
        partition.Observation.Reachable.Contains(intent.Operation.Target, StringComparer.Ordinal);

    static bool ValidIntent(CoordinatorConfiguration state, Intent intent) => intent.Id != Guid.Empty &&
        intent.Cluster == state.Cluster && intent.Revision == state.Revision && IsNodeId(intent.Coordinator) &&
        IsNodeId(intent.Requester) && ValidOperation(intent.Operation);

    static bool IsNodeId(string? node) => node is { Length: 16 } && node.All(char.IsAsciiHexDigitLower);
    static bool ValidKind(string? kind) => kind is { Length: > 0 and <= 80 } &&
        kind.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.');
    static bool ValidData(JsonElement? data, int limit) => data is null ||
        data.Value.ValueKind != JsonValueKind.Undefined && data.Value.GetRawText().Length <= limit;
    static bool ValidOperation(CoordinatorNodeOperation? operation) => operation is not null && IsNodeId(operation.Target) &&
        ValidKind(operation.Kind) && ValidData(operation.Payload, MaximumPayloadChars);
    static bool Live(long expires) => expires > App.Now && expires <= App.Now + 60_000;

    void VerifyOutcome(CoordinatorConfiguration state, Intent intent, OperationResult result)
    {
        var target = state.Members.First(member => member.Node == intent.Operation.Target);
        if (result is not { Proof.Report: { } receipt } || receipt.Id != intent.Id || receipt.IntentHash != IntentHash(intent) ||
            receipt.Kind != intent.Operation.Kind || receipt.Cluster != intent.Cluster || receipt.Revision != intent.Revision ||
            receipt.Coordinator != intent.Coordinator || receipt.Completed < intent.Expires - StartWindow - 60_000 || receipt.Completed > App.Now + 60_000 ||
            !ValidData(result.Value, MaximumResultChars) || result.Failure?.Length > MaximumErrorChars ||
            (receipt.Error is null) != (result.Failure is null) || receipt.Details is not null || receipt.ResultHash != ResultHash(result.Value, result.Failure) ||
            !VerifyReport(result.Proof, target.Node, target.Fingerprint))
            throw new UnauthorizedAccessException("Результат операции не подтверждён подписью целевого узла PNT.");
    }

    TimeSpan ExecutionLimit(string kind) => executionTimeout?.Invoke(kind) is { } limit && limit > TimeSpan.Zero && limit <= TimeSpan.FromHours(1)
        ? limit : TimeSpan.FromMinutes(3);
    static JsonElement? Unwrap(OperationResult result) => result.Failure is { } error ? throw new IOException(error) : result.Value;
    Message Reply<T>(Message request, T proof) => new(request.Type, Id: self, RequestId: request.RequestId,
        StoreData: JsonSerializer.SerializeToElement(proof, App.Json));
    static T Read<T>(Message message) where T : class => message.StoreData?.Deserialize<T>(App.Json) ?? throw new IOException("Некорректный ответ операции PNT.");
    static bool OperationalFailure(Exception error, CancellationToken token) => !token.IsCancellationRequested &&
        error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or OperationCanceledException or
            TimeoutException or JsonException or CryptographicException or SocketException or AuthenticationException or NotSupportedException or
            System.ComponentModel.Win32Exception or Microsoft.Data.Sqlite.SqliteException;
    static string ErrorText(Exception error)
    {
        var message = error.GetBaseException().Message;
        return string.IsNullOrWhiteSpace(message) ? "Операция PNT завершилась ошибкой." : message[..Math.Min(message.Length, MaximumErrorChars)];
    }
    static string IntentHash(Intent intent) => Convert.ToHexStringLower(SHA256.HashData(IntentBytes(intent)));
    static string ResultHash(JsonElement? result, string? failure) =>
        Convert.ToHexStringLower(SHA256.HashData(Bytes("pnt-node-operation-result-v1", new { Result = result, Failure = failure })));
    static byte[] IntentBytes(Intent intent) => Bytes("pnt-node-operation-intent-v1", intent);
    static byte[] InstructionBytes(Instruction instruction) => Bytes("pnt-node-operation-instruction-v1", instruction);
    static byte[] Bytes<T>(string purpose, T value) => JsonSerializer.SerializeToUtf8Bytes(new { Purpose = purpose, Value = value }, App.Json);
}
