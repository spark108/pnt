using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorHandoff(string Target, SignedCoordinatorConfiguration State, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorReadiness(string Challenge, string Node, string Cluster, Guid Revision, string Release);
internal sealed record SignedCoordinatorReadiness(CoordinatorReadiness Readiness, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorUpdateIntent(Guid Request, string Requester, string Cluster, Guid Revision, string Coordinator);
internal sealed record SignedCoordinatorUpdateIntent(CoordinatorUpdateIntent Intent, byte[] Certificate, byte[] Signature);
internal sealed record SignedCoordinatorUpdateReceipt(CoordinatorUpdateIntent Intent, CoordinatorUpdateOperation Operation,
    byte[] Certificate, byte[] Signature);

internal sealed class CoordinatorMigration(Store db, X509Certificate2 identity)
{
    internal const string FinishRequest = "local-coordinator-finish";
    internal const string VerifyRequest = "local-coordinator-verify";
    internal const string UpdateLocalRequest = "local-coordinator-update";
    internal const string UpdateRequest = "coordinator-update";
    const string UpdateReply = "coordinator-update-result";
    internal const string ProbeRequest = "coordinator-migration-probe";
    const string ProbeReply = "coordinator-migration-ready";
    const int MaxHandoffSize = 1024 * 1024;
    readonly string local = Certificate.Id(identity);
    SignedCoordinatorConfiguration? current = CoordinatorState.Load(db);
    readonly SemaphoreSlim finish = new(1, 1);
    volatile bool started;

    internal SignedCoordinatorConfiguration? Current => Volatile.Read(ref current);
    internal void Refresh()
    {
        if (CoordinatorState.Load(db) is { } latest) Publish(latest);
    }
    internal bool ReadOnly => Current?.Configuration.Mode == CoordinatorState.Audit;
    internal bool SystemWrites => Current?.Configuration.Coordinator == local && db.Self() is { Removed: false } self &&
        db.Get("left") != "1" && !CoordinatorRevocations.Contains(db, self);

    internal void Start()
    {
        if (Current?.Configuration is not { } state) return;
        if (db.Get("left") == "1" && db.Self() is { Removed: true } departed && departed.Id == local &&
            departed.Cert == Certificate.Fingerprint(identity) && state.Members.All(member => member.Node != local))
            return;
        var fingerprint = Certificate.Fingerprint(identity);
        if (db.Get("cluster") != state.Cluster || db.Get("left") == "1" ||
            db.Self() is not { Removed: false } own || own.Id != local || own.Cert != fingerprint ||
            !state.Members.Any(member => member.Node == local && member.Fingerprint == fingerprint))
            throw new UnauthorizedAccessException("Локальная идентичность не совпадает с назначением координатора PNT.");
        if (state.Mode == CoordinatorState.Audit && state.Release != ComponentRelease.Installed)
            throw new IOException("Установленная сборка не соответствует ревизии холодного перехода PNT.");
        started = CoordinatorState.Activate(db);
    }

    internal void Accept(SignedCoordinatorConfiguration incoming, StorageControl? storage)
    {
        if (Current is null || Current.Configuration.Revision == incoming.Configuration?.Revision) return;
        bool Apply()
        {
            if (!CoordinatorState.Accept(db, incoming)) return false;
            Publish(incoming);
            return true;
        }
        if (storage is null) Apply();
        else storage.ChangeAuditState(Apply);
    }

    internal SignedCoordinatorConfiguration Transfer(Guid expectedRevision, string target)
    {
        var next = CoordinatorState.Transfer(db, identity, expectedRevision, target);
        Publish(next);
        return next;
    }

    internal SignedCoordinatorConfiguration Place(Guid expectedRevision, CoordinatorPriorityMove move)
    {
        var next = CoordinatorState.Place(db, identity, expectedRevision, move.Node, move.After, move.Before);
        Publish(next);
        return next;
    }

    internal SignedCoordinatorConfiguration PlaceParent(Guid expectedRevision, string child, string? parent)
    {
        var next = CoordinatorState.PlaceParent(db, identity, expectedRevision, child, parent);
        Publish(next);
        return next;
    }

    internal SignedCoordinatorConfiguration SetRelay(Guid expectedRevision, string node, bool enabled)
    {
        var next = CoordinatorState.SetRelay(db, identity, expectedRevision, node, enabled);
        Publish(next);
        return next;
    }

    void Publish(SignedCoordinatorConfiguration next)
    {
        while (true)
        {
            var saved = Current;
            if (saved?.Configuration.Sequence >= next.Configuration.Sequence ||
                ReferenceEquals(Interlocked.CompareExchange(ref current, next, saved), saved)) return;
        }
    }

    internal static int Bootstrap(string directory, X509Certificate2 identity, string[] args)
    {
        var preparation = args switch
        {
            [var value] => (value, (string?)null, (string?)null),
            [var value, "--source", var source] => (value, source, null),
            [var value, "--retire-wave", var wave] => (value, null, wave),
            [var value, "--source", var source, "--retire-wave", var wave] => (value, source, wave),
            ["import", var value, _] => (value, null, null),
            ["verify" or "rollback", var value] => (value, null, null),
            _ => throw new ArgumentException("Некорректная операция холодного перехода PNT.")
        };
        var (release, coldSource, retireWave) = preparation;
        if (!UpdateRollout.Revision(release) || ComponentRelease.Installed != release)
            throw new IOException("Бинарник PNT не соответствует точной SHA-ревизии перехода.");
        if (args is ["verify", _])
        {
            using var live = Store.Connect(identity);
            var state = CoordinatorState.Load(live)?.Configuration;
            if (state is null || state.Release != release || state.Mode != CoordinatorState.Audit ||
                !CoordinatorState.WasActivated(live) || live.Self() is not { Removed: false } own ||
                own.Id != Certificate.Id(identity) || own.SoftwareRevision != release ||
                !state.Members.Any(member => member.Node == own.Id && member.Fingerprint == own.Cert))
                throw new IOException("Служба PNT не подтвердила состояние холодного перехода.");
            Request(identity, new Message(VerifyRequest, Name: release), TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
            return 0;
        }

        using var owner = Store.AcquireOwnership(directory);
        var path = Path.Combine(directory, "pnt.db");
        if (!File.Exists(path)) throw new IOException("Холодное обновление требует существующего узла PNT.");
        using var db = new Store(path);
        if (args is ["rollback", _])
        {
            if (!CoordinatorState.RollbackUnstarted(db, release))
                throw new IOException("Состояние перехода уже активировано или относится к другой ревизии.");
            return 0;
        }

        var previous = CoordinatorState.Load(db);
        if (previous is not null &&
            (previous.Configuration.Release != release || previous.Configuration.Mode != CoordinatorState.Audit))
            throw new IOException("На узле уже настроен другой переход или началась штатная работа.");
        if (args is ["import", _, var file])
        {
            using var input = File.OpenRead(file);
            if (input.Length > MaxHandoffSize) throw new IOException("Файл назначения слишком большой.");
            var handoff = JsonSerializer.Deserialize<CoordinatorHandoff>(input, App.Json)
                ?? throw new IOException("Файл назначения координатора пуст.");
            var incoming = handoff.State?.Configuration;
            if (incoming is null || handoff.Target != Certificate.Id(identity) || incoming.Release != release ||
                db.Resolve(incoming.Coordinator) is not { Removed: false } signer ||
                !Verify(HandoffData(handoff.Target, handoff.State!), signer.Id, signer.Cert, handoff.Certificate, handoff.Signature))
                throw new IOException("Назначение не подписано координатором для этого узла и ревизии.");
            if (previous is not null && previous.Configuration.Revision != incoming.Revision)
                throw new IOException("На узле закреплено другое назначение координатора.");
            CoordinatorState.Import(db, handoff.State!, incoming.Coordinator);
        }
        else
        {
            if (previous is not null && previous.Configuration.Coordinator != Certificate.Id(identity))
                throw new IOException("На узле уже закреплён другой координатор. Используйте полученное назначение.");
            if (coldSource is not null)
                CoordinatorRelease.RetainColdSource(directory, release, coldSource, CancellationToken.None).GetAwaiter().GetResult();
            CoordinatorState.Bootstrap(db, identity, release, retireWave);
        }
        Console.WriteLine(previous is null ? "prepared" : "existing");
        return 0;
    }

    internal static void Export(Store db, X509Certificate2 identity, string target, string file)
    {
        WriteHandoff(CreateHandoff(db, identity, target), file);
    }

    internal static CoordinatorHandoff CreateHandoff(Store db, X509Certificate2 identity, string target)
    {
        var state = CoordinatorState.Load(db);
        if (state is null || state.Configuration.Mode != CoordinatorState.Audit ||
            state.Configuration.Coordinator != Certificate.Id(identity) || !CoordinatorState.WasActivated(db) ||
            db.Self() is not { Removed: false } || db.Get("left") == "1")
            throw new UnauthorizedAccessException("Выдавать назначения может действующий координатор перехода.");
        var node = db.Resolve(target) ?? throw new IOException("Узел назначения не найден.");
        if (!state.Configuration.Members.Any(member => member.Node == node.Id && member.Fingerprint == node.Cert))
            throw new IOException("Узел отсутствует в таблице холодного перехода.");
        return new CoordinatorHandoff(node.Id, state, identity.RawData, Sign(HandoffData(node.Id, state), identity));
    }

    internal static void WriteHandoff(CoordinatorHandoff handoff, string file)
    {
        var destination = Path.GetFullPath(file);
        var temporary = Path.Combine(Path.GetDirectoryName(destination)!, ".pnt-coordinator-" + Guid.NewGuid().ToString("N"));
        var options = new FileStreamOptions { Access = FileAccess.Write, Mode = FileMode.CreateNew };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            using (var output = new FileStream(temporary, options))
                JsonSerializer.Serialize(output, handoff, App.Json);
            File.Move(temporary, destination);
        }
        finally { File.Delete(temporary); }
    }

    internal static async Task<bool> ConfirmParticipant(CoordinatorConfiguration state, CoordinatorMember member,
        RouteTransport routing, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(12));
        try
        {
            var challenge = Guid.NewGuid().ToString("N");
            using var peer = await routing.Connect(member.Node, cancellation: budget.Token);
            var request = await RouteTransport.SendTask(peer, new Message(ProbeRequest, Id: state.Coordinator,
                Target: member.Node, Secret: challenge, Name: state.Revision.ToString("N")));
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), budget.Token);
            return VerifyProbe(reply, new CoordinatorReadiness(challenge, member.Node, state.Cluster, state.Revision, state.Release),
                member.Fingerprint);
        }
        catch (Exception error) when (!token.IsCancellationRequested && error is IOException or System.Net.Sockets.SocketException or
            AuthenticationException or OperationCanceledException or TimeoutException or JsonException or ArgumentException)
        {
            return false;
        }
    }

    internal static Task RequestFinish(X509Certificate2 identity, CancellationToken token = default) =>
        Request(identity, new Message(FinishRequest, Secret: StorageControl.ReadLocalAuthority(App.Dir)), TimeSpan.FromMinutes(2), token);

    internal static async Task<CoordinatorUpdateOperation> RequestUpdate(X509Certificate2 identity, CancellationToken token = default)
    {
        var response = await Request(identity,
            new Message(UpdateLocalRequest, Secret: StorageControl.ReadLocalAuthority(App.Dir)), TimeSpan.FromSeconds(45), token);
        return response.StoreData?.Deserialize<CoordinatorUpdateOperation>(App.Json) ??
            throw new IOException("Служба PNT не вернула идентификатор заявки.");
    }

    internal static async Task<Message> Request(X509Certificate2 identity, Message message, TimeSpan timeout, CancellationToken token = default)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(timeout);
        using var peer = await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(identity), identity, budget.Token);
        await Peer.Send(peer.Stream, message, budget.Token);
        var reply = await Peer.Read(peer.Stream, budget.Token);
        if (reply?.Type != message.Type || reply.Error is not null)
            throw new IOException(reply?.Error ?? "Служба не подтвердила состояние перехода.");
        return reply;
    }

    internal bool RunningInAudit(string? release, StorageControl? storage) =>
        started && ReadOnly && Current!.Configuration.Release == release &&
        release == ComponentRelease.Installed && storage?.AuditReady() == true;

    internal async Task Finish(StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        if (!await finish.WaitAsync(0, token)) throw new IOException("Проверка участников перехода уже выполняется.");
        try
        {
            if (Current?.Configuration is not { } state || state.Coordinator != local || !SystemWrites)
                throw new UnauthorizedAccessException("Завершить переход может только действующий координатор.");
            if (state.Mode == CoordinatorState.Ready) return;
            if (storage is null || !RunningInAudit(state.Release, storage))
                throw new IOException("Координатор не подтвердил локальное хранилище и ревизию.");

            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(55));
            using var parallel = new SemaphoreSlim(8);
            var verified = await Task.WhenAll(state.Members.Where(member => member.Node != local).Select(async member =>
            {
                try
                {
                    await parallel.WaitAsync(budget.Token);
                    try
                    {
                        var challenge = Guid.NewGuid().ToString("N");
                        using var peer = await routing.Connect(member.Node, cancellation: budget.Token);
                        var request = await RouteTransport.SendTask(peer, new Message(ProbeRequest, Id: local,
                            Target: member.Node, Secret: challenge, Name: state.Revision.ToString("N")));
                        var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), budget.Token);
                        var expected = new CoordinatorReadiness(challenge, member.Node, state.Cluster, state.Revision, state.Release);
                        return (member.Node, Ready: VerifyProbe(reply, expected, member.Fingerprint));
                    }
                    finally { parallel.Release(); }
                }
                catch (Exception e) when (e is IOException or System.Net.Sockets.SocketException or AuthenticationException or
                    OperationCanceledException or TimeoutException or JsonException or ArgumentException)
                {
                    return (member.Node, Ready: false);
                }
            }));
            token.ThrowIfCancellationRequested();
            var missing = verified.Where(item => !item.Ready).Select(item => item.Node).ToArray();
            if (missing.Length != 0)
                throw new IOException($"Узлы не подтвердили ревизию и аудит ({missing.Length}): {string.Join(", ", missing.Take(12))}.");
            storage.ChangeAuditState(() =>
            {
                var result = CoordinatorState.Complete(db, identity, state.Revision);
                Publish(result);
                return result;
            });
            if (CoordinatorColdMigration.Load(db) is null)
            {
                try { CoordinatorRelease.RemoveColdSource(App.Dir, state.Release); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                { Console.Error.WriteLine("pnt: очистка исходников холодного перехода: " + error.Message); }
            }
        }
        finally { finish.Release(); }
    }

    internal Message Probe(Message request, StorageControl? storage)
    {
        if (Current?.Configuration is { } state && state.Mode == CoordinatorState.Audit &&
            request.Id == state.Coordinator && request.Target == local &&
            request.Name == state.Revision.ToString("N") && request.Secret is { Length: 32 } challenge && challenge.All(Uri.IsHexDigit) &&
            RunningInAudit(state.Release, storage) &&
            db.Self() is { Removed: false } own && own.SoftwareRevision == state.Release)
        {
            var readiness = new CoordinatorReadiness(challenge, local, state.Cluster, state.Revision, state.Release);
            var proof = new SignedCoordinatorReadiness(readiness, identity.RawData, Sign(ProbeData(readiness), identity));
            return new Message(ProbeReply, Id: local, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(proof, App.Json));
        }
        return new Message(ProbeReply, Id: local, RequestId: request.RequestId, Error: "Узел ещё не готов к завершению перехода.");
    }

    internal async Task<CoordinatorUpdateOperation> SubmitUpdate(RouteTransport routing, CancellationToken token)
    {
        if (!started || Current?.Configuration is not { Mode: CoordinatorState.Ready } state)
            throw new IOException("Запрос на обновление доступен после завершения холодного перехода.");
        var intent = new CoordinatorUpdateIntent(Guid.NewGuid(), local, state.Cluster, state.Revision, state.Coordinator);
        if (state.Coordinator == local)
            return CoordinatorUpdateState.Accept(db, local, state.Revision, intent.Request, intent.Requester);

        var coordinator = state.Members.Single(member => member.Node == state.Coordinator);
        var proof = new SignedCoordinatorUpdateIntent(intent, identity.RawData, Sign(UpdateIntentData(intent), identity));
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(35));
        using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
        var sent = await RouteTransport.SendTask(peer, new Message(UpdateRequest, Id: local, Target: coordinator.Node,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json)));
        var reply = await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromSeconds(10), budget.Token);
        if (reply.Type != UpdateReply || reply.Id != coordinator.Node || reply.Error is not null ||
            reply.StoreData?.Deserialize<SignedCoordinatorUpdateReceipt>(App.Json) is not { } receipt || receipt.Intent != intent ||
            receipt.Operation is not { } operation || operation.Revision != intent.Revision ||
            !Verify(UpdateReceiptData(intent, operation), coordinator.Node, coordinator.Fingerprint, receipt.Certificate, receipt.Signature))
            throw new IOException(reply.Error ?? "Координатор не подтвердил приём заявки на обновление.");
        return operation;
    }

    internal Message ReceiveUpdate(Message request)
    {
        try
        {
            if (!started || Current?.Configuration is not { Mode: CoordinatorState.Ready } state ||
                state.Coordinator != local || request.Target != local ||
                request.StoreData?.Deserialize<SignedCoordinatorUpdateIntent>(App.Json) is not { Intent: { } intent } proof ||
                intent.Cluster != state.Cluster || intent.Revision != state.Revision || intent.Coordinator != local ||
                intent.Requester != request.Id ||
                state.Members.FirstOrDefault(member => member.Node == intent.Requester) is not { } sender ||
                !Verify(UpdateIntentData(intent), sender.Node, sender.Fingerprint, proof.Certificate, proof.Signature))
                throw new UnauthorizedAccessException("Заявка не подписана участником для действующего координатора.");
            var operation = CoordinatorUpdateState.Accept(db, local, state.Revision, intent.Request, intent.Requester);
            var receipt = new SignedCoordinatorUpdateReceipt(intent, operation, identity.RawData,
                Sign(UpdateReceiptData(intent, operation), identity));
            return new Message(UpdateReply, Id: local, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(receipt, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or
            UnauthorizedAccessException or ArgumentException or JsonException)
        {
            return new Message(UpdateReply, Id: local, Error: error.Message, RequestId: request.RequestId);
        }
    }

    internal static bool VerifyProbe(Message reply, CoordinatorReadiness expected, string fingerprint) =>
        reply.Type == ProbeReply && reply.Id == expected.Node && reply.Error is null &&
        reply.StoreData?.Deserialize<SignedCoordinatorReadiness>(App.Json) is { } proof && proof.Readiness == expected &&
        Verify(ProbeData(expected), expected.Node, fingerprint, proof.Certificate, proof.Signature);

    internal static byte[] HandoffData(string target, SignedCoordinatorConfiguration state) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-handoff-v1", Target = target, State = state }, App.Json);

    static byte[] ProbeData(CoordinatorReadiness readiness) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-readiness-v1", Readiness = readiness }, App.Json);

    static byte[] UpdateIntentData(CoordinatorUpdateIntent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-update-v1", Intent = intent }, App.Json);

    static byte[] UpdateReceiptData(CoordinatorUpdateIntent intent, CoordinatorUpdateOperation operation) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-update-receipt-v1", Intent = intent, Operation = operation }, App.Json);

    internal static byte[] Sign(byte[] data, X509Certificate2 certificate)
    {
        using var key = certificate.GetECDsaPrivateKey() ?? throw new CryptographicException("Сертификат PNT не поддерживает подпись.");
        return key.SignData(data, HashAlgorithmName.SHA256);
    }

    internal static bool Verify(byte[] data, string node, string fingerprint, byte[]? certificate, byte[]? signature)
    {
        if (certificate is not { Length: > 0 and <= 4096 } || signature is not { Length: > 0 and <= 128 }) return false;
        try
        {
            using var signer = X509CertificateLoader.LoadCertificate(certificate);
            if (Certificate.Id(signer) != node || !string.Equals(Certificate.Fingerprint(signer), fingerprint, StringComparison.OrdinalIgnoreCase))
                return false;
            using var key = signer.GetECDsaPublicKey();
            return key?.VerifyData(data, signature, HashAlgorithmName.SHA256) == true;
        }
        catch (CryptographicException) { return false; }
    }
}
