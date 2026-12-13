using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Update;

internal sealed record CoordinatorUpdatePackageView(string Platform, string State, string? Sha256, string? Error);
internal sealed record CoordinatorUpdateNodeView(string Id, string Name, string? Platform, string? Installed, bool Audit,
    bool Staged, string State, int Failures, string? Error);
internal sealed record CoordinatorUpdateSuccess(Guid Operation, string Release, long At);
internal sealed record CoordinatorUpdateError(Guid Operation, long At, string Detail);
internal sealed record CoordinatorUpdateView(string Mode, string Coordinator, string? CurrentVersion, string? AvailableVersion,
    string? Detail, CoordinatorUpdateOperation? Operation, string? Release, CoordinatorUpdatePackageView[] Packages,
    CoordinatorUpdateNodeView[] Nodes, bool? Changed = null, CoordinatorUpdateSuccess? LastPrepare = null,
    CoordinatorUpdateSuccess? LastUpdate = null, CoordinatorUpdateError[]? Errors = null);

internal sealed class CoordinatorUpdateControl(Store db, X509Certificate2 identity)
{
    internal const string LocalRequest = "local-coordinator-update-control";
    internal const string RemoteRequest = "coordinator-update-control";
    const string RemoteReply = "coordinator-update-control-result";
    static readonly HttpClient Versions = new(new SocketsHttpHandler { AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(6) }) { Timeout = TimeSpan.FromSeconds(12), MaxResponseContentBufferSize = 64 * 1024 };
    readonly string self = Certificate.Id(identity);

    sealed record Intent(Guid Nonce, string Action, string Requester, string Coordinator, string Cluster, Guid Authority,
        Guid? ExpectedOperation, long Expires);
    sealed record SignedIntent(Intent Intent, byte[] Certificate, byte[] Signature);
    sealed record SignedView(Intent Intent, CoordinatorUpdateView View, byte[] Certificate, byte[] Signature);

    internal static bool Mutates(string? action) => action is "start" or "prepare" or "abort";

    internal static async Task<CoordinatorUpdateView> Request(X509Certificate2 identity, string action,
        CancellationToken token = default)
    {
        var secret = Mutates(action) ? StorageControl.ReadLocalAuthority(App.Dir) : null;
        var reply = await CoordinatorMigration.Request(identity, new Message(LocalRequest, Name: action, Secret: secret),
            TimeSpan.FromSeconds(60), token);
        var view = reply.StoreData?.Deserialize<CoordinatorUpdateView>(App.Json) ??
            throw new IOException("Служба PNT не вернула состояние обновления.");
        return view with { CurrentVersion = FormatVersion(ComponentRelease.InstalledVersion, ComponentRelease.Installed) };
    }

    internal async Task<Message> Local(Message request, StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        try
        {
            if (request.Name is not ("status" or "check" or "start" or "prepare" or "abort"))
                throw new ArgumentException("Неизвестная команда обновления PNT.");
            if (Mutates(request.Name) && storage?.HasLocalAuthority(request.Secret) != true)
                throw new UnauthorizedAccessException("Управление обновлением требует локальных прав администратора PNT.");
            var authority = CoordinatorState.Load(db)?.Configuration ?? throw new IOException("Координатор PNT не назначен.");
            var coordinator = Member(authority, authority.Coordinator);
            _ = Member(authority, self);
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(52));
            var action = request.Name;
            CoordinatorUpdateView view;
            if (Mutates(action))
            {
                var status = await Send("status", null);
                view = await Send(action, status.Operation?.Id ?? Guid.Empty);
            }
            else view = await Send(action, null);
            return new Message(request.Type, StoreData: JsonSerializer.SerializeToElement(view, App.Json));

            async Task<CoordinatorUpdateView> Send(string command, Guid? expected)
            {
                var intent = new Intent(Guid.NewGuid(), command, self, coordinator.Node, authority.Cluster,
                    authority.Revision, expected, App.Now + 30_000);
                if (coordinator.Node == self) return await Execute(intent, budget.Token);
                var proof = new SignedIntent(intent, identity.RawData, CoordinatorMigration.Sign(IntentBytes(intent), identity));
                using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
                var sent = await RouteTransport.SendTask(peer, new Message(RemoteRequest, Id: self, Target: coordinator.Node,
                    StoreData: JsonSerializer.SerializeToElement(proof, App.Json)));
                var reply = await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromSeconds(22), budget.Token);
                if (reply.Type != RemoteReply || reply.Id != coordinator.Node || reply.Error is not null ||
                    reply.StoreData?.Deserialize<SignedView>(App.Json) is not { View: { } result } signed || signed.Intent != intent ||
                    !CoordinatorMigration.Verify(ViewBytes(intent, result), coordinator.Node, coordinator.Fingerprint,
                        signed.Certificate, signed.Signature))
                    throw new IOException(reply.Error ?? "Координатор не подтвердил состояние обновления PNT.");
                return result;
            }
        }
        catch (Exception error) when (!token.IsCancellationRequested)
        { return new Message(request.Type, Error: error.GetBaseException().Message); }
    }

    internal async Task<Message> Receive(Message request, CancellationToken token)
    {
        try
        {
            if (request.Target != self || request.StoreData?.Deserialize<SignedIntent>(App.Json) is not { Intent: { } intent } proof ||
                request.Id != intent.Requester || CoordinatorState.Load(db)?.Configuration is not { } authority ||
                !CoordinatorMigration.Verify(IntentBytes(intent), intent.Requester, Member(authority, intent.Requester).Fingerprint,
                    proof.Certificate, proof.Signature))
                throw new UnauthorizedAccessException("Запрос обновления не подписан участником кластера PNT.");
            var view = await Execute(intent, token);
            var result = new SignedView(intent, view, identity.RawData,
                CoordinatorMigration.Sign(ViewBytes(intent, view), identity));
            return new Message(RemoteReply, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(result, App.Json));
        }
        catch (Exception error) when (!token.IsCancellationRequested)
        { return new Message(RemoteReply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    async Task<CoordinatorUpdateView> Execute(Intent intent, CancellationToken token)
    {
        var authority = CheckAuthority(intent);
        if (Mutates(intent.Action) && intent.ExpectedOperation is null)
            throw new ArgumentException("В запросе управления обновлением отсутствует состояние заявки.");
        bool? changed = null;
        string? detail = null;
        switch (intent.Action)
        {
            case "status":
                break;
            case "check":
                using (var budget = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    budget.CancelAfter(TimeSpan.FromSeconds(17));
                    try
                    {
                        var head = await CoordinatorRelease.ResolveHead(budget.Token);
                        var available = FormatVersion(await ResolveVersion(head, budget.Token), head);
                        authority = CheckAuthority(intent);
                        return new CoordinatorUpdateView(authority.Mode, authority.Coordinator, null, available, null, null, head, [], []);
                    }
                    catch (OperationCanceledException) when (!token.IsCancellationRequested)
                    { throw new IOException("Истекло время проверки доступной версии PNT."); }
                }
            case "start" or "prepare":
                var operation = CoordinatorUpdateState.Accept(db, self, authority.Revision, intent.Nonce,
                    intent.Requester, intent.Action == "prepare", intent.ExpectedOperation);
                changed = operation.Id == intent.Nonce;
                if (changed == false)
                    detail = operation.Phase == CoordinatorUpdateState.Aborting ? "Отмена обновления уже выполняется." :
                        operation.PrepareOnly ? "Подготовка обновления уже выполняется." : "Обновление уже выполняется.";
                break;
            case "abort":
                changed = CoordinatorUpdateState.Abort(db, self, authority.Revision, intent.ExpectedOperation);
                detail = changed == true ? "Запрос на отмену принят." : "Нет обновления, которое можно отменить, или отмена уже выполняется.";
                break;
            default:
                throw new ArgumentException("Неизвестная команда обновления PNT.");
        }
        var snapshot = Snapshot(db, authority);
        return snapshot with { Changed = changed, Detail = detail ?? snapshot.Detail };
    }

    CoordinatorConfiguration CheckAuthority(Intent intent)
    {
        if (intent.Nonce == Guid.Empty || intent.Expires <= App.Now || intent.Expires > App.Now + 35_000 ||
            CoordinatorState.Load(db)?.Configuration is not { } authority || intent.Cluster != authority.Cluster ||
            intent.Authority != authority.Revision || intent.Coordinator != self || authority.Coordinator != self)
            throw new UnauthorizedAccessException("Запрос не относится к действующей ревизии координатора PNT.");
        var own = Member(authority, self);
        _ = Member(authority, intent.Requester);
        if (own.Fingerprint != Certificate.Fingerprint(identity))
            throw new UnauthorizedAccessException("Локальный сертификат не соответствует полномочиям координатора PNT.");
        return authority;
    }

    CoordinatorMember Member(CoordinatorConfiguration authority, string id)
    {
        if (authority.Members.FirstOrDefault(member => member.Node == id) is not { } member ||
            db.Resolve(id) is not { Removed: false } node || node.Id != id || node.Cert != member.Fingerprint ||
            CoordinatorRevocations.Contains(db, node))
            throw new UnauthorizedAccessException("Узел отсутствует в подтверждённом составе кластера PNT.");
        return member;
    }

    internal static CoordinatorUpdateView Snapshot(Store db, CoordinatorConfiguration authority)
    {
        var operation = CoordinatorUpdateState.Load(db);
        var plan = CoordinatorRolloutState.Load(db);
        if (plan?.Id != operation?.Id) plan = null;
        var artifacts = CoordinatorRolloutRuntime.Artifacts(db);
        if (artifacts?.Operation != operation?.Id) artifacts = null;
        var nodes = db.Nodes().Where(node => !node.Removed).ToDictionary(node => node.Id, StringComparer.Ordinal);
        var members = plan?.Members.ToDictionary(member => member.Node, StringComparer.Ordinal);
        var participants = artifacts?.Participants.ToDictionary(member => member.Node, StringComparer.Ordinal);
        var packages = plan is not null
            ? plan.Members.DistinctBy(member => member.Target).Select(member => new CoordinatorUpdatePackageView(
                member.Target, "stored", member.Sha256, null)).ToArray()
            : artifacts?.Packages.Select(package => new CoordinatorUpdatePackageView(package.Platform, package.State,
                package.Sha256, package.Error)).ToArray() ?? [];
        var details = (plan is null ? authority.Members.Select(member => member.Node) : plan.Members.Select(member => member.Node))
            .Select(id =>
            {
                var member = members?.GetValueOrDefault(id);
                var participant = participants?.GetValueOrDefault(id);
                var node = nodes.GetValueOrDefault(id);
                var installed = member?.Status == CoordinatorRolloutState.Updated ? plan?.Release :
                    participant?.Installed ?? node?.SoftwareRevision;
                var version = node?.SoftwareRevision == installed ? FormatVersion(node?.SoftwareVersion, installed) : installed;
                var audited = member?.AuditReady == true && (plan?.Phase != CoordinatorRolloutState.Ready &&
                    plan?.Phase != CoordinatorUpdateState.Aborted && (plan?.Phase != CoordinatorRolloutState.AuditAdministrator ||
                    member.Status == CoordinatorRolloutState.Skipped));
                return new CoordinatorUpdateNodeView(id, node?.Name ?? id, member?.Target ?? participant?.Platform ?? node?.Platform,
                    version, audited, member?.Staged == true, member?.Status ??
                    (operation is not null && participant is not null ? "available" : "unknown"), member?.FailedAttempts ?? 0,
                    member?.Error ?? participant?.Error);
            }).ToArray();
        var mode = authority.Mode == CoordinatorState.Audit ? CoordinatorState.Audit : operation?.Phase switch
        {
            CoordinatorRolloutState.Preparing or CoordinatorRolloutState.Installing or CoordinatorRolloutState.Completing or
                CoordinatorUpdateState.Aborting => "audit-update",
            CoordinatorRolloutState.AuditAdministrator => "audit-administrator",
            _ => authority.Mode
        };
        var history = CoordinatorRolloutRuntime.History(db);
        return new CoordinatorUpdateView(mode, authority.Coordinator, null, null, SnapshotDetail(db, operation, authority.Revision), operation,
            plan?.Release ?? artifacts?.Release ?? (operation is null ? null : CoordinatorRolloutState.PinnedRelease(db, operation.Id)),
            packages, details, LastPrepare: Success(history.LastPrepared), LastUpdate: Success(history.LastUpdated),
            Errors: history.Errors.Select(error => new CoordinatorUpdateError(error.Operation, error.At,
                string.IsNullOrWhiteSpace(error.Stage) ? error.Message : $"{error.Stage} — {error.Message}")).ToArray());
    }

    static CoordinatorUpdateSuccess? Success(CoordinatorUpdateMilestone? value) =>
        value is null ? null : new CoordinatorUpdateSuccess(value.Operation, value.Release, value.At);

    static string? SnapshotDetail(Store db, CoordinatorUpdateOperation? operation, Guid revision)
    {
        if (operation is { PrepareOnly: true, Phase: CoordinatorUpdateState.Aborted } && operation.Revision != revision)
            return "Подготовка комплектов для прежней ревизии кластера прекращена.";
        return CoordinatorRolloutRuntime.Progress(db) is { } progress && progress.Operation == operation?.Id ? progress.Detail : null;
    }

    static string? FormatVersion(string? version, string? revision) => version is null ? revision :
        revision is null || version.Contains('+') ? version : $"{version}+{revision}";

    static async Task<string> ResolveVersion(string revision, CancellationToken token)
    {
        using var current = await RequestProject(revision, CoordinatorRelease.SourceProject, token);
        if (current.StatusCode != HttpStatusCode.NotFound) return await ReadVersion(current, token);

        using var legacy = await RequestProject(revision, CoordinatorRelease.LegacySourceProject, token);
        return await ReadVersion(legacy, token);
    }

    static async Task<HttpResponseMessage> RequestProject(string revision, string path, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"https://raw.githubusercontent.com/spark108/pnt/{revision}/{path}");
        request.Headers.UserAgent.ParseAdd("PNT-Coordinator");
        return await Versions.SendAsync(request, token);
    }

    static async Task<string> ReadVersion(HttpResponseMessage response, CancellationToken token)
    {
        response.EnsureSuccessStatusCode();
        var project = await response.Content.ReadAsStringAsync(token);
        using var input = new StringReader(project);
        using var xml = XmlReader.Create(input, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit,
            MaxCharactersInDocument = 64 * 1024 });
        var root = XDocument.Load(xml).Root;
        var version = root?.Elements("PropertyGroup").Elements("Version").SingleOrDefault()?.Value.Trim();
        var numeric = version?.Split('-', 2)[0];
        if (version is not { Length: > 0 and <= 64 } || !Version.TryParse(numeric, out _) ||
            !version.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-'))
            throw new IOException("В доступной ревизии PNT не удалось определить версию.");
        return version;
    }

    static byte[] IntentBytes(Intent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-update-control-v1", Intent = intent }, App.Json);

    static byte[] ViewBytes(Intent intent, CoordinatorUpdateView view) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-update-control-result-v1", Intent = intent, View = view }, App.Json);
}
