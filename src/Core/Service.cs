using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.Quic;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Cli;
using Pnt.Cluster;
using Pnt.Ftps;
using Pnt.Pki;
using Pnt.Platform;
using Pnt.Proxy;
using Pnt.Shell;
using Pnt.Storage;
using Pnt.Tap;
using Pnt.Transport;
using Pnt.Update;
using Pnt.Vpn;
using Pnt.Web;

namespace Pnt.Core;

sealed partial class Service(Store db, X509Certificate2 cert, ProxyService proxyService, int controlPort, int webPort = WebPanel.Port)
{
    public Service(Store db, X509Certificate2 cert, int controlPort = 442, int webPort = WebPanel.Port)
        : this(db, cert, new ProxyService(db, cert), controlPort, webPort) { }

    public int ControlPort {get;private set;}=controlPort;
    internal int WebPort => web.ListeningPort;
    internal CoordinatorMigration? Migration { get; init; }
    internal CoordinatorRolloutRuntime? Rollout { get; init; }
    internal CoordinatorColdMigration? ColdMigration { get; init; }
    internal CoordinatorTopology? Topology { get; init; }
    StorageControl? storageControl;
    internal StorageControl? Storage
    {
        get => storageControl;
        init
        {
            storageControl = value;
            if (value is not null)
            {
                web.Storage = value;
                ftp.Storage = new(value, storageNetwork);
                components.BindStorage(value);
                value.DistributionCommitted = components.EnqueuePublishedDistribution;
                value.CanPublishWebFiles = () => Migration?.SystemWrites == true ||
                    db.Get("cluster") is null && db.Get("left") != "1";
                if (ComponentRelease.Installed is { } revision)
                {
                    value.WebAssetReader = (path, token) => components.FetchWebAsset(revision, path, token);
                    web.Assets = new WebAssets(value, components, revision);
                }
            }
        }
    }
    readonly string id = Certificate.Id(cert);
    readonly Dictionary<string, TcpListener> listeners = new();
    readonly CancellationTokenSource stop = new();
    readonly Dictionary<string, Task> checks = new();
    readonly Dictionary<string, Task> synchronizations = new();
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, UpdateObservation> updateContacts = new();
    readonly SemaphoreSlim groupSync = new(0, 1);
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> notificationSync = new();
    readonly Dictionary<string, (Task Work, long Due)> routeScans = new();
    Task topologyWork = Task.CompletedTask;
    Task bootstrapWork = Task.CompletedTask;
    Task vpnWork = Task.CompletedTask;
    Task vpnUsageWork = Task.CompletedTask;
    Task ticketSyncWork = Task.CompletedTask;
    CoordinatorNodeOperations? nodeOperations;
    PkiService? pki;
    readonly WebPanel web = new(db, cert, proxyService, webPort);
    readonly TapService tap = new(db, cert);
    readonly ProxyService proxy = proxyService;
    readonly ComponentCache components = new(db, cert);
    readonly StorageNetwork storageNetwork = new(db, cert);
    readonly FtpGateway ftp = new(db, cert);
    readonly RouteTransport routing = new(db, cert, controlPort);
    readonly NodeVersionLookup nodeVersions = new(db, cert);
    readonly CoordinatorUpdateControl updateControl = new(db, cert);

    public async Task Run()
    {
        nodeOperations = new(db, cert, Migration, routing, ApplyNodeOperation,
            executionTimeout: kind => kind == VpnControl.InstallOperation ? TimeSpan.FromMinutes(32) : TimeSpan.FromMinutes(3),
            storage: Storage, reportReceived: ReceiveNodeOperationReport, allowLocalReport: StorageControl.IsNodeReportKind,
            fetchDeparture: FetchDeparture);
        proxy.SubmitSettingsOperation = nodeOperations.RunLocal;
        web.SubmitNodeOperation = nodeOperations.Submit;
        web.Routing = routing;
        if (Storage is { } certificateStorage && Migration is { } certificateAuthority)
        {
            pki = new PkiService(db, cert, certificateStorage, certificateAuthority, routing, App.Dir);
            web.PkiCertificate = () => pki.Endpoint;
            web.PkiRequired = () => db.Get("cluster") is not null;
            web.PkiCoordinator = () => pki.MainCoordinator;
            web.ReadPki = pki.View;
            ftp.PkiCertificate = () => pki.EndpointFor("ftps");
            ftp.PkiRequired = () => db.Get("cluster") is not null;
            ftp.PkiCertificateUsable = pki.IsUsable;
        }
        if (Storage is { } sensorStorage)
        {
            RegisterNodeDevices(sensorStorage);
            web.ReadSensorFile = sensorStorage.ReadSensorFile;
        }
        if (Migration is { } authority)
            db.SubmitCoordinatorSettings = edits => (Topology is { } topology && CoordinatorPartitionSettings.LocalView(db) is { } partition
                ? topology.EditPartitionSettings(partition, edits, authority, Storage, routing, stop.Token)
                : CoordinatorSettingsRouting.Submit(db, cert, authority, Storage, routing, edits, stop.Token)).GetAwaiter().GetResult();
        RegisterMultiplex();
        foreach (var revocation in CoordinatorRevocations.Load(db)) MultiplexPool.ClosePeer(id, revocation.Decision.Fingerprint);
        if(db.Get("bootstrap_peer_cert") is string fp && db.Get("bootstrap_host") is string host)MultiplexPool.SetAddress(id,fp,host);
        PublishUpdateState();
        var control = new TcpListener(IPAddress.Any, ControlPort); control.Start();
        ControlPort=((IPEndPoint)control.LocalEndpoint).Port;
        routing.ControlPort = ControlPort;
        Firewall.Open(ControlPort);
        QuicListener? udp = null;
        try { udp = await QuicTransport.Listen(cert, new IPEndPoint(IPAddress.Any, ControlPort), QuicMember, stop.Token); }
        catch (Exception e) { Console.Error.WriteLine("pnt: QUIC unavailable, using TCP: " + e.Message); }
        Task udpWork = Task.CompletedTask;
        if (udp is not null)
        {
            Firewall.Open(ControlPort, "udp");
            udpWork = QuicTransport.AcceptLoop(udp, id, QuicMember, ObserveQuic, stop.Token);
        }
        Console.WriteLine("pnt: service listening on " + (udp is null ? "TCP " : "QUIC/UDP and TCP ") + ControlPort);
        if (udp is null && QuicTransport.Enabled) Console.Error.WriteLine("pnt: UDP transport inactive; check QUIC support and libmsquic on Linux.");
        using var term = OperatingSystem.IsLinux() ? PosixSignalRegistration.Create(PosixSignal.SIGTERM, x => { x.Cancel = true; stop.Cancel(); }) : null;
        Console.CancelKeyPress += (_, x) => { x.Cancel = true; stop.Cancel(); };
        proxy.GroupChanged = WakeGroupSync;
        Storage?.Attach(storageNetwork);
        Storage?.Start(stop.Token);
        var diagnosticsWork = Storage is { IsConfigured: true } diagnosticStore
            ? Task.Run(() => StorageServiceDiagnostics.PublishStart(diagnosticStore, id, stop.Token)) : Task.CompletedTask;
        var maintenanceWork = Task.Run(Maintain);
        var metricsWork = Task.Run(RunNodeMetrics);
        var directLinksWork = routing.MaintainDirectLinks(stop.Token);
        var nodeReportWork = RunNodeReports(nodeOperations, stop.Token);
        var updateWork = Rollout is { } rollout && Migration is { } migration && Storage is { } updateStorage
            ? Task.Run(() => rollout.Run(migration, updateStorage, components, routing, stop.Token))
            : Task.CompletedTask;
        var coldWork = ColdMigration is { } cold && Migration is { } coldAuthority && Storage is { } coldStorage
            ? Task.Run(() => cold.Run(coldAuthority, coldStorage, components, routing, stop.Token))
            : Task.CompletedTask;
        var authorityWork = Topology is { } topology && Migration is { } topologyAuthority
            ? Task.Run(() => topology.Run(topologyAuthority, Storage, routing, stop.Token))
            : Task.CompletedTask;
        var rolloutHandoffWork = Topology is { } handoff && Migration is { } handoffAuthority && Storage is { } handoffStorage
            ? Task.Run(() => handoff.RunRolloutHandoff(handoffAuthority, handoffStorage, components, routing, stop.Token))
            : Task.CompletedTask;
        var storageWork = Storage is { } storage ?
            Task.WhenAll(storageNetwork.RunSync(storage, stop.Token), storageNetwork.RunVolumeDrains(storage, stop.Token)) : Task.CompletedTask;
        var mountWork = Storage?.RunMounts(storageNetwork, stop.Token) ?? Task.CompletedTask;
        var certificateWork = pki?.Run(stop.Token) ?? Task.CompletedTask;
        var componentWork = Storage is null ? Task.CompletedTask :
            Task.WhenAll(components.MaintainStorage(stop.Token), components.ReplicateSystemDistribution(stop.Token),
                components.MaintainWebPublication(stop.Token));
        var tapWork = tap.Run(stop.Token);
        proxy.Tap = tap;
        var proxyWork = proxy.Run(stop.Token);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var socket = await control.AcceptTcpClientAsync(stop.Token);
                _ = Task.Run(async () => { try { await Handle(socket); } catch (Exception e) { Console.Error.WriteLine("pnt: peer: " + e.Message); socket.Dispose(); } });
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            stop.Cancel();
            if (udp is not null && QuicTransport.Supported) { await udp.DisposeAsync(); await udpWork; Firewall.Close(ControlPort, "udp"); }
            MultiplexPool.CloseLocal(id);
            await FinishMaintenance(Task.WhenAll(maintenanceWork, metricsWork));
            await FinishMaintenance(directLinksWork);
            await nodeReportWork;
            await updateWork;
            await coldWork;
            await authorityWork;
            await rolloutHandoffWork;
            await tapWork;
            await proxyWork;
            await storageWork;
            await mountWork;
            await certificateWork;
            await componentWork;
            await diagnosticsWork;
            await ftp.Stop();
            await web.Stop();
            control.Stop();
            foreach (var l in listeners.Values) { Firewall.Close(((IPEndPoint)l.LocalEndpoint).Port); l.Stop(); }
            Firewall.Close(ControlPort);
        }
    }
    public void Stop()=>stop.Cancel();

    async Task FinishMaintenance(Task maintenance)
    {
        await Finish(maintenance);
        await Finish(Task.WhenAll(checks.Values.Concat(synchronizations.Values).Concat(routeScans.Values.Select(value => value.Work))
            .Concat([topologyWork, bootstrapWork, vpnWork, vpnUsageWork])));

        async Task Finish(Task work)
        {
            try { await work; }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            catch (Exception error) { Console.Error.WriteLine("pnt: maintenance shutdown: " + error.Message); }
        }
    }

    bool QuicMember(string remote, string fingerprint) => db.Resolve(remote) is Node member && !member.Removed && member.Cert == fingerprint
        && db.Get("left") != "1" && db.Self() is { Removed: false } self && !CoordinatorRevocations.Contains(db, self);
    void ObserveQuic(string remote, IPAddress address)
    {
        tap.Observe(remote, address.MapToIPv4());
        if (db.Resolve(remote) is Node known && !known.BehindNat && Enrollment.Private(known.Ip) && address.MapToIPv4().ToString() != known.Ip)
            db.Put(known with { BehindNat = true, Version = Math.Max(App.Now, known.Version + 1) });
    }

    async Task Handle(TcpClient socket)
    {
        RegisterMultiplex();
        using var peer = await Peer.Accept(socket, cert);
        using var tracked = peer.RemoteId == id ? null : TrackTraffic(peer.Stream, [peer.RemoteId]);
        if (CoordinatorRevocations.Contains(db, peer.RemoteId, peer.RemoteFingerprint)) return;
        var request = await Peer.Read(peer.Stream);
        if (request == null) return;
        if (request.Type is LocalStore.RequestType or NodeVersionLookup.LocalRequest or TapControl.RestartRequest or ProxyControl.Local or StorageControl.Request or
            CoordinatorNodeOperations.LocalRequest or PkiCommand.Request or
            StorageControl.DistributionRequest or CoordinatorMigration.FinishRequest or CoordinatorMigration.VerifyRequest or
            CoordinatorUpdateControl.LocalRequest or CoordinatorRolloutRuntime.ResolveRequest or CoordinatorColdMigration.Request or
            CoordinatorTopology.TransferRequest or CoordinatorTopology.LocalPriorityRequest or CoordinatorTopology.LocalPlacementRequest or CoordinatorTopology.LocalRelayRequest or
            CoordinatorTapRequest.Local or CoordinatorTickets.LocalResolve or CoordinatorTopology.RolloutCancelRequest or CoordinatorAdministration.PinRequest or
            CoordinatorAdministration.RevokeRequest or CoordinatorAdministration.RecoveryRequest or CoordinatorAdministration.RemoveRequest or
            CoordinatorAdmissionControl.ConfigureRequest or CoordinatorAdmissionControl.AcceptRequest or CoordinatorAdmissionControl.RejectRequest)
        {
            if (peer.RemoteAddress is not { } address || !IPAddress.IsLoopback(address) || peer.RemoteId != id ||
                peer.RemoteFingerprint != Certificate.Fingerprint(cert))
                await Peer.Send(peer.Stream, new Message("error", Error: "Доступ к локальному управлению PNT запрещён."));
            else if (request.Type == LocalStore.RequestType)
                await LocalStore.Serve(db, peer.Stream, request, stop.Token);
            else if (request.Type == NodeVersionLookup.LocalRequest)
                await Peer.Send(peer.Stream, await nodeVersions.ResolveLocal(request, Migration?.Current?.Configuration, routing, stop.Token), stop.Token);
            else if (request.Type == CoordinatorUpdateControl.LocalRequest)
                await Peer.Send(peer.Stream, await updateControl.Local(request, Storage, routing, stop.Token), stop.Token);
            else if (request.Type == PkiCommand.Request)
            {
                Message reply;
                try
                {
                    if (Storage?.HasLocalAuthority(request.Secret) != true || pki is null)
                        throw new UnauthorizedAccessException("Управление ЦС PNT требует локальных прав администратора.");
                    reply = new(request.Type, StoreData: await pki.Administer(request, stop.Token));
                }
                catch (Exception error) when (!stop.IsCancellationRequested)
                { reply = new(request.Type, Error: error.GetBaseException().Message); }
                await Peer.Send(peer.Stream, reply, stop.Token);
            }
            else if (request.Type == CoordinatorNodeOperations.LocalRequest)
            {
                var needsAdministrator = CoordinatorNodeOperations.RequiresLocalAdministrator(request.Name);
                var reply = (!needsAdministrator || Storage?.HasLocalAuthority(request.Secret) == true) && nodeOperations is { } administration
                    ? await administration.Command(request, stop.Token)
                    : new Message(request.Type, Error: "Операция требует локальных прав администратора PNT.");
                await Peer.Send(peer.Stream, reply, stop.Token);
            }
            else if (request.Type is CoordinatorAdmissionControl.ConfigureRequest or CoordinatorAdmissionControl.AcceptRequest or CoordinatorAdmissionControl.RejectRequest)
                await Peer.Send(peer.Stream, ManageEnrollment(request), stop.Token);
            else if (request.Type is CoordinatorAdministration.PinRequest or CoordinatorAdministration.RevokeRequest or
                CoordinatorAdministration.RecoveryRequest or CoordinatorAdministration.RemoveRequest)
                await Peer.Send(peer.Stream, AdministerCoordinator(request), stop.Token);
            else if (request.Type == CoordinatorTapRequest.Local)
            {
                Message reply;
                try
                {
                    if (Storage?.HasLocalAuthority(request.Secret) != true)
                        throw new UnauthorizedAccessException("Изменение TAP требует локальных прав администратора PNT.");
                    if (Migration?.ReadOnly == true || Rollout?.ReadOnly == true)
                        throw new IOException("Изменение TAP приостановлено на время обновления PNT.");
                    reply = await CoordinatorTapRequest.Forward(db, cert, request, routing, stop.Token);
                }
                catch (Exception error) when (!stop.IsCancellationRequested)
                { reply = new Message(request.Type, Error: error.GetBaseException().Message); }
                await Peer.Send(peer.Stream, reply, stop.Token);
            }
            else if (request.Type == CoordinatorTickets.LocalResolve)
            {
                Message reply;
                try
                {
                    if (Storage?.HasLocalAuthority(request.Secret) != true)
                        throw new UnauthorizedAccessException("Закрытие тикета требует прав администратора PNT.");
                    reply = Migration is { } ticketAuthority
                        ? await CoordinatorTickets.ResolveRequest(db, cert, ticketAuthority, routing, request, stop.Token)
                        : throw new IOException("Координатор PNT не настроен.");
                }
                catch (Exception error) when (!stop.IsCancellationRequested)
                { reply = new Message(request.Type, Error: error.GetBaseException().Message); }
                await Peer.Send(peer.Stream, reply, stop.Token);
            }
            else if (request.Type is CoordinatorTopology.LocalPriorityRequest or CoordinatorTopology.LocalPlacementRequest or CoordinatorTopology.LocalRelayRequest)
            {
                var changed = false;
                string? error = null;
                try
                {
                    if (Storage is not { } topologyStorage || !topologyStorage.HasLocalAuthority(request.Secret))
                        throw new UnauthorizedAccessException("Изменение топологии требует локальных прав администратора PNT.");
                    if (Topology is null || Migration is null)
                        throw new IOException("Координатор PNT не настроен.");
                    if (request.Type == CoordinatorTopology.LocalPriorityRequest)
                    {
                        var selectors = request.StoreData?.Deserialize<string[]>(App.Json) ??
                            throw new ArgumentException("Укажите узел и две соседние позиции.");
                        changed = await Topology.Place(selectors, Migration, topologyStorage, routing, stop.Token);
                    }
                    else if (request.Type == CoordinatorTopology.LocalRelayRequest)
                    {
                        var relay = request.StoreData?.Deserialize<CoordinatorRelayEdit>(App.Json) ??
                            throw new ArgumentException("Укажите изменение режима реле.");
                        changed = await Topology.Edit(new(null, null, relay), Migration, topologyStorage, routing, stop.Token);
                    }
                    else
                    {
                        var placement = request.StoreData?.Deserialize<CoordinatorParentEdit>(App.Json) ??
                            throw new ArgumentException("Укажите изменение связи размещения.");
                        changed = await Topology.Edit(new(null, placement), Migration, topologyStorage, routing, stop.Token);
                    }
                }
                catch (Exception e) when (!stop.IsCancellationRequested) { error = e.GetBaseException().Message; }
                await Peer.Send(peer.Stream, new Message(request.Type, Error: error,
                    StoreData: JsonSerializer.SerializeToElement(changed, App.Json)), stop.Token);
            }
            else if (request.Type is CoordinatorTopology.TransferRequest or CoordinatorTopology.RolloutCancelRequest)
            {
                string? successor = null, error = null;
                bool? confirmed = false;
                try
                {
                    if (Storage?.HasLocalAuthority(request.Secret) != true)
                        throw new UnauthorizedAccessException("Передача полномочий требует локальных прав администратора PNT.");
                    if (Topology is null || Migration is null) throw new IOException("Координатор не настроен.");
                    if (request.Type == CoordinatorTopology.RolloutCancelRequest) Topology.CancelRolloutHandoff(Migration);
                    else
                    {
                        if (string.IsNullOrWhiteSpace(request.Target)) throw new IOException("Преемник не указан.");
                        (successor, confirmed) = await Topology.Transfer(request.Target, Migration, routing, stop.Token);
                    }
                }
                catch (Exception e) when (!stop.IsCancellationRequested) { error = e.GetBaseException().Message; }
                await Peer.Send(peer.Stream, new Message(request.Type, Id: successor, Error: error,
                    Name: confirmed switch { true => "confirmed", null => "queued", _ => "pending" }), stop.Token);
            }
            else if (request.Type == CoordinatorColdMigration.Request)
            {
                Message result;
                try
                {
                    if (Storage?.HasLocalAuthority(request.Secret) != true)
                        throw new UnauthorizedAccessException("Холодный переход требует локальных прав администратора PNT.");
                    if (ColdMigration is null || Migration is null ||
                        request.StoreData?.Deserialize<ColdInventoryEntry[]>(App.Json) is not { } inventory)
                        throw new ArgumentException("Укажите список административных SSH-адресов участников.");
                    var plan = ColdMigration.Schedule(Migration, inventory);
                    result = new Message(request.Type, StoreData: JsonSerializer.SerializeToElement(plan.Id, App.Json));
                }
                catch (Exception error) when (!stop.IsCancellationRequested)
                { result = new Message(request.Type, Error: error.GetBaseException().Message); }
                await Peer.Send(peer.Stream, result, stop.Token);
            }
            else if (request.Type == CoordinatorMigration.VerifyRequest)
            {
                var error = Migration?.RunningInAudit(request.Name, Storage) == true ? null :
                    "Служба PNT не подтвердила работу хранилища в режиме аудита.";
                await Peer.Send(peer.Stream, new Message(CoordinatorMigration.VerifyRequest, Error: error), stop.Token);
            }
            else if (request.Type == CoordinatorRolloutRuntime.ResolveRequest)
            {
                string? error = null;
                try
                {
                    if (Storage is not { } storage || !storage.HasLocalAuthority(request.Secret))
                        throw new UnauthorizedAccessException("Подтверждение устранённого конфликта требует прав администратора PNT.");
                    if (Rollout is null || Migration is null || string.IsNullOrWhiteSpace(request.Target))
                        throw new IOException("Тикет обновления или узел не указан.");
                    await Rollout.Resolve(request.Target, Migration, storage, components, routing, stop.Token);
                }
                catch (Exception e) when (!stop.IsCancellationRequested) { error = e.GetBaseException().Message; }
                await Peer.Send(peer.Stream, new Message(request.Type, Error: error), stop.Token);
            }
            else if (request.Type == CoordinatorMigration.FinishRequest)
            {
                string? error = null;
                try
                {
                    if (Storage?.HasLocalAuthority(request.Secret) != true)
                        throw new UnauthorizedAccessException("Завершение перехода требует локальных прав администратора PNT.");
                    if (Migration is null) throw new IOException("Холодный переход не настроен.");
                    await Migration.Finish(Storage, routing, stop.Token);
                }
                catch (Exception e) when (!stop.IsCancellationRequested) { error = e.GetBaseException().Message; }
                await Peer.Send(peer.Stream, new Message(CoordinatorMigration.FinishRequest, Error: error), stop.Token);
            }
            else if (request.Type == StorageControl.DistributionRequest)
            {
                if (Storage is { } distribution) await distribution.ServeDistribution(peer.Stream, request, components, stop.Token);
                else await Peer.Send(peer.Stream, new Message("error", Error: "Локальное хранилище PNT недоступно."));
            }
            else if (request.Type == StorageControl.Request)
            {
                if (Storage is { } storage) await storage.Serve(peer.Stream, request, stop.Token, storageNetwork,
                    nodeOperations is { } administration ? administration.ReportLocal : null);
                else await Peer.Send(peer.Stream, new Message("error", Error: "Локальное хранилище PNT недоступно."));
            }
            else if (request.Type == ProxyControl.Local)
                await proxy.Control(peer.Stream, request, stop.Token);
            else
                await RestartTap(peer.Stream);
            return;
        }
        if (CoordinatorRevocations.Contains(db, db.Self())) return;
        if (request.Type == DepartureStateRequest)
        {
            var state = CoordinatorState.Load(db);
            var found = request.Id == peer.RemoteId && request.Target == id && Guid.TryParseExact(request.Name, "N", out var operation) &&
                state is not null && CoordinatorState.MayFetchDeparture(state, peer.RemoteId, peer.RemoteFingerprint, operation);
            await Peer.Send(peer.Stream, new Message(DepartureStateRequest, Id: id, Coordinator: found ? state : null), stop.Token);
            return;
        }
        if (request.Type is "enroll" or "join" or "enroll-v2")
        {
            if (Migration?.ReadOnly == true || Rollout?.ReadOnly == true)
                await Peer.Send(peer.Stream, new Message("error", Error: "Идёт переход или обновление PNT. Приём узлов временно приостановлен."));
            else if (request.Type == "enroll-v2")
                await CoordinatorEnrollment.Receive(db, cert, peer, request, stop.Token);
            else if (Migration?.Current is not null || CoordinatorState.IsConfigured(db))
                await Peer.Send(peer.Stream, new Message("error", Error: "Кластер требует подписанного приёма с закреплённым сертификатом координатора."));
            else if (request.Type == "enroll")
                await Enrollment.Receive(db, cert, peer, request, stop.Token);
            else await Join(peer, request);
            return;
        }
        if (request.Type == "vpn-client")
        {
            if (Rollout is { } rollout && request.Name is "ensure" or "udp")
            {
                using var vpn = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, rollout.VpnToken);
                if (rollout.ReadOnly || vpn.IsCancellationRequested)
                    await Peer.Send(peer.Stream, new Message("error", Name: "audit-update", Error: CoordinatorRolloutRuntime.UpdatingVpn));
                else await VpnControl.ClientRequest(db, cert, peer, request, vpn.Token, tap);
            }
            else await VpnControl.ClientRequest(db, cert, peer, request, stop.Token, tap, ReadVpnNodeLoad);
            return;
        }
        var known = db.Nodes().FirstOrDefault(x => x.Id == request.Id && x.Cert == peer.RemoteFingerprint);
        if (CoordinatorState.IsConfigured(db) &&
            (known is null || db.Resolve(known.Id)?.Cert != peer.RemoteFingerprint))
        {
            await Peer.Send(peer.Stream, new Message("error", Error: "Сертификат отсутствует в действующем подписанном составе."));
            return;
        }
        if (known?.Removed == true && request.Type == "sync")
        {
            await Peer.Send(peer.Stream, Sync());
            return;
        }
        if (known == null || known.Removed || db.Get("left") == "1" || db.Self()?.Removed == true)
        {
            await Peer.Send(peer.Stream, new Message("error", Error: "Узел не состоит в кластере или исключён.")); return;
        }
        tap.Observe(known.Id, peer.RemoteAddress?.MapToIPv4());
        if (request.Type == "mux")
        {
            if(!known.BehindNat && Enrollment.Private(known.Ip) && peer.RemoteAddress is IPAddress remoteAddress && remoteAddress.MapToIPv4().ToString()!=known.Ip)
                db.Put(known with{BehindNat=true,Version=Math.Max(App.Now,known.Version+1)});
            await MultiplexPool.Accept(peer, id, request.Name == "service", routing.ControlPort); return;
        }
        await Dispatch(peer.Stream, request);
    }

    async Task RestartTap(Stream stream)
    {
        string? error = null;
        try
        {
            if (nodeOperations is { } administration)
                await administration.RunLocal(NodeManagement.TapRestartOperation, null, stop.Token);
            else await tap.Restart(stop.Token);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
        catch (Exception e) { error = e.GetBaseException().Message; }
        await Peer.Send(stream, new Message(TapControl.RestartReply, Error: error), stop.Token);
    }

    void RegisterMultiplex()
    {
        LinkTraffic.Register(id,QuicMember);
        RoutedChannels.Register(id, cert, (stream, path, fingerprint) => DispatchRoutedTask(stream, path, null, fingerprint), TrackTraffic, stop.Token);
        MultiplexPool.Register(id, async (stream, fingerprint, remote) =>
    {
        var request = await Peer.Read(stream).WaitAsync(TimeSpan.FromSeconds(20));
        if (request is null) return;
        var member = db.Resolve(remote);
        if (member is null || member.Cert != fingerprint || request.Id != remote || db.Get("left") == "1" ||
            db.Self()?.Removed == true || CoordinatorRevocations.Contains(db, db.Self()))
        {
            await Peer.Send(stream, new Message("error", Error: "Узел не состоит в активном кластере.", RequestId: request.RequestId)); return;
        }
        await Dispatch(stream, request);
    });
    }

    async Task Dispatch(Stream stream, Message request, bool routed = false)
    {
        switch (request.Type)
        {
            case CoordinatorTopology.RolloutCheckRequest:
                await Peer.Send(stream, Topology is { } checker && Migration is { } checkAuthority
                    ? await checker.CheckRolloutHandoff(request, checkAuthority, Storage, components, stop.Token)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.RolloutStageRequest or CoordinatorTopology.RolloutActivateRequest:
                await Peer.Send(stream, Topology is { } handoff && Migration is { } handoffAuthority
                    ? handoff.ReceiveRolloutHandoff(request, handoffAuthority)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTapRequest.Remote:
                await Peer.Send(stream, Migration?.ReadOnly == true || Rollout?.ReadOnly == true
                    ? new Message("error", Error: "Изменение TAP приостановлено на время обновления PNT.", RequestId: request.RequestId)
                    : CoordinatorTapRequest.Receive(db, cert, request), stop.Token);
                break;
            case CoordinatorTopology.HandoffRequest:
                await Peer.Send(stream, Topology is { } receiver && Migration is { } receiverAuthority
                    ? receiver.ReceiveHandoff(request, receiverAuthority, Storage)
                    : new Message("error", Error: "Ревизия координатора не настроена.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PresenceRequest:
                await Peer.Send(stream, Topology is { } topology && Migration is { } authority
                    ? topology.Probe(request, authority)
                    : new Message("error", Error: "Ревизия координатора не настроена.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PartitionReport:
                await Peer.Send(stream, Topology is { } partitions && Migration is { } currentAuthority
                    ? partitions.ReceivePartition(request, currentAuthority)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.EditRequest:
                await Peer.Send(stream, Topology is { } topologyEdit && Migration is { } editAuthority
                    ? await topologyEdit.ReceiveEdit(request, editAuthority, Storage, routing, stop.Token)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.RelayReadinessRequest:
                await Peer.Send(stream, Topology is { } relayPreparation && Migration is { } relayPreparationAuthority
                    ? relayPreparation.ReceiveRelayPreparation(request, relayPreparationAuthority)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorSettingsRouting.Request:
                await Peer.Send(stream, Migration is { } settingsAuthority
                    ? CoordinatorSettingsRouting.Receive(db, cert, settingsAuthority, request)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PartitionRankRequest:
                await Peer.Send(stream, Topology is { } partitionRank && Migration is { } rankAuthority
                    ? await partitionRank.ReceivePartitionRank(request, rankAuthority, Storage, routing, stop.Token)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PartitionSettingsRequest:
                await Peer.Send(stream, Topology is { } partitionSettings && Migration is { } settingsScopeAuthority
                    ? await partitionSettings.ReceivePartitionSettings(request, settingsScopeAuthority, Storage, routing, stop.Token)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PartitionSettingsReport:
                await Peer.Send(stream, Topology is { } settingsReport && Migration is { } settingsReportAuthority
                    ? settingsReport.ReceivePartitionSettingsReport(request, settingsReportAuthority)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PartitionRankReport:
                await Peer.Send(stream, Topology is { } rankReport && Migration is { } rankReportAuthority
                    ? rankReport.ReceivePartitionRankReport(request, rankReportAuthority)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTickets.RemoteResolve or CoordinatorTickets.RemoteList:
                await Peer.Send(stream, Migration is not { } ticketAuthority
                    ? new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId)
                    : request.Type == CoordinatorTickets.RemoteResolve
                        ? CoordinatorTickets.ReceiveRequest(db, cert, ticketAuthority, request)
                        : CoordinatorTickets.ReceiveList(db, cert, ticketAuthority, request), stop.Token);
                break;
            case CoordinatorTopology.PartitionRelayRequest:
                await Peer.Send(stream, Topology is { } partitionRelay && Migration is { } partitionAuthority
                    ? await partitionRelay.ReceivePartitionRelay(request, partitionAuthority, Storage, routing, stop.Token)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PartitionRelayScopeRequest:
                await Peer.Send(stream, Topology is { } partitionScope && Migration is { } scopeAuthority
                    ? partitionScope.ReceivePartitionRelayScope(request, scopeAuthority)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorTopology.PartitionRelayReport:
                await Peer.Send(stream, Topology is { } relayReport && Migration is { } reportAuthority
                    ? relayReport.ReceivePartitionRelayReport(request, reportAuthority)
                    : new Message("error", Error: "Координатор не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorRolloutRuntime.Request:
                await Peer.Send(stream, Rollout is { } rollout
                    ? await rollout.Receive(request, Migration?.Current, Storage, components, stop.Token)
                    : new Message("error", Error: "Штатное обновление координатором недоступно.", RequestId: request.RequestId), stop.Token);
                break;
            case CoordinatorUpdateControl.RemoteRequest:
                await Peer.Send(stream, await updateControl.Receive(request, stop.Token), stop.Token);
                break;
            case CoordinatorMigration.ProbeRequest:
                await Peer.Send(stream, Migration?.Probe(request, Storage) ??
                    new Message("error", Error: "Холодный переход не настроен.", RequestId: request.RequestId), stop.Token);
                break;
            case "tap-status":
                await Peer.Send(stream, new Message("tap-status", id, RequestId: request.RequestId,
                    TapStatuses: db.TapStatus(id) is { } state ? [state] : [])); break;
            case "tap-link" when !routed:
                await tap.Accept(stream, request, stop.Token); break;
            case "tap-vpn" when routed:
                if (CoordinatorRolloutRuntime.LocalVpnRestricted(db) || Rollout?.ReadOnly == true)
                    await Peer.Send(stream, new Message("error", Name: "audit-update", Error: CoordinatorRolloutRuntime.UpdatingVpn,
                        RequestId: request.RequestId), stop.Token);
                else await tap.AttachVpn(stream, request, stop.Token);
                break;
            case "file-session":
                if(request.Target==id)await FileService.Serve(db,stream,request,stop.Token);
                break;
            case "latency-open":
                await LatencyProbe.Reply(stream,request,id,stop.Token);break;
            case "vpn-admin":
                await VpnControl.Execute(db, cert, stream, request, stop.Token, tap, Rollout);
                break;
            case "route-info":
                await Peer.Send(stream, new Message("route-info", id, Pings: db.Pings().ToArray(), Links: db.Links().ToArray())); break;
            case NodeDeviceRequest when routed:
                await Peer.Send(stream, await ReceiveNodeDevice(request, stop.Token), stop.Token);
                break;
            case "route-search":
                if (request.Hops is {Length: > 0} trail && trail[^1] == request.Id || request.Id == id && request.Hops is {Length: 0})
                    await Peer.Send(stream, new Message("route-found", id, RequestId: request.RequestId, Routes: await routing.Search(request)));
                break;
            case "route-open":
                await OpenFixedRoute(stream, request); break;
            case RouteTransport.LocalRoute when request.Id == id && !routed:
                await OpenLocalRoute(stream, request.Target); break;
            case "sync" when request.Name == NodeVersionLookup.SyncName:
                await Peer.Send(stream, await nodeVersions.Receive(request, Migration?.Current?.Configuration, routing, stop.Token), stop.Token);
                break;
            case "sync":
                await Merge(request);
                await Peer.Send(stream, Sync() with { RequestId = request.RequestId });
                break;
            case "probe":
                if (request.Target == id) await Peer.Send(stream, new Message("ok", Hops: (request.Hops ?? []).Append(id).ToArray(), RequestId: request.RequestId));
                else await RelayProbe(stream, request);
                break;
            case "exec":
                if (request.Target == id) await Execute(stream, request, !routed);
                else await RelayRequest(stream, request);
                break;
            case "exec-route":
                if (request.Target == id)
                {
                    await Peer.Send(stream, new Message("ready", Hops: (request.Hops ?? []).Append(id).ToArray()));
                    var command = await Peer.Read(stream).WaitAsync(TimeSpan.FromSeconds(30));
                    if (command?.Type == "exec" && command.Target == id)
                        await Execute(stream, command with { Hops = request.Hops }, false);
                }
                else await RelayRequest(stream, request);
                break;
            case "ping-external":
                if (request.Target == id) await ExecuteExternalPing(stream, request, !routed);
                else await RelayRequest(stream, request);
                break;
            case "tcp-check":
                if (request.Target == id)
                {
                    if (!routed) await Peer.Send(stream, new Message("ready", Hops: (request.Hops ?? []).Append(id).ToArray()));
                    var check = await Management.CheckSsh(request.Host ?? "");
                    await Peer.Send(stream, new Message("ping-result", Ip: check.Ip, PingMs: check.Ms, Error: check.Error, RequestId: request.RequestId));
                }
                else await RelayRequest(stream, request);
                break;
            case CoordinatorNodeOperations.SubmitRequest or CoordinatorNodeOperations.ApplyRequest or CoordinatorNodeOperations.ReportRequest when routed:
                await Peer.Send(stream, nodeOperations is { } administration
                    ? await administration.Receive(request, stop.Token)
                    : new Message("error", Error: "Управление узлами PNT недоступно.", RequestId: request.RequestId), stop.Token);
                break;
            case "node-reboot" or "node-leave":
                await Peer.Send(stream, new Message("error", Error: "Операцию над другим узлом назначает координатор PNT.", RequestId: request.RequestId));
                break;
            case "interfaces":
                if (request.Target == id)
                    await Peer.Send(stream,new Message("interfaces",id,Interfaces:Forwarding.Interfaces(),RequestId:request.RequestId));
                break;
            case "tunnel": await Tunnel(stream, request); break;
            case PkiService.Request when routed && pki is { } certificateService:
                await Peer.Send(stream, await certificateService.Receive(request, stop.Token), stop.Token);
                break;
            case ComponentCache.WebAssetRequest when routed:
                await components.ServeWebAsset(stream, request, stop.Token);
                break;
            case ComponentCache.Info or ComponentCache.Download or ComponentCache.Catalog or ComponentCache.DistributionHint when routed:
                await components.Serve(stream, request, stop.Token);
                break;
            case StorageNetwork.Request when routed && Storage is { } storage:
                await storageNetwork.Serve(storage, stream, request, stop.Token);
                break;
            case ProxyControl.Remote or ProxyControl.Open when routed:
                if (!ProxyControl.Authorized(db, request) ||
                    request.Type == ProxyControl.Remote && request.Command != "list")
                {
                    await Peer.Send(stream, new Message("error", Error: "Запрос прокси не авторизован.", RequestId: request.RequestId));
                    break;
                }
                if (request.Type == ProxyControl.Open) await proxy.Exit(stream, request, stop.Token);
                else await proxy.Control(stream, request, stop.Token);
                break;
            default: await Peer.Send(stream, new Message("error", Error: "Неизвестный запрос.")); break;
        }
    }

    async Task OpenLocalRoute(Stream incoming, string? target)
    {
        Peer peer;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        budget.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            if (target is null || target == id) throw new IOException("Некорректное назначение маршрута PNT.");
            peer = await routing.Connect(target, cancellation: budget.Token);
        }
        catch (Exception error) when (!stop.IsCancellationRequested && error is IOException or OperationCanceledException)
        {
            await Peer.Send(incoming, new Message("error", Name: RouteTransport.LocalRoute, Error: error is OperationCanceledException
                ? "Истекло время поиска маршрута PNT." : error.Message), stop.Token);
            return;
        }
        using (peer)
        {
            await Peer.Send(incoming, peer.RouteReady! with { Name = RouteTransport.LocalRoute }, stop.Token);
            await CopyBoth(incoming, peer.Stream);
        }
    }

    async Task OpenFixedRoute(Stream incoming, Message request)
    {
        var path = request.Hops;
        var index = path is null ? -1 : Array.IndexOf(path, id);
        if (path is null || path.Length is < 1 or > 10 || path.Distinct().Count() != path.Length ||
            index < 0 || path[^1] != request.Target || request.RequestId is not { Length: 32 } ||
            request.Deadline <= App.Now || request.Deadline > App.Now + 60_000 ||
            (index == 0 ? request.Id != id : path[index - 1] != request.Id) ||
            path.Any(n => db.Resolve(n) is null))
        {
            await Peer.Send(incoming, new Message("error", Error: "Недопустимый или устаревший маршрут.", RequestId: request.RequestId)); return;
        }
        using var tracked = TrackTraffic(incoming, path);
        if (path.Any(node => db.Resolve(node) is null)) return;
        if (index < path.Length - 1)
        {
            var next = db.Resolve(path[index + 1])!;
            using var limit = new CancellationTokenSource(TimeSpan.FromMilliseconds(Math.Max(1, request.Deadline - App.Now)));
            // A local CLI supplies the path because it has its own process. The service owns the reusable remote channel.
            if (index == 0 && !RoutedChannels.IsOffer(request.Name))
            {
                using var local = await routing.OpenApplicationPath(path, request.RequestId, RoutedChannels.ExistingOnly(request.Name), limit.Token);
                await Peer.Send(incoming, local.RouteReady! with { Name = null }).WaitAsync(limit.Token);
                await CopyBoth(incoming, local.Stream);
                return;
            }

            using var peer = RoutedChannels.ExistingOnly(request.Name)
                ? await Peer.OpenExisting(id, next.Cert, limit.Token, routing.ControlPort)
                : await Peer.Connect(next.Ip, next.Cert, cert, limit.Token, routing.ControlPort);
            if (peer is null)
            {
                await Peer.Send(incoming, new Message("error", Error: "Следующее звено маршрута PNT закрыто.", RequestId: request.RequestId));
                return;
            }
            await Peer.Send(peer.Stream, request with { Id = id }, limit.Token);
            var reply = await Peer.Read(peer.Stream, limit.Token);
            if (reply is null) return;
            await Peer.Send(incoming, reply, limit.Token);
            if (reply.Type == "ready") await CopyBoth(incoming, peer.Stream);
            return;
        }

        if (RoutedChannels.IsOffer(request.Name) && RoutedChannels.Find(id) is { } channels && db.Resolve(path[0]) is { Removed: false } source &&
            await channels.TryAccept(incoming, request, path, source)) return;
        await Peer.Send(incoming, new Message("ready", Hops: path, RequestId: request.RequestId));
        await DispatchRoutedTask(incoming, path, request.RequestId);
    }

    async Task DispatchRoutedTask(Stream incoming, string[] path, string? requestId, string? authenticatedFingerprint = null)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        budget.CancelAfter(TimeSpan.FromSeconds(20));
        var task = await Peer.Read(incoming, budget.Token);
        if (task is null) return;
        if (task.RequestId is not { Length: 32 } || requestId is not null && task.RequestId != requestId ||
            task.Id != path[0] || task.Deadline <= App.Now || path.Any(node => db.Resolve(node) is not { Removed: false }) ||
            authenticatedFingerprint is not null && !QuicMember(path[0], authenticatedFingerprint) || routing.HasRevokedHop(path) ||
            task.Type is not ("sync" or "probe" or "exec" or "ping-external" or "tcp-check" or "interfaces" or "tunnel" or
                "vpn-admin" or "latency-open" or "file-session" or "tap-status" or "tap-vpn" or NodeDeviceRequest or
                CoordinatorNodeOperations.SubmitRequest or CoordinatorNodeOperations.ApplyRequest or CoordinatorNodeOperations.ReportRequest or
                ProxyControl.Remote or ProxyControl.Open or ComponentCache.Info or ComponentCache.Download or ComponentCache.Catalog or
                ComponentCache.DistributionHint or ComponentCache.WebAssetRequest or PkiService.Request or StorageNetwork.Request or CoordinatorMigration.ProbeRequest or CoordinatorUpdateControl.RemoteRequest or
                CoordinatorRolloutRuntime.Request or CoordinatorTopology.PresenceRequest or CoordinatorTopology.PartitionReport or
                CoordinatorSettingsRouting.Request or CoordinatorTopology.PartitionSettingsRequest or CoordinatorTopology.PartitionSettingsReport or
                CoordinatorTickets.RemoteList or CoordinatorTickets.RemoteResolve or CoordinatorTopology.EditRequest or
                CoordinatorTopology.RelayReadinessRequest or
                CoordinatorTopology.PartitionRankRequest or CoordinatorTopology.PartitionRankReport or CoordinatorTopology.PartitionRelayRequest or CoordinatorTopology.PartitionRelayScopeRequest or CoordinatorTopology.PartitionRelayReport or
                CoordinatorTopology.HandoffRequest or CoordinatorTapRequest.Remote or
                CoordinatorTopology.RolloutCheckRequest or CoordinatorTopology.RolloutStageRequest or CoordinatorTopology.RolloutActivateRequest))
        {
            await Peer.Send(incoming, new Message("error", Error: "Запрос просрочен или не соответствует маршруту.", RequestId: requestId ?? task.RequestId)); return;
        }
        if (task.Type != "sync" && task.Type != "tunnel" && task.Target != id)
        {
            await Peer.Send(incoming, new Message("error", Error: "Назначение задачи не совпадает с маршрутом.", RequestId: task.RequestId)); return;
        }
        if (task.Type == NodeDeviceRequest && authenticatedFingerprint is null && path.Length > 2)
        {
            await Peer.Send(incoming, new Message(NodeDeviceReply, Id: id, Error: "Для устройства требуется защищённый канал до узла.", RequestId: task.RequestId));
            return;
        }
        if (task.Type == "tunnel" && (task.Via ?? task.Target) != id)
        {
            await Peer.Send(incoming, new Message("error", Error: "Неверный узел выхода.", RequestId: task.RequestId)); return;
        }
        await Dispatch(incoming, task with { Hops = path.SkipLast(1).ToArray() }, true);
    }

    async Task Join(Peer peer, Message m)
    {
        var invite = db.Invites().FirstOrDefault(x => x.Id == m.Target && x.Secret == m.Secret && !x.Used && x.Expires > App.Now);
        if (invite == null || m.Id != peer.RemoteId || m.Name == null || m.Ip == null || m.Cert != peer.RemoteFingerprint ||
            m.Ip != invite.Ip || !IPAddress.TryParse(m.Ip, out _))
        {
            await Peer.Send(peer.Stream, new Message("error", Error: "Недействительное приглашение, сертификат или адрес узла.")); return;
        }
        if (m.Name.Length is < 1 or > 64 || db.Nodes().Any(x => x.Id == m.Id))
        {
            await Peer.Send(peer.Stream, new Message("error", Error: "Имя недопустимо или ID узла уже использован.")); return;
        }
        if (!db.Consume(invite)) { await Peer.Send(peer.Stream, new Message("error", Error: "Приглашение уже использовано.")); return; }
        db.Put(new Node(m.Id, m.Name, m.Ip, m.Cert, App.Now,Platform:m.Platform=="windows"?"windows":"linux"));
        await Peer.Send(peer.Stream, UpdateRollout.Advertise(new Message("welcome", id, Nodes: db.Nodes().ToArray(), Rules: db.Rules().ToArray(), KeyHash: db.Get("key_hash"), Web: db.Web(),Cesium:db.Cesium(),Ftp:db.Ftp(),Tap:db.TapConfig(),TapAddresses:db.TapPool(),ProxyGroups:db.ProxyGroupSnapshot()), db.Update()));
    }

    Message Sync()
    {
        var state = Migration?.Current;
        var legacy = state is null;
        var sync = new Message("sync", id, Nodes: db.Nodes().ToArray(), Rules: legacy ? db.Rules().ToArray() : null, Pings: db.Pings().ToArray(),
            Web: legacy ? db.Web() : null, Links: db.Links().ToArray(), VpnServers: legacy ? db.VpnServers().ToArray() : null, VpnClients: legacy ? db.VpnClients().ToArray() : null,
            Cesium: legacy ? db.Cesium() : null, Traffic: db.Traffic().ToArray(), Ftp: legacy ? db.Ftp() : null, VpnDevices: db.VpnDeviceSnapshot(),
            Tap: db.TapConfig(), TapAddresses: db.TapPool(), TapStatuses: db.TapStatuses(), ProxyGroups: legacy ? db.ProxyGroupSnapshot() : null,
            NodePlacements: db.NodePlacements(), Coordinator: state, CoordinatorTapMap: CoordinatorTap.Published(db),
            CoordinatorRevocations: CoordinatorRevocations.Published(db), CoordinatorPartitionRelay: CoordinatorPartitionEdits.Active(db),
            CoordinatorPartitionRank: CoordinatorPartitionRankState.Active(db), CoordinatorTickets: CoordinatorTickets.Published(db),
            CoordinatorPartitionSettings: CoordinatorPartitionSettings.Active(db));
        return state is null ? UpdateRollout.Advertise(sync, db.Update()) : sync;
    }

    async Task Merge(Message m)
    {
        var signedRevocations = m.CoordinatorRevocations ?? [];
        if (m.Coordinator?.Authority is { } proof)
        {
            signedRevocations = [.. signedRevocations, .. (proof.Steps ?? []).Where(step => step?.Recovery?.Decision?.Revocation is not null)
                .Select(step => step.Recovery!.Decision.Revocation)];
            if (proof.Recovery?.Decision?.Revocation is { } revoked) signedRevocations = [.. signedRevocations, revoked];
            signedRevocations = [.. signedRevocations, .. (proof.Steps ?? []).Where(step => step?.Removal is not null).Select(step => step.Removal!)];
            if (proof.Removal is { } removed) signedRevocations = [.. signedRevocations, removed];
        }
        if (signedRevocations.Length > 0)
        {
            if (Migration is { } migration && migration.Current?.Configuration.AdministratorKey is null &&
                CoordinatorState.AdministratorPinFromChain(db, m.Coordinator) is { } pin)
                migration.Accept(pin, Storage);
            ApplyRevocations(signedRevocations, CoordinatorState.AdmissionEvidenceFromChain(db, m.Coordinator));
        }
        if (m.Id is { } sender && db.Nodes().FirstOrDefault(node => node.Id == sender) is { } source &&
            CoordinatorRevocations.Contains(db, source)) return;
        var settingsBefore = Migration?.Current?.Configuration.SettingsHash;
        if (m.Coordinator is { } incoming) Migration?.Accept(incoming, Storage);
        if (settingsBefore != Migration?.Current?.Configuration.SettingsHash) proxy.RefreshGroups();
        if (m.CoordinatorPartitionRelay is { } partitionRelay) CoordinatorPartitionEdits.AcceptReplica(db, partitionRelay);
        if (m.CoordinatorPartitionRank is { } partitionRank) CoordinatorPartitionRankState.AcceptReplica(db, partitionRank);
        if (m.CoordinatorPartitionSettings is { } partitionSettings && CoordinatorPartitionSettings.AcceptReplica(db, partitionSettings)) proxy.RefreshGroups();
        CoordinatorTickets.Accept(db, m.CoordinatorTickets);
        await db.MergeState(m, stop.Token);
        if (signedRevocations.Length > 0)
            ApplyRevocations(signedRevocations);
        if (Migration?.Current is null && UpdateRollout.From(m) is { } update) db.PutUpdate(update);
        if (m.Web is not null && db.LegacyClusterSettings) db.PutWeb(m.Web);
        db.MergeTap(m);
        if (m.CoordinatorTapMap is { } published)
            CoordinatorTap.Accept(db, published);
        if (Migration?.Current?.Configuration.Mode == CoordinatorState.Ready && Migration.SystemWrites)
            CoordinatorTap.Observe(db, cert, m.Id, m.Tap, m.TapAddresses);
        if (db.MergeProxyGroups(m.ProxyGroups))
        {
            proxy.RefreshGroups();
            WakeGroupSync();
        }
        if (m.Ftp is not null && db.LegacyClusterSettings) db.PutFtp(m.Ftp);
        if (m.Cesium is not null && db.LegacyClusterSettings) db.PutCesium(m.Cesium);
    }

    void WakeGroupSync()
    {
        try { groupSync.Release(); } catch (SemaphoreFullException) { }
    }

    async Task Maintain()
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                PublishUpdateState();
                if (Migration is { } settingsAuthority)
                {
                    try { CoordinatorSettingsRouting.Initialize(db, cert, settingsAuthority); }
                    catch (Exception failure) when (!stop.IsCancellationRequested)
                    { Console.Error.WriteLine("pnt: подписанные настройки: " + failure.GetBaseException().Message); }
                    try { CoordinatorTickets.Refresh(db, cert); }
                    catch (Exception failure) when (!stop.IsCancellationRequested)
                    { Console.Error.WriteLine("pnt: тикеты координатора: " + failure.GetBaseException().Message); }
                    if (ticketSyncWork.IsCompleted)
                        ticketSyncWork = CoordinatorTickets.Synchronize(db, cert, settingsAuthority, routing, stop.Token);
                }
                if (Migration?.Current?.Configuration.Mode == CoordinatorState.Ready && Migration.SystemWrites)
                    CoordinatorTap.Observe(db, cert);
                try{await ftp.Refresh();}catch(Exception e){Console.Error.WriteLine("pnt: FTPS: "+e.Message);}
                await web.Refresh();
                await RefreshListeners();
                if(vpnWork.IsCompleted)vpnWork=ReconcileVpn();
                if(vpnUsageWork.IsCompleted)vpnUsageWork=VpnUsage.Sample(db,cert,stop.Token);
                if(db.Get("cluster") is null && db.Get("bootstrap_host") is not null && bootstrapWork.IsCompleted)
                    bootstrapWork=Bootstrap();
                if (db.Get("cluster") != null && (db.Self()?.Removed != true || db.Get("left") == "1"))
                {
                    var members=db.Nodes().Where(n=>!n.Removed).Select(n=>n.Id).ToHashSet();
                    foreach(var traffic in LinkTraffic.Sample(id,members))db.PutTraffic(traffic);
                    if (topologyWork.IsCompleted) topologyWork = routing.RefreshTopology(stop.Token);
                    foreach (var n in db.Nodes().Where(x => !x.Removed && x.Id != id))
                    {
                        if (!routeScans.TryGetValue(n.Id, out var scan) || scan.Work.IsCompleted && scan.Due <= App.Now)
                            routeScans[n.Id] = (ScanRoutes(n.Id), App.Now + Random.Shared.Next(20_000,30_001));
                        if (!checks.TryGetValue(n.Id, out var previous) || previous.IsCompleted)
                            checks[n.Id] = CheckNode(n);
                        if (!synchronizations.TryGetValue(n.Id, out var sync) || sync.IsCompleted)
                            synchronizations[n.Id] = SyncNode(n);
                    }
                    foreach (var key in checks.Where(x => x.Value.IsCompleted && db.Resolve(x.Key) is null).Select(x => x.Key).ToArray()) checks.Remove(key);
                    foreach (var key in synchronizations.Where(x => x.Value.IsCompleted && db.Resolve(x.Key) is null).Select(x => x.Key).ToArray()) synchronizations.Remove(key);
                    if (db.Self()?.Removed != true) LaunchPendingUpdate();
                }
            }
            catch (Exception e) { Console.Error.WriteLine("pnt: maintenance: " + e.Message); }
            await groupSync.WaitAsync(TimeSpan.FromSeconds(5), stop.Token);
        }
    }
    async Task Bootstrap()
    {
        try{await Enrollment.Connect(db,cert,stop.Token, joinedSigned: () => { Migration?.Refresh(); Migration?.Start(); });}
        catch(OperationCanceledException){}
        catch(Exception e){Console.Error.WriteLine("pnt: bootstrap: "+e.Message);}
    }
    async Task ReconcileVpn()
    {
        try{await VpnControl.Reconcile(db,stop.Token,Rollout);}
        catch(OperationCanceledException){}
        catch(Exception e){Console.Error.WriteLine("pnt: VPN reconciliation: "+e.Message);}
    }

    async Task ScanRoutes(string target)
    {
        try { await routing.Refresh(target, stop.Token); }
        catch (OperationCanceledException) { }
        catch (Exception e) { Console.Error.WriteLine("pnt: route search: " + e.Message); }
    }

    async Task CheckNode(Node node)
    {
        try
        {
            using var measured = await routing.Connect(node.Id, cancellation: stop.Token);
            var ms = await LatencyProbe.Measure(measured,id,node.Id,stop.Token);
            var path = measured.RouteReady!.Hops!;
            db.SetPing(node.Id,ms,path.Length==2,path);
        }
        catch { }
    }

    async Task SyncNode(Node node)
    {
        try
        {
            using(var peer = await routing.Connect(node.Id, cancellation: stop.Token))
            {
                var position = notificationSync.GetValueOrDefault(node.Id);
                var notices = db.VpnNotifications(position, limit: VpnNotification.PageSize);
                if (position != 0 && notices.Length == 0)
                    notices = db.VpnNotifications(limit: VpnNotification.PageSize);
                var request = await RouteTransport.SendTask(peer, Sync() with
                {
                    VpnNotifications = notices.Length == 0 ? null : notices.Select(row => row.Value).ToArray()
                });
                var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), stop.Token);
                if (reply.Type != "sync") return;
                await Merge(reply);db.Set("peer_sync_seen:"+node.Id,App.Now.ToString());
                if (reply.Id == node.Id && reply.Nodes?.FirstOrDefault(member => member.Id == node.Id && member.Cert == node.Cert) is { } observed)
                    updateContacts[node.Id] = new(observed, App.Now);
                notificationSync[node.Id] = notices.Length == 0 ? 0 : notices[^1].Sequence;
            }
        }
        catch { }
    }

    void PublishUpdateState()
    {
        if (db.Self() is not { Removed: false } own || CoordinatorRevocations.Contains(db, own)) return;
        var installed = ComponentRelease.Installed;
        var version = ComponentRelease.InstalledVersion;
        var applied = db.Get("update_applied");
        if (own.Platform != App.Platform || own.SoftwareRevision != installed || own.SoftwareVersion != version ||
            own.AppliedRollout != applied || !own.SupportsCoordinatedDeparture)
            db.ChangeOwnNode(current => current with { Platform = App.Platform, SoftwareRevision = installed,
                SoftwareVersion = version, AppliedRollout = applied, SupportsCoordinatedDeparture = true });
    }

    void LaunchPendingUpdate()
    {
        if (Migration?.Current is not null) return;
        var update = db.Update();
        if (update?.Wave is null || db.Get("update_applied") == update.Id ||
            UpdateRollout.PrecedesLocalUpdate(update, ComponentRelease.Installed, Path.Combine(App.ConfigDir, "local-update")) ||
            !UpdateRollout.CanStart(update, id, db.Nodes().ToArray(), updateContacts, App.Now)) return;
        if (db.Get("update_attempt_id") == update.Id && long.TryParse(db.Get("update_attempt_time"), out var last) && App.Now - last < 300_000) return;
        db.Set("update_attempt_id", update.Id);
        db.Set("update_attempt_time", App.Now.ToString());
        var sourceFile = Path.Combine(App.ConfigDir,"source-dir");
        if (!File.Exists(sourceFile)) { Console.Error.WriteLine("pnt: путь исходников для автообновления не настроен."); return; }
        var script = ReleaseKit.SourceFile(File.ReadAllText(sourceFile).Trim(), OperatingSystem.IsWindows() ? "deploy/pnt.ps1" : "pnt.sh");
        if (!File.Exists(script)) { Console.Error.WriteLine("pnt: скрипт автообновления не найден: " + script); return; }
        try
        {
            if(OperatingSystem.IsWindows())
            {
                using var child=new Process {StartInfo=new ProcessStartInfo("powershell.exe"){UseShellExecute=false,CreateNoWindow=true}};
                foreach(var argument in new[]{"-NoProfile","-ExecutionPolicy","Bypass","-File",script,"-Action","update","-EventId",update.Id})child.StartInfo.ArgumentList.Add(argument);
                child.Start();return;
            }
            using var process = new Process { StartInfo = new ProcessStartInfo("systemd-run") { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true } };
            var invoker = File.Exists("/etc/pnt/invoker") ? File.ReadAllText("/etc/pnt/invoker").Trim() : "root";
            foreach (var arg in new[] { "--unit=pnt-update-" + update.Id[..12], "--collect", "--property=Type=exec", "--setenv=PNT_INVOKER=" + invoker, "/bin/sh", script, "_worker", "update", update.Id, update.Id }) process.StartInfo.ArgumentList.Add(arg);
            process.Start();
            var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
            process.WaitForExit(10_000);
            if (!process.HasExited || process.ExitCode != 0) Console.Error.WriteLine("pnt: автообновление не запущено: " + output);
            else Console.WriteLine("pnt: запущено автообновление " + update.Commit);
        }
        catch (Exception e) { Console.Error.WriteLine("pnt: автообновление: " + e.Message); }
    }

    async Task RefreshListeners()
    {
        var desired = db.Get("left") == "1" || db.Self()?.Removed == true
            ? new Dictionary<string, Rule>()
            : db.Rules().Where(x => !x.Removed && x.In == id).ToDictionary(x => x.Id);
        foreach (var key in listeners.Keys.Except(desired.Keys).ToArray())
        {
            var port = ((IPEndPoint)listeners[key].LocalEndpoint).Port;
            listeners[key].Stop(); listeners.Remove(key);
            if (!listeners.Values.Any(l => ((IPEndPoint)l.LocalEndpoint).Port == port)) Firewall.Close(port);
        }
        foreach (var (key, rule) in desired)
        {
            if (listeners.ContainsKey(key)) continue;
            try
            {
                Forwarding.ValidateSelection(Forwarding.Interfaces(),rule.InInterface,rule.InAddress,true);
                var listener = new TcpListener(IPAddress.Parse(rule.InAddress), rule.InPort);
                try { Forwarding.BindDevice(listener.Server,rule.InInterface); listener.Start(); }
                catch {listener.Stop();throw;}
                listeners[key] = listener;
                Firewall.Open(rule.InPort);
                _ = Task.Run(async () =>
                {
                    while (listeners.ContainsKey(key))
                    {
                        try
                        {
                            var client = await listener.AcceptTcpClientAsync();
                            _ = Task.Run(async () => { using (client) { try { await Forward(client.GetStream(), rule); } catch (Exception e) { Console.Error.WriteLine("pnt: forward: " + e.Message); } } });
                        }
                        catch (ObjectDisposedException) { break; }
                        catch (SocketException) { break; }
                    }
                });
            }
            catch (Exception e) { Console.Error.WriteLine($"pnt: cannot listen {rule.InPort}: {e.Message}"); }
        }
    }

    async Task Forward(Stream incoming, Rule r)
    {
        var target = db.Resolve(r.To);
        if (r.Via == id || (r.Via == null && target?.Id == id))
        {
            using var tcp = await Forwarding.Connect(target == null ? r.To : target.Id == id ? IPAddress.Loopback.ToString() : target.Ip, r.ToPort,r.OutInterface,r.OutAddress);
            await CopyBoth(incoming, tcp.GetStream()); return;
        }
        var routeTarget = r.Via ?? target?.Id ?? throw new Exception("Назначение недоступно.");
        using var route = await OpenRoute(routeTarget, new Message("tunnel", id, Target: r.To, Port: r.ToPort, Via: r.Via, Hops: [id],OutAddress:r.OutAddress,OutInterface:r.OutInterface));
        await CopyBoth(incoming, route.Stream);
    }

    async Task Tunnel(Stream incoming, Message request)
    {
        if (request.Hops?.Contains(id) == true || (request.Hops?.Length ?? 0) > 8) { await Peer.Send(incoming, new Message("error", Error: "Петля маршрута.", RequestId: request.RequestId)); return; }
        var target = db.Resolve(request.Target ?? "");
        if (request.Via == id || (request.Via == null && target?.Id == id))
        {
            var host = target == null ? request.Target! : target.Id == id ? IPAddress.Loopback.ToString() : target.Ip;
            if (target == null && (!IPAddress.TryParse(host, out _) || request.Via != id)) { await Peer.Send(incoming, new Message("error", Error: "Внешний IP запрещён.", RequestId: request.RequestId)); return; }
            TcpClient tcp;
            try { tcp = await Forwarding.Connect(host,request.Port,request.OutInterface,request.OutAddress); }
            catch (Exception e) { await Peer.Send(incoming, new Message("error", Error: e.Message, RequestId: request.RequestId)); return; }
            using(tcp) {await Peer.Send(incoming, new Message("ready", RequestId: request.RequestId)); await CopyBoth(incoming, tcp.GetStream());} return;
        }
        var destination = request.Via ?? target?.Id;
        if (destination == null) { await Peer.Send(incoming, new Message("error", Error: "Узел не найден.", RequestId: request.RequestId)); return; }
        try
        {
            using var route = await OpenRoute(destination, request with { Id = id, Hops = (request.Hops ?? []).Append(id).ToArray() });
            await Peer.Send(incoming, new Message("ready", RequestId: request.RequestId)); await CopyBoth(incoming, route.Stream);
        }
        catch (Exception e) { await Peer.Send(incoming, new Message("error", Error: e.Message, RequestId: request.RequestId)); }
    }

    async Task<Peer> OpenRoute(string destination, Message request)
    {
        var peer = await routing.Connect(destination);
        try
        {
            var task = await RouteTransport.SendTask(peer, request with { Id = id });
            var answer = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(15));
            if (answer.Type != "ready") throw new IOException(answer.Error ?? "Назначение недоступно.");
            return peer;
        }
        catch { peer.Dispose(); throw; }
    }

    async Task RelayProbe(Stream incoming, Message request)
    {
        try
        {
            var route = await Probe(request.Target!, request.Hops ?? []);
            await Peer.Send(incoming, new Message("ok", Hops: route));
        }
        catch { await Peer.Send(incoming, new Message("error", Error: "Узел недоступен.", RequestId: request.RequestId)); }
    }

    async Task<string[]> Probe(string target, string[] hops, bool skipDirect = false)
    {
        if (hops.Contains(id) || hops.Length > 8 || db.Resolve(target) is null) throw new Exception("Петля маршрута или узел не найден.");
        var nodes = RoutePlanner.Candidates(db, id, target, hops, skipDirect);
        foreach (var n in nodes)
        {
            try
            {
                using var p = await Peer.Connect(n.Ip, n.Cert, cert);
                await Peer.Send(p.Stream, new Message("probe", id, Target: target, Hops: hops.Append(id).ToArray()));
                var answer = await Peer.Read(p.Stream).WaitAsync(TimeSpan.FromSeconds(30));
                if (answer?.Type == "ok" && answer.Hops is { Length: > 1 } path &&
                    path[0] == (hops.FirstOrDefault() ?? id) && path[^1] == target && path.Contains(id))
                {
                    return path;
                }
            }
            catch { }
        }
        throw new Exception("Нет связи.");
    }

    async Task RelayRequest(Stream incoming, Message request)
    {
        if (request.Hops?.Contains(id) == true || (request.Hops?.Length ?? 0) > 8 ||
            request.Target is null || db.Resolve(request.Target) is null)
        {
            await Peer.Send(incoming, new Message("error", Error: "Маршрут к узлу не найден.", RequestId: request.RequestId)); return;
        }
        try
        {
            using var route = await OpenRoute(request.Target, request with
            {
                Id = id, Hops = (request.Hops ?? []).Append(id).ToArray()
            });
            var path = route.RouteReady?.Hops ?? [request.Target];
            using var tracked = TrackTraffic(incoming, path);
            if (path.Any(node => db.Resolve(node) is null)) return;
            await Peer.Send(incoming, new Message("ready", Hops: route.RouteReady?.Hops));
            await CopyBoth(incoming, route.Stream);
        }
        catch (Exception e) { await Peer.Send(incoming, new Message("error", Error: e.Message, RequestId: request.RequestId)); }
    }

    async Task ExecuteExternalPing(Stream incoming, Message request, bool sendReady = true)
    {
        if (request.Host is null)
        {
            await Peer.Send(incoming, new Message("error", Error: "Не указана цель пинга.", RequestId: request.RequestId)); return;
        }
        if (sendReady) await Peer.Send(incoming, new Message("ready", Hops: (request.Hops ?? []).Append(id).ToArray()));
        var result = await ExternalPing.Measure(request.Host);
        await Peer.Send(incoming, new Message("ping-result", Ip: result.Ip, PingMs: result.Ms, Error: result.Error, RequestId: request.RequestId));
    }

    async Task Execute(Stream incoming, Message request, bool sendReady = true)
    {
        if (request.Command is not { Length: > 0 and <= 16_384 })
        {
            await Peer.Send(incoming, new Message("error", Error: "Пустая или слишком длинная команда.", RequestId: request.RequestId)); return;
        }
        ShellSession started;
        try { started=ShellSession.Start(request.Command,request.Interactive,App.Dir,request.TerminalWidth,request.TerminalHeight); }
        catch (Exception e) { await Peer.Send(incoming, new Message("error", Error: e.Message, RequestId: request.RequestId)); return; }
        using var process=started;
        try
        {
            if (sendReady) await Peer.Send(incoming, new Message("ready", Hops: (request.Hops ?? []).Append(id).ToArray()));
            _ = Task.Run(async () =>
            {
                try
                {
                    while (await Peer.Read(incoming) is Message input)
                        if (request.Interactive && input.Type == "exec-input" && input.RequestId == request.RequestId)
                        {
                            await process.Input!.WriteAsync(input.Output);
                            await process.Input.FlushAsync();
                        }
                        else if(request.Interactive&&input.Type=="exec-resize"&&input.RequestId==request.RequestId)
                            process.Resize(input.TerminalWidth,input.TerminalHeight);
                }
                catch { }
                try { if (!process.HasExited) process.Kill(); }
                catch { }
            });
            using var writeLock = new SemaphoreSlim(1, 1);
            async Task Pump(StreamReader reader, bool stderr)
            {
                var buffer = new char[4096];
                int count;
                while ((count = await reader.ReadAsync(buffer)) > 0)
                {
                    await writeLock.WaitAsync();
                    try { await Peer.Send(incoming, new Message("exec-output", Output: new string(buffer, 0, count), Stderr: stderr, RequestId: request.RequestId)); }
                    finally { writeLock.Release(); }
                }
            }
            await Task.WhenAll(Pump(process.Output,false),process.Error is null?Task.CompletedTask:Pump(process.Error,true),process.WaitForExit());
            await Peer.Send(incoming, new Message("exec-exit", ExitCode: process.ExitCode, RequestId: request.RequestId));
        }
        catch
        {
            if (!process.HasExited) process.Kill();
            throw;
        }
    }

    static async Task CopyBoth(Stream a, Stream b)
    {
        using var done = new CancellationTokenSource();
        var first = a.CopyToAsync(b, done.Token); var second = b.CopyToAsync(a, done.Token);
        await Task.WhenAny(first, second); done.Cancel();
        try { await Task.WhenAll(first, second); } catch (OperationCanceledException) { } catch (IOException) { }
    }
}
