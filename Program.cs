using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Pnt;

record Node(string Id, string Name, string Ip, string Cert, long Version, bool Removed = false,
    bool Updating = false, long UpdatingSince = 0, bool BehindNat = false, string Platform = "linux", NodeLocation? Location = null,bool RelayEnabled=true,
    string? SoftwareRevision = null, string? AppliedRollout = null, string? SoftwareVersion = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsCoordinatedDeparture = false);
record JoinRequest(string Id, string Name, string Ip, string ObservedIp, string Cert, string Platform, long Created, string Status = "pending", bool BehindNat = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? EnrollmentNonce = null);
record Rule(string Id, string In, int InPort, string? Via, string To, int ToPort, long Version, bool Removed = false,
    string InAddress = "0.0.0.0", string? InInterface = null, string? OutAddress = null, string? OutInterface = null);
record Invite(string Id, string Secret, string Ip, long Expires, bool Used = false);
record Token(string Cluster, string Host, string Cert, string Id, string Secret);
record UpdateNotice(string Id, string Commit, long Version, UpdateWave? Wave = null);
record WebConfig(string Id, bool Enabled, string Salt, string Hash, long Version);
record PingReport(string Source, string Target, double Ms, long Updated, bool Direct = false, string[]? Route = null);
record Message(string Type, string? Id = null, string? Name = null, string? Ip = null, string? Cert = null,
    string? Secret = null, string? Target = null, int Port = 0, string? Via = null,
    string[]? Hops = null, Node[]? Nodes = null, Rule[]? Rules = null, string? Error = null, string? KeyHash = null,
    UpdateNotice? Update = null, PingReport[]? Pings = null, WebConfig? Web = null,
    string? Command = null, string? Output = null, bool Stderr = false, int ExitCode = 0,
    string? Host = null, double? PingMs = null, bool Interactive = false,
    string? RequestId = null, long Deadline = 0, string[][]? Routes = null, PingReport[]? Links = null,
    NodeInterface[]? Interfaces = null, string? OutAddress = null, string? OutInterface = null, string? Platform = null, bool BehindNat = false,
    VpnServer[]? VpnServers = null, VpnClient[]? VpnClients = null, string? VpnPayload = null, int ProbeCount = 0, CesiumConfig? Cesium = null,bool Force=false,string? DeviceEpoch=null,int TerminalWidth=0,int TerminalHeight=0,LinkTrafficReport[]? Traffic=null,FtpConfig? Ftp=null,FileRequest? File=null,FileReply? Files=null,Node[]? Entrypoints=null,VpnDeviceReplica[]? VpnDevices=null,VpnNotification[]? VpnNotifications=null,TapConfig? Tap=null,TapPool? TapAddresses=null,TapStatus[]? TapStatuses=null,TapOffer? TapOffer=null,int? SplitPolicyVersion=null,JsonElement? StoreData=null,ProxyGroup[]? ProxyGroups=null, UpdateNotice? Rollout=null, NodePlacement[]? NodePlacements=null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorConfiguration? Coordinator = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorTap? CoordinatorTapMap = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorRevocation[]? CoordinatorRevocations = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPartitionRelayJournal? CoordinatorPartitionRelay = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPartitionRankBundle? CoordinatorPartitionRank = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorTicket[]? CoordinatorTickets = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPartitionSettingsJournal? CoordinatorPartitionSettings = null);

static class App
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    public static readonly string Dir = Environment.GetEnvironmentVariable("PNT_DATA_DIR") ?? (OperatingSystem.IsWindows() ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"PNT","data") : "/var/lib/pnt");
    internal static string InstallationDirectory => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PNT")
        : "/opt/pnt";
    public static string ConfigDir => Environment.GetEnvironmentVariable("PNT_CONFIG_DIR") ?? (OperatingSystem.IsWindows() ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"PNT","config") : "/etc/pnt");
    public static string Platform => OperatingSystem.IsWindows() ? "windows" : "linux";
    public static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    internal static string OwnIp
    {
        get
        {
            var configured = Environment.GetEnvironmentVariable("PNT_ADVERTISE_IP");
            if (configured == null && File.Exists("/etc/default/pnt"))
            {
                var line = File.ReadLines("/etc/default/pnt").LastOrDefault(x => x.TrimStart().StartsWith("PNT_ADVERTISE_IP="));
                configured = line?.Split('=', 2)[1].Trim().Trim('"', '\'');
            }
            var ip = configured ?? Dns.GetHostAddresses(Dns.GetHostName()).FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(x))?.ToString() ?? "127.0.0.1";
            if (!IPAddress.TryParse(ip, out _)) throw new Exception("PNT_ADVERTISE_IP должен быть IP-адресом.");
            return ip;
        }
    }

    static async Task<int> Main(string[] a)
    {
        CliOutput.Initialize();
        try
        {
            if (a is ["_release-kit", .. var kitArgs]) return ComponentRelease.KitTool(kitArgs);
            if (a is ["_coordinator-bootstrap", .. var bootstrap])
            {
                LocalAccess.DemandAdministrator();
                using var certificate = LoadServiceCertificate();
                return CoordinatorMigration.Bootstrap(Dir, certificate, bootstrap);
            }
            if (a is ["_prepare-windows-runtime", var workspace, .. var runtimeOptions] &&
                runtimeOptions is [] or ["--offline"] && OperatingSystem.IsWindows())
            {
                LocalAccess.DemandAdministrator();
                await WindowsRuntime.Prepare(workspace, offline: runtimeOptions.Length != 0);
                return 0;
            }
            if (a is ["_install-storage-shell"] && OperatingSystem.IsWindows())
            {
                LocalAccess.DemandAdministrator();
                WindowsStorageShell.Install();
                return 0;
            }
            if (a.Length > 0 && a[0] is "_vpn-client" or "_prepare-access" or "_node-provision") return await Execute(a);
            LocalAccess.Demand();
            var clustered = (a.Length == 0 || a[0] is "help" or "--help" or "-h" or "-?" ||
                             a[0] == "node" && (a.Length == 1 || a.Any(arg => arg is "--help" or "-h" or "-?"))) &&
                            ClusteredForHelp();
            return await CommandLine.Run(a, Execute, clustered);
        }
        catch (Exception e) { CliOutput.Error("pnt: " + e.GetBaseException().Message); return 1; }
    }

    static bool ClusteredForHelp()
    {
        try
        {
            using var cert = LoadServiceCertificate();
            using var db = Store.Connect(cert);
            return db.Get("cluster") is not null;
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    static X509Certificate2 LoadServiceCertificate()
    {
        var path = Path.Combine(Dir, "node.pfx");
        if (!File.Exists(path)) throw new IOException("Сначала запустите службу PNT.");
        return Certificate.LoadExisting(path);
    }

    static async Task<int> Execute(string[] a)
    {
        try
        {
            if(a is ["_vpn-client", .. var clientArgs])return await VpnClientAgent.Run(clientArgs);
            LocalAccess.Demand();
            if (a is ["proxy", "tracetest", var pid]) { await ProcessNetworkTrace.Run(pid); return 0; }
            if(a is ["_prepare-access"]){LocalAccess.Prepare();return 0;}
            if (a is ["node", "coordinator", "revoke-sign", var cluster, var node, var fingerprint, var keyFile, var output])
            {
                CoordinatorAdministration.SignRevocation(cluster, node, fingerprint, keyFile, output);
                Console.WriteLine("Сохранён подписанный отзыв PNT.");
                return 0;
            }
            if (a is ["node", "coordinator", "recover-sign", var previous, var revokeFile, var successor, var successorFingerprint,
                var recoveryKey, var recoveryOutput])
            {
                CoordinatorAdministration.SignRecovery(previous, revokeFile, successor, successorFingerprint, recoveryKey, recoveryOutput);
                Console.WriteLine("Сохранено подписанное административное восстановление PNT.");
                return 0;
            }

            if(a is ["update","--check"])return await Management.CheckUpdate();
            if (a is ["update"])
            {
                LocalAccess.DemandAdministrator();
                using var updateIdentity = LoadServiceCertificate();
                var request = await CoordinatorMigration.RequestUpdate(updateIdentity);
                Console.WriteLine($"Координатор принял заявку на обновление {request.Id:N}. Состояние: {request.Phase}.");
                return 0;
            }
            if(a is ["install"])return await Management.Local(a[0]);
            if (a is ["storage", .. var storageArgs])
            {
                LocalAccess.DemandAdministrator();
                using var certificate = LoadServiceCertificate();
                return await StorageControl.Command(Dir, certificate, storageArgs);
            }
            if (a is ["serve"]) return await RunService();
            using var cert = LoadServiceCertificate();
            using var db = Store.Connect(cert);
            if(a is ["_node-provision",var provisionAction]){await Provisioning.Run(db,cert,provisionAction);return 0;}
            var selectorPlan=CommandSelectors.Create(db,a);
            if(selectorPlan is null)return await ExecuteResolved(db,cert,a);
            return await CommandSelectors.Run(selectorPlan,expanded=>ExecuteResolved(db,cert,expanded,true),Console.In,Console.Error,!Console.IsInputRedirected);
        }
        catch (Exception e) { CliOutput.Error("pnt: " + e.GetBaseException().Message); return 1; }
    }

    static async Task<int> RunService()
    {
        LocalAccess.DemandAdministrator();
        var windowsService = OperatingSystem.IsWindows() && !Environment.UserInteractive;
        using var diagnostics = StorageServiceDiagnostics.Open(Dir, mirrorError: !windowsService);
        try
        {
            Directory.CreateDirectory(Dir);
            using var owner = Store.AcquireOwnership(Dir);
            if (OperatingSystem.IsWindows()) LocalAccess.Prepare();
            var databasePath = Path.Combine(Dir, "pnt.db");
            LocalAccess.ProtectDatabase(databasePath);
            using var local = new Store(databasePath);
            var identityPath = Path.Combine(Dir, "node.pfx");
            using var identity = Certificate.Load(identityPath);
            LocalAccess.AllowGroupRead(identityPath);
            var migration = new CoordinatorMigration(local, identity);
            migration.Start();
            var rollout = new CoordinatorRolloutRuntime(local, identity);
            var coldMigration = new CoordinatorColdMigration(local, identity);
            var topology = new CoordinatorTopology(local, identity);
            using var storage = new StorageControl(Dir, Certificate.Id(identity), identity, automaticMount: true,
                installationDirectory: InstallationDirectory, auditReadOnly: () => migration.ReadOnly || rollout.ReadOnly,
                auditSystemWrites: () => migration.SystemWrites);
            var service = new Service(local, identity) { Storage = storage, Migration = migration, Rollout = rollout,
                ColdMigration = coldMigration, Topology = topology };
            if (OperatingSystem.IsWindows() && windowsService) WindowsServiceHost.Run(service, diagnostics);
            else await service.Run();
            return 0;
        }
        catch (Exception error)
        {
            diagnostics.RecordFailure(error);
            throw;
        }
    }

    static async Task<int> ExecuteResolved(Store db,System.Security.Cryptography.X509Certificates.X509Certificate2 cert,string[] a,bool selectionConfirmed=false)
    {
        var me = Certificate.Id(cert);
        switch (a)
        {
            case ["node", "coordinator", "status", .. var statusOptions]:
                var coordinator = CoordinatorState.Load(db)?.Configuration;
                var coldPlan = CoordinatorColdMigration.Load(db);
                var committedHandoff = CoordinatorRolloutHandoffState.PendingActivation(db)?.Checkpoint.Checkpoint.Intent;
                var updateHandoff = committedHandoff ?? CoordinatorRolloutHandoffState.Pending(db);
                var handoffPhase = committedHandoff is null ? "waiting" : "committed";
                if (coordinator is not null && CoordinatorRolloutRuntime.LocalMode(db) is { } mode)
                    coordinator = coordinator with { Mode = mode };
                if (coordinator?.Mode == CoordinatorState.Audit && coldPlan?.Phase == "audit-administrator")
                    coordinator = coordinator with { Mode = "audit-administrator" };
                var partition = CoordinatorPartitionState.Load(db)?.Observation;
                var partitionRelayResult = CoordinatorState.LastPartitionRelayResult(db);
                var partitionRankResult = CoordinatorState.LastPartitionRankResult(db);
                var scopedMembers = CoordinatorPartitionRankState.Project(db);
                if (statusOptions.Contains("--json"))
                {
                    var status = JsonSerializer.SerializeToNode(coordinator, Json);
                    if (status is not null && partition is not null)
                        status["partition"] = JsonSerializer.SerializeToNode(new
                        {
                            id = partition.Id, revision = partition.Revision, coordinator = partition.Candidate,
                            reachable = partition.Reachable, started = partition.Started
                        }, Json);
                    if (status is not null && partitionRelayResult is not null)
                        status["partitionRelayResult"] = JsonSerializer.SerializeToNode(partitionRelayResult, Json);
                    if (status is not null && partitionRankResult is not null)
                        status["partitionRankResult"] = JsonSerializer.SerializeToNode(partitionRankResult, Json);
                    if (status is not null && scopedMembers is not null)
                        status["partitionMembers"] = JsonSerializer.SerializeToNode(scopedMembers, Json);
                    if (status is not null && coldPlan is not null)
                        status["coldMigration"] = JsonSerializer.SerializeToNode(new
                        {
                            coldPlan.Id, coldPlan.Phase, coldPlan.Release, coldPlan.Detail,
                            members = coldPlan.Members.Select(member => new
                            {
                                member.Entry.Node, member.Entry.Target, member.Phase, member.CleanupPending
                            })
                        }, Json);
                    if (status is not null && updateHandoff is not null)
                        status["rolloutHandoff"] = JsonSerializer.SerializeToNode(new
                        {
                            updateHandoff.Operation, updateHandoff.From, updateHandoff.To,
                            revision = updateHandoff.ProposedAuthority, phase = handoffPhase
                        }, Json);
                    if (status is not null && CoordinatorRevocations.Published(db) is { } revoked)
                        status["revoked"] = JsonSerializer.SerializeToNode(revoked.Select(value => value.Decision), Json);
                    Console.WriteLine(status?.ToJsonString(Json) ?? "null");
                }
                else if (coordinator is null)
                    Console.WriteLine("Переход на координаторов ещё не начат.");
                else
                {
                    Console.WriteLine($"Режим: {coordinator.Mode}. Координатор: {coordinator.Coordinator}. Ревизия холодного перехода: {coordinator.Release}.");
                    if (partition is not null)
                        Console.WriteLine($"Координатор связной части {partition.Candidate}, доступно узлов {partition.Reachable.Length}.");
                    if (partitionRelayResult is not null)
                    {
                        var conflicts = partitionRelayResult.Entries.Count(entry => entry.Status.EndsWith("-conflict", StringComparison.Ordinal));
                        Console.WriteLine($"Последняя сверка транзита части {partitionRelayResult.Candidate}. Расхождений для разбора: {conflicts}.");
                    }
                    if (updateHandoff is not null)
                        Console.WriteLine($"Передача плана {updateHandoff.Operation:N} узлу {updateHandoff.To}. Этап {handoffPhase}.");
                    CliOutput.Table(["ID", "Имя", scopedMembers is null ? "Приоритет" : "Приоритет в части", "Родитель"], (scopedMembers ?? coordinator.Members)
                        .OrderByDescending(member => member.Priority).Select(member => new CliCell[]
                        {
                            member.Node, db.Resolve(member.Node)?.Name ?? "—", member.Priority.ToString(), member.Parent ?? "—"
                        }));
                    if (coldPlan is not null)
                    {
                        Console.WriteLine($"Холодный переход {coldPlan.Id:N}. Этап {coldPlan.Phase}.");
                        CliOutput.Table(["ID", "Платформа", "Состояние"], coldPlan.Members.Select(member =>
                            new CliCell[] { member.Entry.Node, member.Entry.Target,
                                member.CleanupPending ? $"{member.Phase} (ожидает очистки)" : member.Phase }));
                        if (coldPlan.Detail is not null) Console.WriteLine(coldPlan.Detail);
                    }
                }
                break;
            case ["node", "coordinator", "tickets", .. var ticketOptions]:
                var tickets = CoordinatorTickets.List(db);
                if (ticketOptions.Contains("--json")) Console.WriteLine(JsonSerializer.Serialize(tickets, Json));
                else if (tickets.Length == 0) Console.WriteLine("Тикетов администратора нет.");
                else CliOutput.Table(["ID", "Раздел", "Объект", "Причина", "Состояние"], tickets.Select(ticket => new CliCell[]
                {
                    ticket.Id.ToString("N"), ticket.Evidence.Kind, ticket.Evidence.Subject, ticket.Evidence.Code,
                    ticket.ClosedBy is null ? "открыт" : "закрыт"
                }));
                break;
            case ["node", "coordinator", "ticket", "resolve", var ticketId, .. var resolutionOptions]:
                LocalAccess.DemandAdministrator();
                if (!Guid.TryParse(ticketId, out var resolutionId) || resolutionId == Guid.Empty)
                    throw new ArgumentException("Укажите ID тикета PNT.");
                await CoordinatorMigration.Request(cert, new Message(CoordinatorTickets.LocalResolve,
                    Target: resolutionId.ToString("N"), Name: resolutionOptions is ["--note", var note] ? note : null,
                    Secret: StorageControl.ReadLocalAuthority(Dir)), TimeSpan.FromSeconds(42));
                Console.WriteLine("Решение по тикету подтверждено координатором PNT.");
                break;
            case ["node", "coordinator", "migrate", var inventoryFile]:
                LocalAccess.DemandAdministrator();
                using (var input = File.OpenRead(inventoryFile))
                {
                    if (input.Length > 1024 * 1024) throw new IOException("Файл SSH-списка слишком большой.");
                    var inventory = JsonSerializer.Deserialize<ColdInventoryEntry[]>(input, Json)
                        ?? throw new ArgumentException("SSH-список участников пуст.");
                    var reply = await CoordinatorMigration.Request(cert, new Message(CoordinatorColdMigration.Request,
                        Secret: StorageControl.ReadLocalAuthority(Dir), StoreData: JsonSerializer.SerializeToElement(inventory, Json)),
                        TimeSpan.FromSeconds(20));
                    var plan = reply.StoreData?.Deserialize<Guid>(Json) ?? throw new IOException("Служба не вернула ID миграции.");
                    Console.WriteLine($"Координатор принял холодный переход {plan:N}.");
                }
                break;
            case ["node", "coordinator", "transfer", var successor]:
                LocalAccess.DemandAdministrator();
                var transferred = await CoordinatorMigration.Request(cert, new Message(CoordinatorTopology.TransferRequest,
                    Secret: StorageControl.ReadLocalAuthority(Dir), Target: successor), TimeSpan.FromSeconds(45));
                Console.WriteLine(transferred.Name switch
                {
                    "confirmed" => $"Узел {transferred.Id} подтвердил полномочия координатора.",
                    "queued" => $"Передача плана узлу {transferred.Id} поставлена в очередь. Новые разрешения дождутся передачи или её отмены.",
                    _ => $"Передача полномочий узлу {transferred.Id} сохранена. Ожидается подтверждение через синхронизацию."
                });
                break;
            case ["node", "coordinator", "cancel-transfer"]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorTopology.RolloutCancelRequest,
                    Secret: StorageControl.ReadLocalAuthority(Dir)), TimeSpan.FromSeconds(20));
                Console.WriteLine("Ожидающая передача отменена. Координатор продолжит обновление.");
                break;
            case ["node", "coordinator", "admin-key", "status"]:
                Console.WriteLine(CoordinatorState.Load(db)?.Configuration.AdministratorKey is { } administratorKey
                    ? $"Административный ключ SHA-256 {CoordinatorAdministration.Fingerprint(administratorKey)}. Отзывов узлов {CoordinatorRevocations.Load(db).Length}."
                    : "Публичный ключ администратора ещё не закреплён.");
                break;
            case ["node", "coordinator", "admin-key", "set", var keyPath]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorAdministration.PinRequest,
                    Secret: StorageControl.ReadLocalAuthority(Dir),
                    StoreData: JsonSerializer.SerializeToElement(CoordinatorAdministration.ReadKey(keyPath), Json)), TimeSpan.FromSeconds(20));
                Console.WriteLine("Публичный ключ администратора закреплён. Синхронизация " + await Broadcast(db, cert) + ".");
                break;
            case ["node", "coordinator", "revoke", var decisionPath]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorAdministration.RevokeRequest,
                    Secret: StorageControl.ReadLocalAuthority(Dir),
                    StoreData: JsonSerializer.SerializeToElement(CoordinatorAdministration.ReadRevocation(decisionPath), Json)), TimeSpan.FromSeconds(20));
                Console.WriteLine("Подписанный отзыв сохранён. Синхронизация " + await Broadcast(db, cert) + ".");
                break;
            case ["node", "coordinator", "recover", var recoveryPath]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorAdministration.RecoveryRequest,
                    Secret: StorageControl.ReadLocalAuthority(Dir),
                    StoreData: JsonSerializer.SerializeToElement(CoordinatorAdministration.ReadRecovery(recoveryPath), Json)), TimeSpan.FromSeconds(20));
                Console.WriteLine("Полномочия координатора восстановлены. Синхронизация " + await Broadcast(db, cert) + ".");
                break;
            case ["node", "coordinator", "prune", var prunedNode]:
                await NodeManagement.Prune(db, cert, prunedNode);
                break;
            case ["node", "coordinator", "place", var moveNode, var afterNode, var beforeNode]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorTopology.LocalPriorityRequest,
                    Secret: StorageControl.ReadLocalAuthority(Dir),
                    StoreData: JsonSerializer.SerializeToElement(new[] { moveNode, afterNode, beforeNode }, Json)),
                    TimeSpan.FromSeconds(48));
                Console.WriteLine("Координатор подтвердил порядок приоритетов.");
                break;
            case ["node", "coordinator", "export", var recipient, var assignment]:
                LocalAccess.DemandAdministrator();
                CoordinatorMigration.Export(db, cert, recipient, assignment);
                Console.WriteLine("Назначение узла сохранено.");
                break;
            case ["node", "coordinator", "complete"]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.RequestFinish(cert);
                Console.WriteLine("Все узлы подтвердили холодный переход. Кластер переведён в режим ready.");
                break;
            case ["vpn", .. var vpnArgs]: await VpnControl.Command(db,cert,vpnArgs);break;
            case ["tap", .. var tapArgs]: await TapControl.Command(db,cert,tapArgs);break;
            case ["proxy", .. var proxyArgs]: await ProxyControl.Command(db,cert,proxyArgs);break;
            case ["cache", .. var cacheArgs]: return await ComponentRelease.Command(db,cert,cacheArgs);
            case ["ftp", .. var ftpArgs]:await FtpControl.Command(db,cert,ftpArgs);break;
            case ["node","relay",var action,..var relayArgs]:await NodeManagement.Relay(db,cert,action,relayArgs);break;
            case ["node", "parent" or "children", .. var placementArgs]:
                await NodeManagement.Placement(db, cert, a[1], placementArgs); break;
            case ["cesium", .. var cesiumArgs]:await CesiumControl.Command(db,cesiumArgs);break;
            case ["install", "-r", var remoteHost]: return await Management.Remote(db, cert, remoteHost);
            case ["install", "-r", var packageHost, "--package", var package]: return await Management.Remote(db, cert, packageHost, package);
            case ["identity"]: Console.WriteLine(me); break;
            case ["identity", "--fingerprint"]: Console.WriteLine(Certificate.Fingerprint(cert));break;
            case ["node", "status"]:
                if(db.Get("cluster") is not null){Active(db);Console.WriteLine($"Кластер: {db.Get("cluster")}\nУзел: {me}\nIP: {db.Self()!.Ip}\nУзлов: {db.Nodes().Count(x=>!x.Removed)}");}
                else
                {
                    var signedBootstrap = CoordinatorEnrollment.Bootstrap(db);
                    var pendingHost = signedBootstrap?.Host ?? db.Get("bootstrap_host");
                    var pendingPin = signedBootstrap?.Fingerprint ?? db.Get("bootstrap_pin:" + pendingHost);
                    Console.WriteLine($"Узел: {me}\nСервер: {pendingHost}\nСертификат сервера: {pendingPin}\nКластер: ожидает подтверждения");
                }
                break;
            case ["node", "status", "--require-cluster"]:
                Active(db);Console.WriteLine($"Кластер: {db.Get("cluster")}\nУзел: {me}\nIP: {db.Self()!.Ip}\nУзлов: {db.Nodes().Count(x=>!x.Removed)}");break;
            case ["connect", "cluster", var host]:
                if(db.Get("cluster") is not null) throw new Exception("Узел уже состоит в кластере.");
                if (CoordinatorEnrollment.Bootstrap(db) is not null)
                    throw new IOException("Для заявки с закреплённым сертификатом укажите --fingerprint.");
                if(!IPAddress.TryParse(host,out var bootstrapIp) || bootstrapIp.AddressFamily!=AddressFamily.InterNetwork)throw new Exception("Укажите IPv4 действующего узла.");
                db.Set("bootstrap_host",bootstrapIp.ToString());db.Set("bootstrap_name",Environment.MachineName);
                db.Set("bootstrap_ip",OwnIp);Console.WriteLine("Заявка будет отправлена службой PNT. На действующем узле: pnt node requests, затем pnt node accept <id>. ID этого узла: "+me);break;
            case ["connect", "cluster", var coordinatorHost, "--fingerprint", var coordinatorFingerprint]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorAdmissionControl.ConfigureRequest, Target: coordinatorHost,
                    Cert: coordinatorFingerprint, Secret: StorageControl.ReadLocalAuthority(Dir)), TimeSpan.FromSeconds(20));
                Console.WriteLine($"Заявка подписанного приёма будет отправлена координатору. ID узла {me}. Отпечаток {Certificate.Fingerprint(cert)}.");
                break;
            case ["cluster", "requests"]:
                Active(db);CliOutput.Table(["ID","Имя","IP","Платформа","Сертификат"],Enrollment.Requests(db).Where(r=>r.Status=="pending")
                    .Select(r=>new CliCell[]{r.Id,r.Name,r.ObservedIp,r.Platform,r.Cert}));break;
            case ["cluster", "accept", var requestId] when CoordinatorState.Load(db) is null:
                Enrollment.Approve(db, requestId); Console.WriteLine("Заявка подтверждена."); break;
            case ["cluster", "accept", _]:
                throw new ArgumentException("Для подписанного приёма укажите pnt node accept <id> --fingerprint <отпечаток узла>.");
            case ["cluster", "accept", var signedRequest, "--fingerprint", var candidateFingerprint]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorAdmissionControl.AcceptRequest, Target: signedRequest.ToLowerInvariant(),
                    Cert: candidateFingerprint.ToUpperInvariant(), Secret: StorageControl.ReadLocalAuthority(Dir)), TimeSpan.FromSeconds(20));
                Console.WriteLine("Участник внесён в подписанный состав. Синхронизация " + await Broadcast(db, cert) + ".");
                break;
            case ["cluster", "reject", var requestId]:
                if (CoordinatorState.Load(db) is null) Enrollment.Reject(db, requestId);
                else
                {
                    LocalAccess.DemandAdministrator();
                    await CoordinatorMigration.Request(cert, new Message(CoordinatorAdmissionControl.RejectRequest, Target: requestId.ToLowerInvariant(),
                        Secret: StorageControl.ReadLocalAuthority(Dir)), TimeSpan.FromSeconds(20));
                }
                Console.WriteLine("Заявка отклонена.");
                break;
            case ["create", "cluster", var key]:
                if (db.Get("cluster") != null) throw new Exception("Кластер уже создан или принят.");
                db.Set("cluster", Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
                db.Set("key_hash", Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))));
                db.Set("self", me);
                db.Put(new Node(me, Environment.MachineName, OwnIp, Certificate.Fingerprint(cert), Now, Platform:Platform));
                Console.WriteLine($"Кластер создан. ID узла: {me}"); break;
            case ["cluster", "add", var ip]:
                Active(db);
                if (CoordinatorState.Load(db) is not null)
                    throw new IOException("Для подключения используйте подписанный приём pnt node join --fingerprint и pnt node accept --fingerprint.");
                if (!IPAddress.TryParse(ip, out _)) throw new Exception("Ожидается IP-адрес.");
                var inviteId = Guid.NewGuid().ToString("N");
                var expires = Now + 3600_000;
                var secret = Convert.ToBase64String(HMACSHA256.HashData(Convert.FromHexString(db.Get("key_hash")!), Encoding.UTF8.GetBytes($"{inviteId}:{ip}:{expires}")));
                var inv = new Invite(inviteId, secret, ip, expires);
                db.Invite(inv);
                var invitationToken = new Token(db.Get("cluster")!, db.Self()!.Ip, Certificate.Fingerprint(cert), inv.Id, inv.Secret);
                Console.WriteLine(Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(invitationToken, Json)))); break;
            case ["accept", "cluster", var token]:
                if (CoordinatorEnrollment.Bootstrap(db) is not null)
                    throw new IOException("Узел уже ожидает подписанного приёма с закреплённым сертификатом координатора.");
                await Accept(db, cert, token);
                break;
            case ["cluster", "remove", var node]:
                Active(db);
                await NodeManagement.Prune(db, cert, node);
                break;
            case ["node",var rebootNode,"reboot"]:
                Active(db);await NodeManagement.Reboot(db,cert,rebootNode,false,selectionConfirmed);break;
            case ["node",var rebootNode,"reboot","-f"]:
                Active(db);await NodeManagement.Reboot(db,cert,rebootNode,true,selectionConfirmed);break;
            case ["node", "kick", var targetNode]:
                Active(db);await NodeManagement.Kick(db,cert,targetNode);break;
            case ["cluster", "leave"]:
                Active(db);await NodeManagement.LeaveCommand(db, cert); break;
            case ["cluster", "nodes"]: PrintNodes(db, null); break;
            case ["cluster", "nodes", var fromNode]: PrintNodes(db, fromNode); break;
            case ["nodes", .. var listOptions]:
                var listSource = listOptions.FirstOrDefault(option => option is not ("--tap" or "--interactive" or "--version" or "--priority"));
                var listTap = listOptions.Contains("--tap");
                var listVersion = listOptions.Contains("--version");
                var listPriority = listOptions.Contains("--priority");
                if (listOptions.Contains("--interactive")) await WatchNodes(db, cert, listSource, listTap, listVersion, listPriority);
                else PrintNodes(db, listSource, listTap, listVersion, listPriority,
                    listVersion && MissingNodeVersions(db) ? await NodeVersionLookup.Load(cert) : null);
                break;
            case ["routes"]: PrintRoutes(db, null); break;
            case ["routes", var destination]: PrintRoutes(db, destination); break;
            case ["sh", var target, "--interactive", .. var command] when command.Length > 0:
                if (Console.IsInputRedirected) throw new Exception("Нужен интерактивный терминал.");
                return await RemoteCommands.Run(db, cert, target, string.Join(' ', command), true);
            case ["sh", var target, .. var command] when command.Length > 0:
                return await RemoteCommands.Run(db, cert, target, string.Join(' ', command));
            case ["ping", var host]:
                return await ExternalPing.Run(db, cert, host);
            case ["cluster", "status"]:
                Active(db); Console.WriteLine($"Кластер: {db.Get("cluster")}\nУзел: {me}\nIP: {db.Self()!.Ip}\nУзлов: {db.Nodes().Count(x => !x.Removed)}"); break;
            case ["cluster", "invites"]:
                CliOutput.Table(["ID","IP","Действует до (UTC)","Статус"],db.Invites().Select(i=>new CliCell[]{i.Id,i.Ip,
                    DateTimeOffset.FromUnixTimeMilliseconds(i.Expires).ToString("u"),new(i.Used?"использовано":i.Expires<Now?"истекло":"активно",i.Used||i.Expires<Now?"grey":"green")}));break;
            case ["cluster", "invite", "revoke", var id]:
                if (CoordinatorState.Load(db) is not null)
                    throw new IOException("Запросы подписанного приёма отклоняются через pnt node reject.");
                db.Revoke(id); break;
            case ["cluster", "update", "announce", var commit]:
                Active(db);
                if (CoordinatorState.Load(db) is not null)
                    throw new IOException("В кластере с координатором используйте pnt update.");
                if (!string.Equals(ComponentRelease.Installed, commit, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(db.Self()?.SoftwareRevision, commit, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Объявлять волну может узел с уже установленной целевой версией PNT.");
                var wave = UpdateRollout.Plan(me, db.Nodes(), db.NodePlacements());
                var current = db.AnnounceUpdate(commit, wave);
                var origin = db.Self()!;
                db.Put(origin with { SoftwareRevision = current.Commit, AppliedRollout = current.Id, Version = Math.Max(Now, origin.Version + 1) });
                Console.WriteLine($"Обновление {current.Commit} объявлено. Этапов: {wave.Order.Length - 1}.");
                var legacy = db.Nodes().Count(node => node.Id != me && !node.Removed && !UpdateRollout.Revision(node.SoftwareRevision));
                if (legacy > 0) Console.WriteLine($"Узлов без поддержки волн: {legacy}. Их нужно обновить по одному вручную.");
                break;
            case ["cluster", "update", "status"]:
                if (CoordinatorState.Load(db)?.Configuration is { } coordinated)
                {
                    if (coordinated.Coordinator != me)
                        Console.WriteLine($"Состояние заявок хранится у координатора {coordinated.Coordinator}.");
                    else if (CoordinatorUpdateState.Load(db) is { } pending)
                    {
                        Console.WriteLine($"Заявка {pending.Id:N}. Узел: {pending.RequestedBy}. Состояние: {pending.Phase}.");
                        if (CoordinatorRolloutRuntime.Progress(db) is { } progress && progress.Operation == pending.Id)
                            Console.WriteLine(progress.Detail);
                        if (CoordinatorRolloutState.Load(db) is { } activePlan && activePlan.Id == pending.Id)
                        {
                            Console.WriteLine($"Целевая ревизия {activePlan.Release}");
                            CliOutput.Table(["ID", "Платформа", "Аудит", "Пакет", "Состояние", "Отказы"], activePlan.Members.Select(
                                member => new CliCell[] { member.Node, member.Target, member.AuditReady ? "да" : "—",
                                    member.Staged ? "готов" : "—", member.Status, member.FailedAttempts.ToString() }));
                        }
                        if (CoordinatorRolloutRuntime.Ticket(db) is { } ticket && ticket.Operation == pending.Id)
                            foreach (var conflict in ticket.Conflicts)
                                Console.WriteLine($"Тикет {ticket.Operation:N}. Узел {conflict.Node}: {conflict.Error}");
                    }
                    else Console.WriteLine("У координатора нет принятой заявки на обновление.");
                    break;
                }
                if (db.Update() is not { Wave: { } currentWave } activeWave)
                { Console.WriteLine("Активной волны обновления нет."); break; }
                Console.WriteLine($"Целевая версия {activeWave.Commit}");
                var waveMembers = db.Nodes().ToDictionary(node => node.Id);
                CliOutput.Table(["Этап", "Узел", "Версия", "Состояние"], currentWave.Order.Select((nodeId, position) =>
                {
                    var member = waveMembers.GetValueOrDefault(nodeId);
                    var state = member is null ? "нет данных" : member.Removed ? "исключён" :
                        member.Updating ? "обновляется" : UpdateRollout.Confirmed(member, activeWave)
                            ? "подтверждён" : "ожидает";
                    return new CliCell[] { position.ToString(), member?.Name ?? nodeId, member?.SoftwareRevision ?? "—", state };
                }));
                break;
            case ["cluster", "update", "resolve", var repaired]:
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorRolloutRuntime.ResolveRequest,
                    Secret: StorageControl.ReadLocalAuthority(Dir), Target: repaired), TimeSpan.FromSeconds(35));
                Console.WriteLine("Узел подтвердил целевую ревизию. Восстановление записано в план обновления.");
                break;
            case ["cluster", "update", "applied", var updateId]:
                if (CoordinatorState.Load(db) is not null)
                    throw new IOException("Координатор принимает результат от подписанного установщика PNT.");
                if (updateId.Length != 32 || !updateId.All(Uri.IsHexDigit)) throw new Exception("Некорректный ID события обновления.");
                if (db.Update() is { Wave: not null } rollout)
                {
                    if (rollout.Id != updateId || ComponentRelease.Installed != rollout.Commit ||
                        db.Self() is not { Updating: false } currentNode || currentNode.SoftwareRevision != rollout.Commit)
                        throw new IOException("Узел ещё не запущен на версии текущего этапа обновления.");
                    db.Put(currentNode with { AppliedRollout = updateId, Version = Math.Max(Now, currentNode.Version + 1) });
                }
                db.Set("update_applied", updateId);
                Console.WriteLine("Обновление узла подтверждено."); break;
            case ["cluster", "maintenance", "start"]:
                await SetMaintenance(db, cert, true); break;
            case ["cluster", "maintenance", "done"]:
                await SetMaintenance(db, cert, false); break;
            case ["web", "enable"]:
                Active(db);
                if (db.Rules().Any(x => !x.Removed && x.InPort == WebPanel.Port))
                    throw new Exception($"Порт {WebPanel.Port} занят правилом проброса. Удалите правило перед включением веб интерфейса.");
                var password = ReadPassword();
                var salt = RandomNumberGenerator.GetBytes(32);
                var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 210_000, HashAlgorithmName.SHA256, 32);
                var previous = db.Web();
                db.PutWeb(new WebConfig(Guid.NewGuid().ToString("N"), true, Convert.ToHexString(salt),
                    Convert.ToHexString(hash), Math.Max(Now, (previous?.Version ?? 0) + 1)));
                await Broadcast(db, cert);
                Console.WriteLine($"Веб интерфейс включён на https://<IP>:{WebPanel.Port}/ (логин admin). Изменение отправлено узлам."); break;
            case ["web", "disable"]:
                Active(db);
                var currentWeb = db.Web();
                db.PutWeb(new WebConfig(Guid.NewGuid().ToString("N"), false, "", "",
                    Math.Max(Now, (currentWeb?.Version ?? 0) + 1)));
                await Broadcast(db, cert);
                Console.WriteLine("Веб интерфейс выключен; пароль сброшен. Изменение отправлено узлам."); break;
            case ["name", .. var words] when words.Length > 0:
                Active(db);
                await CoordinatorNodeOperations.Request(cert, me, NodeManagement.NameOperation,
                    JsonSerializer.SerializeToElement(string.Join(' ', words).Trim(), Json));
                break;
            case ["forward", "add", .. var options]: AddRule(db, options); break;
            case ["forward", "list"]:
                CliOutput.Table(["ID","Протокол","Вход","Через","Выход"],db.Rules().Where(r=>!r.Removed)
                    .Select(r=>new CliCell[]{r.Id,"TCP",$"{db.Resolve(r.In)?.Name??r.In}:{r.InPort}",r.Via is null?"auto":db.Resolve(r.Via)?.Name??r.Via,$"{db.Resolve(r.To)?.Name??r.To}:{r.ToPort}"}));break;
            case ["forward", "show", var id]:
                Console.WriteLine(JsonSerializer.Serialize(db.Rules().FirstOrDefault(x => x.Id == id) ?? throw new Exception("Правило не найдено."), Json)); break;
            case ["forward", "remove", var id]:
                var rule = db.Rules().FirstOrDefault(x => x.Id == id && !x.Removed) ?? throw new Exception("Правило не найдено.");
                db.Put(rule with { Removed = true, Version = Now }); break;
            default: throw new ArgumentException("Неверная команда. Используйте pnt help <команда>.");
        }
        return 0;
    }

    static void Active(Store db)
    {
        if (db.Get("cluster") == null || db.Get("left") == "1" || db.Self()?.Removed == true) throw new Exception("Узел не состоит в активном кластере.");
    }

    internal static readonly string[] NodeColumns = ["ID", "Имя", "IP", "RTT", "Реле"];
    internal static readonly string[] TapNodeColumns = ["ID", "Имя", "MAC", "IP", "RTT", "Реле"];
    internal static string[] ListNodeColumns(bool tap, bool showVersion, bool showPriority)
    {
        var columns = tap ? TapNodeColumns : NodeColumns;
        if (showPriority) columns = ["Приоритет", .. columns];
        return showVersion ? [.. columns, "Версия"] : columns;
    }

    static void PrintNodes(Store db, string? fromNode, bool tap = false, bool showVersion = false, bool showPriority = false,
        IReadOnlyDictionary<string, string>? versions = null)
    {
        var rows = NodeRows(db, fromNode, tap, showVersion, showPriority, versions);
        if (fromNode is not null) Console.WriteLine($"Пинг{(tap ? " TAP" : "")} от узла {db.Resolve(fromNode)!.Name}, измерения за последние 30 секунд:");
        CliOutput.Table(ListNodeColumns(tap, showVersion, showPriority), rows);
    }
    static async Task WatchNodes(Store db, X509Certificate2 cert, string? fromNode, bool tap, bool showVersion, bool showPriority)
    {
        using var stop=new CancellationTokenSource();
        ConsoleCancelEventHandler cancel=(_,e)=>{e.Cancel=true;stop.Cancel();};
        Console.CancelKeyPress+=cancel;
        IReadOnlyDictionary<string, string>? versions = null;
        Task<IReadOnlyDictionary<string, string>>? lookup = null;
        var nextLookup = 0L;
        try
        {
            if(!Console.IsOutputRedirected)Console.WriteLine("Обновление каждую секунду · Ctrl+C — выход"+(fromNode is null?"":" · пинг от "+CliOutput.Clean(fromNode)));
            await CliOutput.LiveTable(ListNodeColumns(tap, showVersion, showPriority), Rows, stop.Token);
        }
        finally
        {
            Console.CancelKeyPress-=cancel;
            stop.Cancel();
            if (lookup is not null)
                try { await lookup; } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }

        List<CliCell[]> Rows()
        {
            if (lookup is { IsCompletedSuccessfully: true })
            {
                versions = lookup.Result;
                lookup = null;
            }
            if (showVersion && lookup is null && Now >= nextLookup && !stop.IsCancellationRequested)
            {
                nextLookup = Now + 30_000;
                if (MissingNodeVersions(db)) lookup = NodeVersionLookup.Load(cert, stop.Token);
            }
            return NodeRows(db, fromNode, tap, showVersion, showPriority, versions);
        }
    }
    static bool MissingNodeVersions(Store db) => db.Nodes().Any(node => !node.Removed && !NodeVersionLookup.Known(node.SoftwareVersion));

    internal static List<CliCell[]> NodeRows(Store db, string? fromNode, bool tap = false, bool showVersion = false, bool showPriority = false,
        IReadOnlyDictionary<string, string>? versions = null)
    {
        Active(db);
        var source = fromNode is null ? db.Self()! : db.Resolve(fromNode) ?? throw new Exception("Узел для измерения пинга не найден.");
        var nodes = db.Nodes();
        if (showVersion && versions is { Count: > 0 })
            nodes = nodes.Select(node => !NodeVersionLookup.Known(node.SoftwareVersion) && versions.TryGetValue(node.Id, out var version)
                ? node with { SoftwareVersion = version } : node).ToList();
        var roster = CoordinatorPartitionRankState.Project(db) ?? CoordinatorState.Load(db)?.Configuration.Members ?? [];
        var priorities = roster.ToDictionary(member => member.Node, member => (int?)member.Priority, StringComparer.Ordinal);
        int? Priority(Node node) => priorities.GetValueOrDefault(node.Id);
        var tree = NodePlacement.Tree(nodes.OrderByDescending(Priority), db.NodePlacements())
            .Select(branch => (branch.Node, branch.DisplayId, Priority: showPriority ? Priority(branch.Node)?.ToString() ?? "—" : null));
        if (tap) return TapNodeRows(db, source, tree, showVersion);
        var pings = db.Pings().Where(ping => ping.Source == source.Id).ToDictionary(ping => ping.Target);
        var rows = new List<CliCell[]>();
        foreach (var (node, displayId, priority) in tree)
        {
            var ping = source.Id == node.Id ? new PingReport(source.Id, node.Id, 0, Now, true, [source.Id])
                : pings.GetValueOrDefault(node.Id);
            var status = node.Updating && node.UpdatingSince > 0 && Now - node.UpdatingSince < 3600_000 ? "update"
                : ping is not null ? $"{ping.Ms:0.0} ms" + (ping.Direct ? "" :
                    ping.Route is { Length: > 2 } route ? " через " + string.Join(" → ", route.Skip(1).SkipLast(1).Select(x => nodes.FirstOrDefault(n => n.Id == x)?.Name ?? x)) : " через другой узел")
                : long.TryParse(db.Get("peer_sync_seen:"+node.Id),out var seen)&&Now-seen<30_000?"нет замера":"нет связи";
            var address = node.BehindNat ? new CliCell(node.Ip + " [NAT]", "grey") : new CliCell(node.Ip);
            rows.Add(NodeRow(node, showVersion, priority, [displayId, node.Name, address, new(status, status == "нет связи" ? "red" :
                status is "update" or "нет замера" ? "yellow" : "green"), RelayCell(node)]));
        }
        return rows;
    }

    static List<CliCell[]> TapNodeRows(Store db, Node source, IEnumerable<(Node Node, string DisplayId, string? Priority)> tree, bool showVersion)
    {
        var config = db.TapConfig();
        var pool = config?.Enabled == true ? db.TapPool() : null;
        var epoch = TapControl.Epoch(config, pool);
        var statuses = epoch is null ? new Dictionary<string, TapStatus>() :
            db.TapStatuses().Where(status => status.Epoch == epoch).ToDictionary(status => status.Node);
        var sourceStatus = statuses.GetValueOrDefault(source.Id);
        var now = Now;
        var rows = new List<CliCell[]>();
        foreach (var (node, displayId, priority) in tree)
        {
            if (pool?.Octets.TryGetValue(node.Id, out var octet) != true)
            {
                rows.Add(NodeRow(node, showVersion, priority, [displayId, node.Name, "—", "—", "—", RelayCell(node)]));
                continue;
            }
            var ip = TapControl.Address(config!.Subnet, octet).ToString();
            var status = statuses.GetValueOrDefault(node.Id);
            var mac = status?.Address == ip && TapControl.Hex(status.Mac, 12) ? status.Mac! : "—";
            var ping = sourceStatus?.Pings?.FirstOrDefault(p => p.Node == node.Id && now - p.Updated is >= 0 and < 30_000);
            var rtt = node.Id == source.Id && mac != "—" && now - status!.Updated is >= 0 and < 30_000 ? new CliCell("0 ms", "green")
                : ping is not null ? new CliCell($"{ping.Ms} ms", "green") : new CliCell("нет замера", "yellow");
            rows.Add(NodeRow(node, showVersion, priority, [displayId, node.Name, mac, ip, rtt, RelayCell(node)]));
        }
        return rows;
    }

    static CliCell[] NodeRow(Node node, bool showVersion, string? priority, CliCell[] cells)
    {
        if (priority is not null) cells = [priority, .. cells];
        return showVersion ? [.. cells, NodeVersionLookup.Known(node.SoftwareVersion) ? node.SoftwareVersion! : "—"] : cells;
    }

    static CliCell RelayCell(Node node) => node.RelayEnabled ? new("да", "green") : new("резерв", "yellow");

    static void PrintRoutes(Store db, string? destination)
    {
        Active(db);
        var policy=new RelayPolicy(db.Nodes());
        var nodes = destination is null ? db.Nodes().Where(n => !n.Removed && n.Id != db.Get("self"))
            : new[] { db.Resolve(destination) ?? throw new Exception("Узел не найден.") };
        var rows = new List<CliCell[]>();
        foreach (var node in nodes)
        {
            var routes = db.Routes(node.Id).OrderByDescending(r => r.Primary).ThenBy(r => r.Ms).ToArray();
            if (routes.Length == 0) rows.Add([node.Name,node.Id,CliOutput.Status("поиск"),"—","—"]);
            foreach (var route in routes)
            {
                var status=CliOutput.Status(App.Now-route.Updated >= RouteCache.FreshFor ? "устарел" : route.Primary ? "основной" : "резервный");
                if(policy.ReserveCount(route.Path)>0)status=new(status.Value+" · резервный транзит","yellow");
                rows.Add([node.Name,node.Id,status,$"{route.Ms:0.0} ms",
                    string.Join(" → ",route.Path.Select(id=>db.Resolve(id)?.Name??id))]);
            }
        }
        CliOutput.Table(["Узел","ID","Статус","Пинг","Маршрут"],rows);
    }

    static async Task SetMaintenance(Store db, X509Certificate2 cert, bool updating)
    {
        Active(db);
        await CoordinatorNodeOperations.Request(cert, Certificate.Id(cert), NodeManagement.MaintenanceOperation,
            JsonSerializer.SerializeToElement(updating, Json));
        Console.WriteLine($"Локальный статус {(updating ? "update" : "рабочий")} сохранён.");
    }

    static string ReadPassword()
    {
        if (Console.IsInputRedirected) throw new Exception("Для задания пароля нужен интерактивный терминал.");
        Console.Write("Пароль веб интерфейса: ");
        var password = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (password.Length > 0) password.Length--; continue; }
            if (!char.IsControl(key.KeyChar) && password.Length < 1024) password.Append(key.KeyChar);
        }
        Console.WriteLine();
        if (password.Length == 0) throw new Exception("Пароль не может быть пустым.");
        return password.ToString();
    }

    internal static async Task<string> Broadcast(Store db, X509Certificate2 cert, VpnServer[]? vpnServers = null,
        VpnDeviceReplica[]? vpnDevices = null)
    {
        var self = db.Self()!;
        var state = CoordinatorState.Load(db);
        var legacy = state is null;
        var message = new Message("sync", self.Id, Nodes: db.Nodes().ToArray(),
            Rules: legacy ? db.Rules().ToArray() : null, Pings: db.Pings().ToArray(), Web: legacy ? db.Web() : null,
            Cesium: legacy ? db.Cesium() : null, Ftp: legacy ? db.Ftp() : null,
            Tap: db.TapConfig(), TapAddresses: db.TapPool(), VpnServers: legacy ? vpnServers : null, VpnDevices: vpnDevices,
            ProxyGroups: legacy ? db.ProxyGroupSnapshot() : null,
            NodePlacements: db.NodePlacements(), Coordinator: state, CoordinatorTapMap: CoordinatorTap.Published(db),
            CoordinatorRevocations: CoordinatorRevocations.Published(db), CoordinatorPartitionRelay: CoordinatorPartitionEdits.Active(db),
            CoordinatorPartitionRank: CoordinatorPartitionRankState.Active(db), CoordinatorTickets: CoordinatorTickets.Published(db),
            CoordinatorPartitionSettings: CoordinatorPartitionSettings.Active(db));
        if (state is null) message = UpdateRollout.Advertise(message, db.Update());
        var peers = db.Nodes().Where(x => !x.Removed && x.Id != self.Id).ToArray();
        var routing = new RouteTransport(db, cert);
        var results = await Task.WhenAll(peers.Select(async node =>
        {
            try
            {
                using var peer = await routing.Connect(node.Id);
                var task = await RouteTransport.SendTask(peer, message);
                return (await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(8))).Type == "sync";
            }
            catch { return false; }
        }));
        return $"{results.Count(x => x)}/{peers.Length}";
    }

    static void AddRule(Store db, string[] args)
    {
        Active(db);
        var m = new Dictionary<string, string>();
        for (var i = 0; i < args.Length; i += 2)
        {
            if (i + 1 == args.Length || !args[i].StartsWith("--")) throw new Exception("Неверные параметры.");
            m[args[i]] = args[i + 1];
        }
        if (!m.TryGetValue("--listen", out var input) || !m.TryGetValue("--to", out var output)) throw new Exception("Укажите --listen и --to.");
        var (inputHost, inputPort) = ParseEndpoint(input);
        var (outputHost, outputPort) = ParseEndpoint(output);
        if (FtpControl.Reserved(db,inputPort) || inputPort == 442 || inputPort == WebPanel.Port && db.Web()?.Enabled == true)
            throw new Exception("Этот порт зарезервирован службой PNT.");
        var ingress = db.Resolve(inputHost) ?? throw new Exception("Узел входа не найден.");
        if (db.Rules().Any(x => !x.Removed && x.In == ingress.Id && x.InPort == inputPort)) throw new Exception("Этот входной порт уже используется другим правилом.");
        var via = m.GetValueOrDefault("--via");
        if (via != null) via = (db.Resolve(via) ?? throw new Exception("Узел выхода не найден.")).Id;
        var target = db.Resolve(outputHost);
        if (target == null && (via == null || !IPAddress.TryParse(outputHost, out _))) throw new Exception("Для внешнего IP требуется --via <узел>.");
        if (m.GetValueOrDefault("--proto", "tcp") != "tcp") throw new Exception("Пока поддерживается только TCP.");
        var r = new Rule(Guid.NewGuid().ToString("N")[..12], ingress.Id, inputPort, via, target?.Id ?? outputHost, outputPort, Now);
        db.Put(r); Console.WriteLine("Правило: " + r.Id);
    }

    static (string, int) ParseEndpoint(string s)
    {
        var p = s.LastIndexOf(':');
        if (p < 1 || !int.TryParse(s[(p + 1)..], out var port) || port is < 1 or > 65535) throw new Exception("Адрес должен иметь вид узел:порт или IPv4:порт.");
        return (s[..p], port);
    }

    static async Task Accept(Store db, X509Certificate2 cert, string encoded)
    {
        if (db.Get("cluster") != null) throw new Exception("Узел уже состоит в кластере.");
        Token token;
        try { token = JsonSerializer.Deserialize<Token>(Convert.FromBase64String(encoded), Json)!; }
        catch { throw new Exception("Неверный ключ приглашения."); }
        using var peer = await Peer.ConnectRaw(token.Host, token.Cert, cert);
        await Peer.Send(peer.Stream, new Message("join", Certificate.Id(cert), Environment.MachineName, OwnIp, Certificate.Fingerprint(cert), token.Secret, token.Id,Platform:Platform));
        var reply = await Peer.Read(peer.Stream) ?? throw new Exception("Нет ответа на приглашение.");
        if (reply.Type != "welcome") throw new Exception(reply.Error ?? "Приглашение отклонено.");
        if (reply.KeyHash == null || reply.KeyHash.Length != 64) throw new Exception("Ответ не содержит ключ кластера.");
        db.Set("cluster", token.Cluster); db.Set("self", Certificate.Id(cert)); db.Set("key_hash", reply.KeyHash);
        foreach (var n in reply.Nodes ?? []) db.Put(n);
        db.Put(new Node(Certificate.Id(cert), Environment.MachineName, OwnIp, Certificate.Fingerprint(cert), Now,Platform:Platform));
        foreach (var r in reply.Rules ?? []) db.Put(r);
        if (UpdateRollout.From(reply) is { } update) db.PutUpdate(update);
        if (reply.Web is not null) db.PutWeb(reply.Web);
        if(reply.Ftp is not null)db.PutFtp(reply.Ftp);
        db.MergeTap(reply);
        db.MergeProxyGroups(reply.ProxyGroups);
        if (reply.Cesium is not null) db.PutCesium(reply.Cesium);
        Console.WriteLine("Присоединён к кластеру. ID: " + Certificate.Id(cert));
    }

}
