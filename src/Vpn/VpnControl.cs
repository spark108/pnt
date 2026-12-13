using System.Buffers.Binary;
using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Cli;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Platform;
using Pnt.Tap;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Vpn;

record VpnServer(string Id,string Name,long Version,bool Removed=false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] VpnSplitPolicy? SplitPolicy = null);

record VpnClient(string Id,string Name,string Cert,string[] Servers,long Version,bool Removed=false,string? ProtectedIdentity=null,string? DeviceAuthority=null);

record VpnProfile(int Format,string Cluster,string ClientId,string Identity,Node[] Entrypoints,VpnServer[] Servers,string Issuer,string Signature);

record VpnOperation(string Action,string? Client=null,string? Fingerprint=null,bool KeepAlive=false,string? DeviceKey=null,string? DeviceEpoch=null,bool SupportsSplit=false);

record VpnRuntimeChange(string Action, string? Client = null, string? Epoch = null);

record VpnInstallSelection(string Selection);

sealed class VpnAuditUpdateException(string? message) : IOException(message ?? CoordinatorRolloutRuntime.UpdatingVpn)
{
    internal const string Kind = "audit-update";
    internal static void Check(Message? reply)
    {
        if (reply?.Name == Kind) throw new VpnAuditUpdateException(reply.Error);
    }
}

record VpnConfiguration(string Config,string Host,int Port,string LocalHost,int LocalPort,VpnSplitPolicy? SplitPolicy=null);

record VpnStatistics(long Handshake,long Received,long Sent,bool Exists,bool? Connected=null,string? Mode=null,string? Address=null,string[]? Route=null);

static class VpnControl
{
    internal const string RuntimeOperation = "vpn-runtime";
    internal const string InstallOperation = "vpn-install";

    internal static bool StartsTunnel(string? action) => action is "ensure" or "udp";

    static bool ChangesProvider(string? action) => action is "start" or "stop" or "restart" or "reset-device" or "unbind-device" or "reconcile";

    static bool RuntimeRestricted(Store db, CoordinatorRolloutRuntime? rollout = null) =>
        rollout?.ReadOnly == true || CoordinatorRolloutRuntime.LocalVpnRestricted(db);

    internal static void DemandRuntimeAvailable(Store db)
    {
        if (RuntimeRestricted(db)) throw new VpnAuditUpdateException(null);
    }

    internal static async Task WaitForRuntimeChanges(Store db, CancellationToken token)
    {
        using var lease = await AcquireRuntimeLock(db, token);
    }

    static async Task<T> RunRuntimeChange<T>(Store db, CoordinatorRolloutRuntime? rollout, CancellationToken token, Func<Task<T>> change)
    {
        if (RuntimeRestricted(db, rollout)) throw new VpnAuditUpdateException(null);
        using var lease = await AcquireRuntimeLock(db, token);
        if (RuntimeRestricted(db, rollout)) throw new VpnAuditUpdateException(null);
        return await change();
    }

    static async Task<FileStream> AcquireRuntimeLock(Store db, CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            try { return new FileStream(db.VpnRuntimeLockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException error) when ((error.HResult & 0xffff) is 11 or 32 or 33)
            { await Task.Delay(TimeSpan.FromMilliseconds(100), token); }
        }
    }

    internal static async Task<JsonElement?> ApplyCoordinatedInstall(Store db, JsonElement? payload, CancellationToken token,
        CoordinatorRolloutRuntime? rollout = null)
    {
        if (payload?.Deserialize<VpnInstallSelection>(App.Json) is not { Selection: { } selection } || !VpnServerInstaller.ValidSelection(selection))
            throw new ArgumentException("Неверный ID конфигурации AmneziaWG.");
        return await RunRuntimeChange<JsonElement?>(db, rollout, token, async () =>
        {
            var exit = await VpnServerInstaller.Setup(selection, token);
            if (exit != 0) throw new IOException($"Установка AmneziaWG завершилась с кодом {exit}. Подробности в журнале службы PNT.");
            await VpnAdapter.Run("probe", null, [], token);
            return null;
        });
    }

    internal static async Task<JsonElement?> ApplyCoordinatedRuntime(Store db, X509Certificate2 cert, JsonElement? payload,
        CancellationToken token, CoordinatorRolloutRuntime? rollout = null)
    {
        if (payload?.Deserialize<VpnRuntimeChange>(App.Json) is not { } change || !ValidChange(change))
            throw new ArgumentException("Некорректное поручение PNT для VPN.");
        if (change.Action == "unbind-device")
        {
            var reset = await RunRuntimeChange(db, rollout, token, () =>
            {
                var client = FindActiveClient(db, change.Client!);
                if (client.DeviceAuthority is { } owner && owner != Certificate.Id(cert))
                    throw new UnauthorizedAccessException("Привязку сбрасывает узел, указанный в профиле VPN.");
                return Task.FromResult(VpnDevices.Access(db, client, null, "unbind-device"));
            });
            var replica = db.VpnDeviceSnapshot().SingleOrDefault(value => value.Client == change.Client && value.Epoch == reset.Epoch && value.Key is null);
            if (replica is not null) await App.Broadcast(db, cert, vpnDevices: [replica]);
            return JsonSerializer.SerializeToElement(reset, App.Json);
        }

        await RunRuntimeChange(db, rollout, token, () => ChangeProvider(db, change, token));
        return null;
    }

    static bool ValidChange(VpnRuntimeChange change) => change.Action switch
    {
        "start" or "stop" or "restart" or "reconcile" => change.Client is null && change.Epoch is null,
        "unbind-device" => Key(change.Client) && change.Epoch is null,
        "reset-device" => Key(change.Client) && Guid.TryParseExact(change.Epoch, "N", out _),
        _ => false
    };

    static VpnClient FindActiveClient(Store db, string id) => db.VpnClients().SingleOrDefault(client => client.Id == id && !client.Removed) ??
        throw new UnauthorizedAccessException("Клиент не разрешён.");

    static async Task<string> ChangeProvider(Store db, VpnRuntimeChange change, CancellationToken token)
    {
        if (change.Action == "reset-device")
        {
            var client = FindActiveClient(db, change.Client!);
            await VpnDevices.ResetServer(db, client, change.Epoch, token);
            return "{}";
        }
        return change.Action == "reconcile"
            ? await VpnAdapter.Run("reconcile", null, AllowedIds(db), token)
            : await VpnServerInstaller.Control(change.Action, token);
    }

    static bool Key(string? value)=>value is {Length:16}&&value.All(Uri.IsHexDigit);
    public static bool Valid(VpnServer value)=>Key(value.Id)&&value.Name.Length is >0 and <=64&&value.Version>0&&VpnSplit.Valid(value.SplitPolicy);
    public static bool Valid(VpnClient value)=>Key(value.Id)&&value.Name.Length is >0 and <=64&&value.Cert.Length==64&&value.Cert.All(Uri.IsHexDigit)&&value.Servers.Length<=1024&&value.Servers.All(Key)&&value.Version>0&&(value.ProtectedIdentity is null||value.ProtectedIdentity.Length is >0 and <=32768)&&(value.DeviceAuthority is null||Key(value.DeviceAuthority));
    public static VpnClient FindClient(Store db,string name)
    {
        var clients=db.VpnClients();var exact=clients.FirstOrDefault(c=>c.Id==name);if(exact!=null)return exact;
        var matches=clients.Where(c=>c.Name.Equals(name,StringComparison.OrdinalIgnoreCase)).ToArray();
        var active=matches.Where(c=>!c.Removed).ToArray();
        return active.Length==1?active[0]:matches.Length==1?matches[0]:throw new ArgumentException("VPN-клиент не найден или имя неоднозначно; укажите ID.");
    }
    static Node FindNode(Store db,string name)=>db.Resolve(name)??throw new ArgumentException("Узел не найден.");
    static VpnServer FindServer(Store db,string name)
    {
        var node=FindNode(db,name);return db.VpnServers().FirstOrDefault(s=>s.Id==node.Id&&!s.Removed)??throw new ArgumentException("На узле не разрешено использование VPN.");
    }
    static VpnServer FindSplitServer(Store db, string name)
    {
        if (db.Resolve(name) is not null) return FindServer(db, name);
        var matches = db.VpnServers().Where(s => !s.Removed && s.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && db.Resolve(s.Id) is not null).ToArray();
        return matches is [var match] ? match : throw new ArgumentException("VPN-сервер не найден или имя неоднозначно; укажите ID.");
    }
    public static bool Permitted(Store db,VpnClient client,string server)=>!client.Removed&&client.Servers.Contains(server)&&db.VpnServers().Any(s=>s.Id==server&&!s.Removed)&&db.Resolve(server)!=null&&db.Get("left")!="1"&&db.Self()?.Removed==false;

    static VpnServer[] CatalogExits(Store db, VpnClient client)
    {
        var allowed = client.Servers.ToHashSet(StringComparer.Ordinal);
        return db.VpnServers().Where(server => !server.Removed && allowed.Contains(server.Id) &&
            db.Resolve(server.Id)?.Id == server.Id).ToArray();
    }
    public static async Task Command(Store db,X509Certificate2 cert,string[] args)
    {
        if(db.Self() is null||db.Get("left")=="1")throw new Exception("Сначала присоединитесь к кластеру.");
        switch(args)
        {
            case ["server", var serverName, "split", var splitAction, .. var splitArguments]:
                await VpnSplit.Command(db, cert, FindSplitServer(db, serverName), splitAction, splitArguments); break;
            case ["status",var targetName]:
                await ServerStatus(db,cert,FindNode(db,targetName));break;
            case ["server","status",var targetName]:
                await ServerStatus(db,cert,FindNode(db,targetName));break;
            case [var action,..var targetNames] when action is "start" or "stop" or "restart" && targetNames.Length<=1:
                DemandRuntimeAvailable(db);
                var controlled=targetNames.Length==0?db.Self()!:FindNode(db,targetNames[0]);
                if(controlled.Platform=="windows")throw new PlatformNotSupportedException("Сервер AmneziaWG поддерживается на Debian Linux.");
                await ChangeRuntime(db,cert,controlled.Id,new(action));
                Console.WriteLine("AmneziaWG на "+controlled.Name+": "+(action=="stop"?"остановлен":action=="restart"?"перезапущен":"запущен"));break;
            case ["server","install",var nodeName]:
                DemandRuntimeAvailable(db);
                var registeredNode=FindNode(db,nodeName);
                if(registeredNode.Platform=="windows")throw new PlatformNotSupportedException("Сервер AmneziaWG устанавливается на Debian Linux.");
                var old=db.VpnServers().FirstOrDefault(s=>s.Id==registeredNode.Id);
                var displayName=old?.Name??registeredNode.Name[..Math.Min(64,registeredNode.Name.Length)];
                var inventory=JsonSerializer.Deserialize<VpnServerConfiguration[]>(await Query(db,cert,registeredNode.Id,new("inventory")),App.Json)??[];
                var selection=VpnServerInstaller.Choose(inventory,Console.In,Console.Out);
                DemandRuntimeAvailable(db);
                var install = JsonSerializer.SerializeToElement(new VpnInstallSelection(selection), App.Json);
                if (CoordinatorState.Load(db) is null && registeredNode.Id == Certificate.Id(cert))
                {
                    LocalAccess.DemandAdministrator();
                    await ApplyCoordinatedInstall(db, install, CancellationToken.None);
                }
                else await CoordinatorNodeOperations.Request(cert, registeredNode.Id, InstallOperation, install, TimeSpan.FromMinutes(34));
                db.PutVpn(new VpnServer(registeredNode.Id,displayName.Trim(),Math.Max(App.Now,(old?.Version??0)+1)));
                Console.WriteLine("VPN-сервер разрешён: "+displayName);break;
            case ["server","rename",var node,var value]:
                var renamedServer=FindServer(db,node);
                var newName=value.Trim();
                if(newName.Length is <1 or >64||newName.Any(char.IsControl))throw new ArgumentException("Отображаемое имя: от 1 до 64 символов, без управляющих символов.");
                db.PutVpn(renamedServer with{Name=newName,Version=Math.Max(App.Now,renamedServer.Version+1)});
                Console.WriteLine("Имя VPN-сервера изменено: "+newName);break;
            case ["server","remove",var name]:
                var server=FindServer(db,name);db.PutVpn(server with{Removed=true,Version=Math.Max(App.Now,server.Version+1)});
                await ReconcileRemote(db,cert,server.Id);Console.WriteLine("Сервер удалён из каталога VPN.");break;
            case ["server","list"]:
                CliOutput.Table(["ID","Узел","Название"],db.VpnServers().Where(s=>!s.Removed)
                    .Select(s=>new CliCell[]{s.Id,db.Resolve(s.Id)?.Name??"—",s.Name}));break;
            case ["client","create",var name,"--servers",var servers,"--out",var output]:
                if(string.IsNullOrWhiteSpace(name)||name.Length>64||name.Any(char.IsControl))throw new ArgumentException("Имя клиента: от 1 до 64 символов.");
                if(db.VpnClients().Any(c=>!c.Removed&&c.Name.Equals(name,StringComparison.OrdinalIgnoreCase)))throw new ArgumentException("Имя клиента уже занято.");
                var allowed=servers.Split(',',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries).Select(n=>FindServer(db,n).Id).Distinct().ToArray();
                if(allowed.Length==0)throw new ArgumentException("Укажите хотя бы один VPN-сервер.");
                using(var key=ECDsa.Create(ECCurve.NamedCurves.nistP256))
                {
                    var req=new CertificateRequest("CN=pnt-vpn-client",key,HashAlgorithmName.SHA256);
                    using var identity=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddYears(5));
                    var createdClient=new VpnClient(Certificate.Id(identity),name.Trim(),Certificate.Fingerprint(identity),allowed,App.Now,DeviceAuthority:db.Get("self"));
                    createdClient=createdClient with{ProtectedIdentity=VpnProfiles.Protect(db,createdClient,identity.Export(X509ContentType.Pkcs12))};
                    var profile=VpnProfiles.Export(db,cert,createdClient);
                    await VpnProfiles.Write(output,profile);
                    db.PutVpn(createdClient);Console.WriteLine($"Клиент создан: {createdClient.Id}. Профиль: {output}");
                }
                break;
            case ["client","get",var name]:
                Console.WriteLine(VpnProfiles.Serialize(VpnProfiles.Export(db,cert,FindClient(db,name))));break;
            case ["client","get",var name,"--out",var output]:
                await VpnProfiles.Write(output,VpnProfiles.Export(db,cert,FindClient(db,name)));
                Console.WriteLine("Профиль сохранён: "+output);break;
            case ["client","unbind",var name]:
                DemandRuntimeAvailable(db);
                await VpnDevices.Unbind(db,cert,FindClient(db,name));break;
            case ["client","list"]:
                await ListClients(db,cert);break;
            case ["client","notif","send",var recipient,var message]:
                var receivingClient = FindClient(db, recipient);
                if (receivingClient.Removed) throw new ArgumentException("Клиент отозван.");
                var notice = new VpnNotification(Guid.NewGuid().ToString("N"), receivingClient.Id, message.Trim(), App.Now);
                if (!notice.Valid()) throw new ArgumentException($"Укажите текст уведомления длиной до {VpnNotification.MaxTextLength} символов.");
                db.PutVpnNotification(notice);
                Console.WriteLine($"Уведомление отправлено клиенту {receivingClient.Id}.");
                break;
            case ["client","notif","list"]:
                var recipients = db.VpnClients().ToDictionary(client => client.Id, client => client.Name);
                CliOutput.Table(["Дата", "Получатель", "Уведомление"], db.VpnNotifications().Select(row => row.Value)
                    .OrderByDescending(value => value.Created).ThenBy(value => value.Id)
                    .Select(value => new CliCell[] { DateTimeOffset.FromUnixTimeMilliseconds(value.Created).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                        recipients.TryGetValue(value.Client, out var recipientName) ? $"{recipientName} ({value.Client})" : value.Client, value.Text }));
                break;
            case ["client","rename",var name,var requestedClientName]:
                var renamedClient=FindClient(db,name);
                if(renamedClient.Removed)throw new ArgumentException("Клиент отозван.");
                var clientName=requestedClientName.Trim();
                if(clientName.Length is <1 or >64||clientName.Any(char.IsControl))throw new ArgumentException("Имя клиента: от 1 до 64 символов, без управляющих символов.");
                if(db.VpnClients().Any(c=>!c.Removed&&c.Id!=renamedClient.Id&&c.Name.Equals(clientName,StringComparison.OrdinalIgnoreCase)))throw new ArgumentException("Имя клиента уже занято.");
                db.PutVpn(renamedClient with{Name=clientName,Version=Math.Max(App.Now,renamedClient.Version+1)});
                Console.WriteLine("Имя клиента изменено: "+clientName);break;
            case ["client","show",var name]:Console.WriteLine(JsonSerializer.Serialize(FindClient(db,name),App.Json));break;
            case ["client",var action,var name,var node] when action is "allow" or "deny":
                var client=FindClient(db,name);if(client.Removed)throw new ArgumentException("Клиент отозван.");
                var target=action=="allow"?FindServer(db,node).Id:FindNode(db,node).Id;
                db.PutVpn(client with{Servers=action=="allow"?client.Servers.Append(target).Distinct().ToArray():client.Servers.Where(s=>s!=target).ToArray(),Version=Math.Max(App.Now,client.Version+1)});
                if(action=="deny")await ReconcileRemote(db,cert,target);
                Console.WriteLine("Права клиента обновлены.");break;
            case ["client","revoke",var name]:
                var revoked=FindClient(db,name);db.PutVpn(revoked with{Removed=true,Version=Math.Max(App.Now,revoked.Version+1)});
                foreach(var id in revoked.Servers)await ReconcileRemote(db,cert,id);
                Console.WriteLine("Клиент отозван.");break;
            case ["client","handshake",var name,..var targets] when targets.Length<=1:
                var requested=FindClient(db,name);
                var ids=targets.Length==1?new[]{FindNode(db,targets[0]).Id}:requested.Servers;
                var handshakeRows=new List<CliCell[]>();
                foreach(var id in ids)
                {
                    var serverName=db.VpnServers().FirstOrDefault(s=>s.Id==id)?.Name??id;
                    try
                    {
                        var result=await Query(db,cert,id,new("stats",requested.Id,requested.Cert));var stats=JsonSerializer.Deserialize<VpnStatistics>(result,App.Json)!;
                        handshakeRows.Add([serverName,new(!stats.Exists?"профиль не создан":stats.Handshake==0?"рукопожатий не было":DateTimeOffset.FromUnixTimeSeconds(stats.Handshake).ToString("u"),stats.Connected==true?"green":"grey"),$"{stats.Received} Б",$"{stats.Sent} Б"]);
                    }
                    catch(Exception e){handshakeRows.Add([serverName,new("недоступен: "+e.Message,"red"),"—","—"]);}
                }
                CliOutput.Table(["Сервер","Рукопожатие (UTC)","Принято","Отправлено"],handshakeRows);
                break;
            default:throw new ArgumentException("Неверная команда. pnt vpn status|start|stop|restart; pnt vpn server install|rename|list|status|remove; pnt vpn client create|get|unbind|list|show|rename|on|off|revoke|handshake");
        }
    }
    static async Task ServerStatus(Store db,X509Certificate2 cert,Node target)
    {
        if(target.Platform=="windows")throw new PlatformNotSupportedException("Сервер AmneziaWG поддерживается на Debian Linux.");
        var configs=JsonSerializer.Deserialize<VpnServerConfiguration[]>(await Query(db,cert,target.Id,new("inventory")),App.Json)??[];
        Dictionary<string,VpnStatistics>? clients=null;string? error=null;
        if(configs.Any(c=>c.Supported&&c.Active))
        {
            try{clients=JsonSerializer.Deserialize<Dictionary<string,VpnStatistics>>(await Query(db,cert,target.Id,new("clients")),App.Json);}
            catch(Exception e){error=e.Message;}
        }
        PrintServerStatus(db,target,configs,clients,error);
        try
        {
            var usage=JsonSerializer.Deserialize<VpnUsageReport>(await Query(db,cert,target.Id,new("usage")),App.Json)??throw new IOException("Нет статистики подключений.");
            VpnUsage.Print(db,usage,App.Now);
        }
        catch(Exception e){Console.WriteLine("История подключений недоступна: "+e.Message);}
    }
    internal static void PrintServerStatus(Store db,Node target,VpnServerConfiguration[] configs,Dictionary<string,VpnStatistics>? clients,string? error)
    {
        var registered=db.VpnServers().FirstOrDefault(s=>s.Id==target.Id&&!s.Removed);
        CliOutput.Table(["Параметр","Значение"],[
            ["Узел",target.Name+" ("+target.Id+")"],["IP",target.Ip],
            ["VPN-каталог",new(registered is null?"не разрешён":registered.Name,registered is null?"yellow":"green")],
            ["Клиентов с доступом",db.VpnClients().Count(c=>!c.Removed&&c.Servers.Contains(target.Id)).ToString()]]);
        if(configs.Length==0){Console.WriteLine("Конфигурации AmneziaWG не найдены.");return;}
        CliOutput.Table(["Интерфейс","Тип","Конфигурация / контейнер","Адрес","UDP","Состояние","Выбран PNT"],configs.Select(c=>new CliCell[]{
            c.Interface,c.Kind,c.Container??c.Config,c.Address,c.Port.ToString(),
            new(!c.Supported?"недоступен: "+c.Reason:c.Active?"запущен":"остановлен",!c.Supported?"red":c.Active?"green":"yellow"),c.Selected?"да":"—"}));
        if(clients is not null)
            CliOutput.Table(["Профилей","Подключено","Прямое","Транспорт"],[[clients.Count.ToString(),clients.Values.Count(c=>c.Connected==true).ToString(),
                clients.Values.Count(c=>c.Connected==true&&c.Mode=="direct").ToString(),clients.Values.Count(c=>c.Connected==true&&c.Mode=="relay").ToString()]]);
        else Console.WriteLine(error is not null?"Статистика клиентов недоступна: "+error:"Статистика клиентов недоступна: нет активной конфигурации.");
    }
    static async Task ListClients(Store db,X509Certificate2 cert)
    {
        var clients=db.VpnClients();
        var servers=clients.Where(c=>!c.Removed).SelectMany(c=>c.Servers).Distinct()
            .Where(id=>db.VpnServers().Any(s=>s.Id==id&&!s.Removed)&&db.Resolve(id)!=null).ToArray();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var gate=new SemaphoreSlim(8);
        var reports=await Task.WhenAll(servers.Select(async id=>
        {
            Dictionary<string,VpnStatistics>? stats=null;
            try
            {
                await gate.WaitAsync(timeout.Token);
                try { stats=JsonSerializer.Deserialize<Dictionary<string,VpnStatistics>>(await Query(db,cert,id,new("clients"),timeout.Token),App.Json); }
                finally { gate.Release(); }
            }
            catch { }
            return (Id:id,Stats:stats);
        }));
        var rows=new List<CliCell[]>();
        foreach(var client in clients)
        {
            var state=client.Removed?(Status:"отключён",Mode:"—"):VpnConnections.Summary(reports.Where(r=>client.Servers.Contains(r.Id))
                .Select(r=>r.Stats is null?null:r.Stats.GetValueOrDefault(client.Id)??new VpnStatistics(0,0,0,false,false)));
            var active=client.Removed?[]:reports.Where(r=>client.Servers.Contains(r.Id)&&r.Stats?.GetValueOrDefault(client.Id)?.Connected==true)
                .Select(r=>(r.Id,Stats:r.Stats![client.Id])).ToArray();
            if(active.Length==0)
                rows.Add([client.Id,client.Name,CliOutput.Status(client.Removed?"отозван":"активен"),client.Servers.Length.ToString(),CliOutput.Status(state.Status),CliOutput.Mode(state.Mode),"—","—","—","—"]);
            foreach(var connection in active)
            {
                var stats=connection.Stats;
                var route=stats.Mode=="direct"?"клиент → "+(db.Resolve(connection.Id)?.Name??connection.Id)
                    :stats.Route is {Length:>0}?string.Join(" → ",stats.Route.Select(id=>db.Resolve(id)?.Name??id)):"неизвестен";
                rows.Add([client.Id,client.Name,CliOutput.Status("активен"),client.Servers.Length.ToString(),CliOutput.Status("подключён"),CliOutput.Mode(stats.Mode=="relay"?"транспорт":"прямое"),
                    connection.Id,db.VpnServers().FirstOrDefault(s=>s.Id==connection.Id)?.Name??db.Resolve(connection.Id)?.Name??connection.Id,stats.Address??"—",new(route,stats.Mode=="relay"?"cyan":"green")]);
            }
        }
        CliOutput.Table(["ID","Имя","Доступ","Серверов","Состояние","Подключение","ID узла","Название узла","Внутренний IP","Маршрут"],rows);
    }
    static async Task ReconcileRemote(Store db,X509Certificate2 cert,string id)
    {
        try{await ChangeRuntime(db,cert,id,new("reconcile"));}
        catch(Exception e){Console.WriteLine("Отзыв на "+id+" ожидает выполнения: "+e.Message);}
    }

    internal static async Task<JsonElement?> ChangeRuntime(Store db, X509Certificate2 cert, string target, VpnRuntimeChange change)
    {
        if (!ValidChange(change)) throw new ArgumentException("Некорректное поручение PNT для VPN.");
        var payload = JsonSerializer.SerializeToElement(change, App.Json);
        if (CoordinatorState.Load(db) is not null)
            return await CoordinatorNodeOperations.Request(cert, target, RuntimeOperation, payload, TimeSpan.FromMinutes(5));
        if (target != Certificate.Id(cert))
            throw new IOException("Изменение VPN на другом узле требует действующего координатора PNT.");
        LocalAccess.DemandAdministrator();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        return await ApplyCoordinatedRuntime(db, cert, payload, timeout.Token);
    }
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static void ProtectExport(string path)
    {
        using var identity=System.Security.Principal.WindowsIdentity.GetCurrent();
        var acl=new System.Security.AccessControl.FileSecurity();acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{identity.User!,new System.Security.Principal.SecurityIdentifier("S-1-5-18")})
            acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(sid,System.Security.AccessControl.FileSystemRights.FullControl,System.Security.AccessControl.AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(acl);
    }
    public static async Task<string> Query(Store db,X509Certificate2 cert,string target,VpnOperation operation,CancellationToken token=default)
    {
        if (ChangesProvider(operation.Action)) throw new UnauthorizedAccessException("Изменение VPN выполняется по поручению координатора PNT.");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(45));
        using var peer=await new RouteTransport(db,cert).Connect(target,cancellation:timeout.Token);
        var task=await RouteTransport.SendTask(peer,new Message("vpn-admin",Certificate.Id(cert),Target:target,VpnPayload:JsonSerializer.Serialize(operation,App.Json),VpnServers:db.VpnServers().ToArray(),VpnClients:db.VpnClients().ToArray(),VpnDevices:db.VpnDeviceSnapshot())).WaitAsync(timeout.Token);
        var reply=await RouteTransport.ReadResult(peer,task.RequestId,TimeSpan.FromSeconds(40),timeout.Token);
        VpnAuditUpdateException.Check(reply);
        if(reply.Type!="vpn-result"){if(reply.Name=="vpn-device-denied")throw new UnauthorizedAccessException(reply.Error);throw new IOException(reply.Error??"VPN-сервис не ответил.");}
        return reply.VpnPayload??"{}";
    }
    public static void Merge(Store db,Message request) => db.MergeVpnState(request);
    public static async Task Execute(Store db,X509Certificate2 cert,Stream stream,Message request,CancellationToken token,
        TapService? tap=null, CoordinatorRolloutRuntime? rollout=null)
    {
        var tunnelOpened = false;
        try
        {
            var operation=JsonSerializer.Deserialize<VpnOperation>(request.VpnPayload??"{}",App.Json)??throw new ArgumentException("Нет операции.");
            var admission = StartsTunnel(operation.Action);
            var mutation = ChangesProvider(operation.Action);
            var restricted = RuntimeRestricted(db, rollout);
            using var transport = admission && rollout is not null ? CancellationTokenSource.CreateLinkedTokenSource(token, rollout.VpnToken) : null;
            if ((admission || mutation) && restricted || transport?.IsCancellationRequested == true && !token.IsCancellationRequested)
                throw new VpnAuditUpdateException(null);
            if (mutation) throw new UnauthorizedAccessException("Изменение VPN выполняется по поручению координатора PNT.");
            if (!restricted && !admission) Merge(db,request);
            var activeToken = transport?.Token ?? token;
            if(operation.Action=="udp")
            {
                var config=await RunRuntimeChange(db, rollout, activeToken, () =>
                {
                    Merge(db, request);
                    return Prepare(db, operation, activeToken);
                });
                using var path = request.Command == "tap-vpn-v1" ? tap?.RegisterVpn(request.Id, request.RequestId) : null;
                try
                {
                    if (RuntimeRestricted(db, rollout)) throw new VpnAuditUpdateException(null);
                    await Peer.Send(stream,new Message("vpn-result",Name:operation.KeepAlive?"vpn-keepalive-v1":null,VpnPayload:"{}",RequestId:request.RequestId,
                        Command:path is null ? null : "tap-vpn-v1"));
                    tunnelOpened = true;
                    using var relay=new VpnConnections.Relay(Certificate.Id(cert),operation.Client!,(request.Hops??[]).Append(Certificate.Id(cert)).ToArray());
                    await VpnDatagrams.Exit(stream,config.LocalHost,config.LocalPort,()=>Allowed(db,operation)&&db.HasDeviceEpoch(operation.Client!,operation.DeviceEpoch),
                        activeToken,relay.Touch,operation.KeepAlive,path);return;
                }
                finally { if (path is not null) tap!.UnregisterVpn(request.RequestId, path); }
            }

            Task<string> Change()
            {
                Merge(db, request);
                return Run(operation);
            }

            async Task<string> Run(VpnOperation command) => command.Action switch
                {
                    "inventory" => await VpnServerInstaller.Inventory(activeToken),
                    "probe" => await VpnAdapter.Run("probe", null, [], activeToken),
                    "ensure" => JsonSerializer.Serialize(await Prepare(db, command, activeToken), App.Json),
                    "stats" => JsonSerializer.Serialize(VpnConnections.Observe(Certificate.Id(cert), command.Client!,
                        JsonSerializer.Deserialize<VpnStatistics>(await VpnAdapter.Run("stats", command.Client, [], activeToken), App.Json)!,
                        DateTimeOffset.UtcNow.ToUnixTimeSeconds()), App.Json),
                    "clients" => JsonSerializer.Serialize(await VpnUsage.ReadClients(db, cert, activeToken), App.Json),
                    "usage" => JsonSerializer.Serialize(VpnUsage.Read(db, App.Now), App.Json),
                    _ => throw new ArgumentException("Неизвестная операция VPN.")
                };

            var output = admission ? await RunRuntimeChange(db, rollout, activeToken, Change) : await Run(operation);
            if (admission && RuntimeRestricted(db, rollout)) throw new VpnAuditUpdateException(null);
            await Peer.Send(stream,new Message("vpn-result",VpnPayload:output,RequestId:request.RequestId));
        }
        catch (Exception error) when (!token.IsCancellationRequested)
        {
            if (tunnelOpened) return;
            var duringUpdate = error is VpnAuditUpdateException || error is OperationCanceledException && RuntimeRestricted(db, rollout);
            await Peer.Send(stream, new Message("error", Name: duringUpdate ? VpnAuditUpdateException.Kind :
                error is UnauthorizedAccessException ? "vpn-device-denied" : null,
                Error: duringUpdate ? CoordinatorRolloutRuntime.UpdatingVpn : error.Message, RequestId: request.RequestId));
        }
    }
    static string[] AllowedIds(Store db)=>db.VpnClients().Where(c=>Permitted(db,c,db.Get("self")!)).Select(c=>c.Id).ToArray();
    static bool Allowed(Store db,VpnOperation operation)=>db.VpnClients().Any(c=>c.Id==operation.Client&&c.Cert==operation.Fingerprint&&Permitted(db,c,db.Get("self")!));
    static async Task<VpnConfiguration> Prepare(Store db,VpnOperation operation,CancellationToken token)
    {
        if(!Allowed(db,operation))throw new UnauthorizedAccessException("Нет доступа к VPN-серверу.");
        var gate=VpnDevices.Gate(operation.Client!);await gate.WaitAsync(token);
        try
        {
            VpnDevices.VerifyOperation(db,operation);
            var self = db.Get("self");
            var policy = db.VpnServers().First(s => s.Id == self && !s.Removed).SplitPolicy;
            DemandSplitSupport(policy, operation.SupportsSplit);
            if(db.Get("vpn_profile_epoch:"+operation.Client)!=operation.DeviceEpoch)
            {
                await VpnAdapter.Run("reset",operation.Client,[],token);
                db.Set("vpn_profile_epoch:"+operation.Client,operation.DeviceEpoch!);
            }
            var output=await VpnAdapter.Run("ensure",operation.Client,[],token);
            VpnDevices.VerifyOperation(db,operation);
            var config=JsonSerializer.Deserialize<VpnConfiguration>(output,App.Json)!;
            return config with{Host=db.Self()!.Ip,Config=config.Config.Replace("PNT_ENDPOINT",db.Self()!.Ip+":"+config.Port),SplitPolicy=policy};
        }
        finally{gate.Release();}
    }
    internal static void DemandSplitSupport(VpnSplitPolicy? policy, bool supported)
    {
        if (policy?.Mode is not null && !supported)
            throw new UnauthorizedAccessException("Для этого VPN-сервера обновите PNTVPN: сервер требует раздельное туннелирование.");
    }
    public static async Task ClientRequest(Store db,X509Certificate2 cert,Peer peer,Message request,CancellationToken token,TapService? tap=null,
        Func<string, CancellationToken, Task<VpnLoadSample?>>? readLoad = null)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(50));
        var tunnelOpened = false;
        try
        {
            var client=db.VpnClients().FirstOrDefault(c=>c.Id==peer.RemoteId&&c.Cert==peer.RemoteFingerprint&&!c.Removed);
            if(client==null||request.Id!=client.Id||db.Get("left")=="1"||db.Self()?.Removed!=false)throw new UnauthorizedAccessException("Профиль клиента не разрешён или отозван.");
            if(request.Name is not ("catalog" or "notifications" or "ensure" or "udp" or "stats"))throw new UnauthorizedAccessException("Операция не разрешена клиенту.");
            if (StartsTunnel(request.Name)) DemandRuntimeAvailable(db);
            var profileRequest = request.Name is "catalog" or "notifications";
            if(!profileRequest&&(request.Target is null||!Permitted(db,client,request.Target)))throw new UnauthorizedAccessException("Сервер не разрешён клиенту.");
            var supportsSplit = request.SplitPolicyVersion == VpnSplit.ProtocolVersion;
            var policy = request.Name is "ensure" or "udp"
                ? db.VpnServers().FirstOrDefault(server => server.Id == request.Target && !server.Removed)?.SplitPolicy : null;
            DemandSplitSupport(policy, supportsSplit);
            var deviceKey=await VpnDevices.Challenge(peer.Stream,request,timeout.Token);
            var deviceState=VpnDevices.Access(db,client,deviceKey,request.Name=="ensure"&&request.DeviceEpoch is null?"bind-device":profileRequest?"catalog-device":"check-device");
            if(!profileRequest&&(request.Name!="ensure"||request.DeviceEpoch is not null)&&request.DeviceEpoch!=deviceState.Epoch)throw new UnauthorizedAccessException("Сессия деавторизована. Подключитесь заново.");
            if (request.Name == "notifications")
            {
                var node = db.Get("self");
                var after = 0L;
                if (request.Target?.Split(':', 2) is [var source, var sequence] && source == node && long.TryParse(sequence, out var cursor))
                    after = Math.Max(0, cursor);
                var page = db.VpnNotifications(after, client.Id, VpnNotification.PageSize);
                var next = page.Length == 0 ? after : page[^1].Sequence;
                var payload = JsonSerializer.Serialize(new
                {
                    notifications = page.Select(row => row.Value),
                    cursor = $"{node}:{next}",
                    more = page.Length == VpnNotification.PageSize
                }, App.Json);
                await Peer.Send(peer.Stream, new Message("vpn-result", VpnPayload: payload));
                return;
            }
            if(request.Name=="catalog")
            {
                var servers = CatalogExits(db, client);
                VpnLoadSample[]? loads = null;
                if (request.Command == VpnLoad.CatalogCommand)
                {
                    loads = readLoad is null || servers.Length == 0
                        ? [] : await VpnLoad.ReadCatalog(servers.Select(server => server.Id), readLoad, timeout.Token);
                    // The profile or its exit assignments can change while the measurements are in flight.
                    var current = db.VpnClients().FirstOrDefault(candidate =>
                        candidate.Id == client.Id && candidate.Cert == client.Cert && !candidate.Removed);
                    if (current is null || db.Get("left") == "1" || db.Self()?.Removed != false)
                        throw new UnauthorizedAccessException("Профиль клиента не разрешён или отозван.");
                    servers = CatalogExits(db, current);
                }
                var exitIds = servers.Select(server => server.Id).ToHashSet(StringComparer.Ordinal);
                var entrypoints = db.Nodes().Where(node => !node.Removed).ToArray();
                await Peer.Send(peer.Stream, new Message("vpn-result", VpnServers: servers,
                    Nodes: entrypoints.Where(node => exitIds.Contains(node.Id)).ToArray(), Entrypoints: entrypoints,
                    VpnLoads: loads?.Where(sample => exitIds.Contains(sample.Node)).ToArray()));
                return;
            }
            if(request.Target is null||!Permitted(db,client,request.Target))throw new UnauthorizedAccessException("Сервер не разрешён клиенту.");
            if(request.Name is not ("ensure" or "udp" or "stats"))throw new UnauthorizedAccessException("Операция не разрешена клиенту.");
            var op=new VpnOperation(request.Name,client.Id,client.Cert,
                request.Name=="udp" && request.Command=="vpn-keepalive-v1",deviceKey,deviceState.Epoch,supportsSplit);
            if(request.Name=="udp")
            {
                using var outgoing=await new RouteTransport(db,cert).Connect(request.Target,cancellation:timeout.Token);
                var task=await RouteTransport.SendTask(outgoing,new Message("vpn-admin",Certificate.Id(cert),Target:request.Target,VpnPayload:JsonSerializer.Serialize(op,App.Json),VpnServers:db.VpnServers().ToArray(),VpnClients:db.VpnClients().ToArray(),VpnDevices:db.VpnDeviceSnapshot(),
                    Command:tap is null ? null : "tap-vpn-v1"));
                var response=await RouteTransport.ReadResult(outgoing,task.RequestId,TimeSpan.FromSeconds(40));
                VpnAuditUpdateException.Check(response);
                if(response.Name=="vpn-device-denied")throw new UnauthorizedAccessException(response.Error);
                if(response.Type!="vpn-result")throw new IOException(response.Error??"Нет VPN-туннеля.");
                var keepAlive=op.KeepAlive&&response.Name=="vpn-keepalive-v1";
                using var path = response.Command == "tap-vpn-v1" && task.RequestId is { } session ? tap?.InitiateVpn(request.Target, session) : null;
                await Peer.Send(peer.Stream,new Message("vpn-result",Name:keepAlive?"vpn-keepalive-v1":null,Hops:outgoing.RouteReady?.Hops));
                tunnelOpened = true;
                await VpnDatagrams.Relay(peer.Stream,outgoing.Stream,()=>db.HasDeviceEpoch(client.Id,deviceState.Epoch)&&db.VpnClients().Any(c=>c.Id==client.Id&&Permitted(db,c,request.Target)),token,keepAlive,path);return;
            }
            var result=await Query(db,cert,request.Target,op,timeout.Token);
            if (request.Name == "ensure" && policy?.Mode is not null &&
                JsonSerializer.Deserialize<VpnConfiguration>(result, App.Json)?.SplitPolicy is null)
                throw new UnauthorizedAccessException("Выходной узел PNT не подтвердил политику раздельного туннелирования. Обновите выходной узел.");
            await Peer.Send(peer.Stream,new Message("vpn-result",VpnPayload:result,DeviceEpoch:deviceState.Epoch));
        }
        catch (Exception error)
        {
            if (tunnelOpened) return;
            var duringUpdate = error is VpnAuditUpdateException || error is OperationCanceledException &&
                StartsTunnel(request.Name) && RuntimeRestricted(db);
            await Peer.Send(peer.Stream, new Message("error", Name: duringUpdate ? VpnAuditUpdateException.Kind :
                error is UnauthorizedAccessException or CryptographicException ? "vpn-device-denied" : null,
                Error: duringUpdate ? CoordinatorRolloutRuntime.UpdatingVpn : error.Message));
        }
    }
    public static async Task Reconcile(Store db,CancellationToken token,CoordinatorRolloutRuntime? rollout=null)
    {
        if(!OperatingSystem.IsLinux()||RuntimeRestricted(db,rollout)||!db.VpnServers().Any(s=>s.Id==db.Get("self")))return;
        try
        {
            await RunRuntimeChange(db, rollout, token, async () =>
            {
                foreach (var client in db.VpnClients().Where(c => !c.Removed))
                {
                    if (RuntimeRestricted(db, rollout)) return false;
                    try { await VpnDevices.ResetServer(db, client, null, token); }
                    catch (Exception) when (!token.IsCancellationRequested) { }
                }
                if (RuntimeRestricted(db, rollout)) return false;
                await VpnAdapter.Run("reconcile", null, AllowedIds(db), token);
                return true;
            });
        }
        catch (VpnAuditUpdateException) { }
    }
}

static class VpnAdapter
{
    static readonly SemaphoreSlim gate=new(1,1);
    public static async Task<string> Run(string action,string? client,string[] allowed,CancellationToken token)
    {
        if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException("Сервер AmneziaWG поддерживается на Debian/Linux, напрямую или в Docker.");
        await gate.WaitAsync(token);
        try
        {
            var assembly=typeof(VpnAdapter).Assembly;
            using var resource=assembly.GetManifestResourceStream(assembly.GetManifestResourceNames().Single(n=>n.EndsWith(".deploy.vpn_adapter.py")))!;
            using var reader=new StreamReader(resource);
            using var process=new Process{StartInfo=new ProcessStartInfo("python3"){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true}};
            process.StartInfo.ArgumentList.Add("-c");process.StartInfo.ArgumentList.Add(await reader.ReadToEndAsync(token));
            process.StartInfo.Environment["PNT_VPN_DATA"]=Path.Combine(App.Dir,"vpn");
            process.Start();
            var output=process.StandardOutput.ReadToEndAsync(token);var error=process.StandardError.ReadToEndAsync(token);
            await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new{action,client,allowed},App.Json));process.StandardInput.Close();
            try{await process.WaitForExitAsync(token);}catch{process.Kill(true);throw;}
            if(process.ExitCode!=0)throw new IOException("AmneziaWG: "+(await error).Trim());
            return (await output).Trim();
        }
        finally{gate.Release();}
    }
}

static class VpnDatagrams
{
    internal readonly record struct Frame(ushort Size,byte[] Data);
    internal static async Task<Frame> ReadFrame(Stream stream,CancellationToken token,bool keepAlive)
    {
        var header=new byte[2];await stream.ReadExactlyAsync(header,token);var size=BinaryPrimitives.ReadUInt16BigEndian(header);
        if(keepAlive&&size is 0 or ushort.MaxValue)return new Frame(size,[]);
        if(size is 0 or >65507)throw new IOException("Некорректная UDP-датаграмма.");
        var packet=new byte[size];await stream.ReadExactlyAsync(packet,token);return new Frame(size,packet);
    }
    internal static async Task WriteFrame(Stream stream,Frame frame,CancellationToken token)
    {
        var header=new byte[2];BinaryPrimitives.WriteUInt16BigEndian(header,frame.Size);
        await stream.WriteAsync(header,token);
        if(frame.Data.Length>0)await stream.WriteAsync(frame.Data,token);
        await stream.FlushAsync(token);
    }
    public static async Task<byte[]> Read(Stream stream,CancellationToken token)
    {
        return (await ReadFrame(stream,token,false)).Data;
    }
    public static async Task Write(Stream stream,ReadOnlyMemory<byte> packet,CancellationToken token)
    {
        if(packet.Length is 0 or >65507)throw new IOException("Некорректная UDP-датаграмма.");
        var header=new byte[2];BinaryPrimitives.WriteUInt16BigEndian(header,(ushort)packet.Length);
        await stream.WriteAsync(header,token);await stream.WriteAsync(packet,token);await stream.FlushAsync(token);
    }
    public static async Task Relay(Stream input,Stream output,Func<bool> allowed,CancellationToken token,bool keepAlive=false,ITapVpnChannel? path=null)
    {
        allowed=CachedPermission(allowed);
        using var stop=CancellationTokenSource.CreateLinkedTokenSource(token);var t=stop.Token;
        using var writer = new SemaphoreSlim(1,1);
        void Check() { if (!allowed()) throw new UnauthorizedAccessException("VPN-доступ отозван."); }
        async Task Reply(Frame packet)
        {
            await writer.WaitAsync(t);
            try { await WriteFrame(input,packet,t); } finally { writer.Release(); }
        }
        async Task Send()
        {
            while (!t.IsCancellationRequested)
            {
                var packet = await ReadFrame(input,t,keepAlive); Check();
                if (packet.Data.Length == 0 || path is null || !await path.TrySend(packet.Data,t)) await WriteFrame(output,packet,t);
            }
        }
        async Task Receive()
        {
            while (!t.IsCancellationRequested)
            { var packet = await ReadFrame(output,t,keepAlive); Check(); await Reply(packet); }
        }
        var tasks = new List<Task> { Send(), Receive() };
        if (path is not null)
        {
            tasks.Add(path.Run(async data => { Check(); await Reply(new Frame((ushort)data.Length,data)); },t));
        }
        try{await await Task.WhenAny(tasks);}finally{stop.Cancel();try{await Task.WhenAll(tasks);}catch{}}
    }
    public static async Task Exit(Stream stream,string host,int port,Func<bool> allowed,CancellationToken token,Action? activity=null,bool keepAlive=false,ITapVpnChannel? path=null)
    {
        allowed=CachedPermission(allowed);
        using var udp=new UdpClient();udp.Connect(host,port);
        using var stop=CancellationTokenSource.CreateLinkedTokenSource(token);var t=stop.Token;
        using var writer=new SemaphoreSlim(1,1);
        void Check() { if (!allowed()) throw new UnauthorizedAccessException("VPN-доступ отозван."); }
        async Task Reply(Frame frame){await writer.WaitAsync(t);try{await WriteFrame(stream,frame,t);}finally{writer.Release();}}
        async Task SendToVpn(byte[] data){Check();await udp.SendAsync(data,t);activity?.Invoke();}
        async Task Send()
        {
            while(!t.IsCancellationRequested)
            {
                var frame=await ReadFrame(stream,t,keepAlive);Check();
                if(frame.Size==0){await Reply(new Frame(ushort.MaxValue,[]));continue;}
                if(frame.Size==ushort.MaxValue)throw new IOException("Unexpected VPN heartbeat response.");
                await SendToVpn(frame.Data);
            }
        }
        async Task Receive()
        {
            while(!t.IsCancellationRequested)
            {
                var packet=await udp.ReceiveAsync(t);Check();
                if (path is null || !await path.TrySend(packet.Buffer,t)) await Reply(new Frame((ushort)packet.Buffer.Length,packet.Buffer));
            }
        }
        var tasks=new List<Task>{Send(),Receive()};
        if(path is not null)tasks.Add(path.Run(SendToVpn,t));
        try{await await Task.WhenAny(tasks);}finally{stop.Cancel();try{await Task.WhenAll(tasks);}catch{}}
    }
    static Func<bool> CachedPermission(Func<bool> check)
    {
        var gate=new object();long next=0;bool value=false;
        return ()=>{lock(gate){if(Environment.TickCount64>=next){value=check();next=Environment.TickCount64+1000;}return value;}};
    }
}
