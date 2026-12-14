using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Platform;
using Pnt.Proxy;
using Pnt.Storage;
using Pnt.Tap;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Web;

record RenameNode(string? Name);
record WebProxyRule(string? Destination, string? Exit, string? Group = null);
record WebProxyEnabled(bool? Enabled);
record WebProxyGroup(string? Name);
record WebProxyGroupAddress(string? Address);
record WebProxyGroupNode(string? Target, string? Exit);

sealed class WebPanel(Store db, X509Certificate2 cert, ProxyService proxy, int listenPort=8016,HttpClient? ionClient=null)
{
    public const int Port = 8016;
    internal const string NodeLocationOperation = "node-location";
    internal int ListeningPort {get;private set;}
    internal WebAssets? Assets { get; set; }
    internal StorageControl? Storage { get; set; }
    internal RouteTransport? Routing { get; set; }
    internal Func<CoordinatorNodeOperation, CancellationToken, Task<JsonElement?>>? SubmitNodeOperation { get; set; }
    internal Func<string, CancellationToken, Task<byte[]>>? ReadSensorFile { get; set; }
    internal Func<SslStreamCertificateContext?>? PkiCertificate { get; set; }
    internal Func<bool>? PkiRequired { get; set; }
    internal Func<CancellationToken, Task<JsonElement>>? ReadPki { get; set; }
    internal Func<string?>? PkiCoordinator { get; set; }
    readonly SemaphoreSlim gate = new(1, 1);
    readonly Dictionary<string, (int Failures, long Until)> attempts = new();
    readonly string csrfToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    readonly SemaphoreSlim forwardChanges = new(1,1);
    readonly GeoLocations geolocations=new(db);
    Task geoWork=Task.CompletedTask;
    CancellationTokenSource? geoStop;
    WebApplication? app;
    Lazy<X509Certificate2>? webCertificate;

    public async Task Refresh()
    {
        await gate.WaitAsync();
        try
        {
            var enabled = db.Web()?.Enabled == true && db.Get("left") != "1" && db.Self()?.Removed != true;
            if (enabled && app is null) await Start();
            if (!enabled && app is not null) await StopCore();
            if(enabled&&geoWork.IsCompleted&&geoStop is not null)geoWork=geolocations.Refresh(geoStop.Token);
        }
        finally { gate.Release(); }
    }

    public async Task Stop()
    {
        await gate.WaitAsync();
        try { await StopCore(); }
        finally { gate.Release(); }
    }

    async Task Start()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        var pkiCertificate = PkiCertificate;
        var webCert = new Lazy<X509Certificate2>(LoadWebCertificate);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxRequestBodySize = 16 * 1024;
            options.ListenAnyIP(listenPort, endpoint =>
            {
                if (pkiCertificate is null)
                {
                    endpoint.UseHttps(webCert.Value);
                    return;
                }
                endpoint.UseHttps(new TlsHandshakeCallbackOptions
                {
                    OnConnection = _ =>
                    {
                        if (PkiRequired?.Invoke() == false)
                            return ValueTask.FromResult(new SslServerAuthenticationOptions { ServerCertificate = webCert.Value });
                        var certificate = pkiCertificate();
                        return certificate is null
                            ? ValueTask.FromException<SslServerAuthenticationOptions>(new AuthenticationException("ACP ожидает сертификат ЦС PNT."))
                            : ValueTask.FromResult(new SslServerAuthenticationOptions { ServerCertificateContext = certificate });
                    }
                });
            });
        });
        var server = builder.Build();
        var imagery=new NasaImagery();
        server.Lifetime.ApplicationStopped.Register(imagery.Dispose);
        server.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.Headers["Referrer-Policy"] = "no-referrer";
            if (db.Web() is not { Enabled: true } config) { context.Response.StatusCode = 503; return; }
            if (!Authorize(context, config))
            {
                context.Response.Headers.WWWAuthenticate = "Basic realm=\"PNT\", charset=\"UTF-8\"";
                context.Response.StatusCode = 401;
                return;
            }
            if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method))
            {
                var origin=context.Request.Headers.Origin.ToString();
                if (context.Request.Headers["X-PNT-CSRF"] != csrfToken ||
                    origin.Length>0 && !string.Equals(origin,$"{context.Request.Scheme}://{context.Request.Host}",StringComparison.OrdinalIgnoreCase))
                {
                    context.Response.StatusCode=403;return;
                }
            }
            await next();
        });
        void MapAsset(string route, string file, string mime, bool cache = false, string? fallbackPath = null)
        {
            Func<HttpContext, Task<IResult>> handler = context => Asset(file, mime, context, cache, fallbackPath);
            server.MapGet(route, handler);
        }
        const string html = "text/html; charset=utf-8";
        foreach (var route in new[] { "/", "/nodes", "/nodes/{id}", "/routes", "/routes/{id}", "/map", "/map/{id}",
            "/settings", "/proxy/rules", "/proxy/groups", "/forwards", "/storage/{**detail}", "/pki", "/pki/history",
            "/node/{id}/overview", "/node/{id}/proxy/{**detail}", "/node/{id}/forwards", "/node/{id}/storage/{**detail}",
            "/node/{id}/pki", "/node/{id}/pki/history" })
            MapAsset(route, "index.html", html);
        MapAsset("/proxy", "proxy/index.html", html, fallbackPath: "index.html");
        foreach (var file in WebBundle.AcpAssets)
        {
            var path = "assets/" + file;
            MapAsset("/" + path, path, WebAssets.CesiumType(file));
        }
        MapAsset("/assets/proxy.css", "assets/proxy.css", "text/css; charset=utf-8");
        MapAsset("/assets/proxy.js", "assets/proxy.js", "text/javascript; charset=utf-8");
        server.MapGet("/api/proxy", (string? target, CancellationToken token) => ProxyState(target, token));
        server.MapGet("/api/proxy/groups", () => Results.Json(ProxySnapshot(db.Self(), null)));
        server.MapPost("/api/proxy/groups", (WebProxyGroup input, HttpContext context) =>
            ChangeProxyGroup(new(ProxyControl.Local, Name: input.Name, Command: "group-create"), context.RequestAborted));
        server.MapDelete("/api/proxy/groups", (string group, HttpContext context) =>
            ChangeProxyGroup(new(ProxyControl.Local, Name: group, Command: "group-remove"), context.RequestAborted));
        server.MapPost("/api/proxy/groups/addresses", (string group, WebProxyGroupAddress input, HttpContext context) =>
            ChangeProxyGroup(new(ProxyControl.Local, Name: group, Host: input.Address, Command: "group-address-add"), context.RequestAborted));
        server.MapDelete("/api/proxy/groups/addresses", (string group, string address, HttpContext context) =>
            ChangeProxyGroup(new(ProxyControl.Local, Name: group, Host: address, Command: "group-address-remove"), context.RequestAborted));
        server.MapPost("/api/proxy/groups/nodes", (string group, WebProxyGroupNode input, HttpContext context) =>
            ChangeProxyGroup(new(ProxyControl.Local, Name: group, Target: input.Target, Via: input.Exit, Command: "group-node-add"), context.RequestAborted));
        server.MapDelete("/api/proxy/groups/nodes", (string group, string? target, string exit, HttpContext context) =>
            ChangeProxyGroup(new(ProxyControl.Local, Name: group, Target: target, Via: exit, Command: "group-node-remove"), context.RequestAborted));
        server.MapPost("/api/proxy/groups/nodes/priority/{direction}", (string direction, string group, WebProxyGroupNode input, HttpContext context) =>
            direction switch
            {
                "up" => ChangeProxyGroup(new(ProxyControl.Local, Name: group, Target: input.Target, Via: input.Exit, Command: "group-node-up"), context.RequestAborted),
                "down" => ChangeProxyGroup(new(ProxyControl.Local, Name: group, Target: input.Target, Via: input.Exit, Command: "group-node-down"), context.RequestAborted),
                _ => Task.FromResult(Results.BadRequest(new { error = "Выберите направление изменения приоритета." }))
            });
        server.MapPost("/api/proxy/rules", (WebProxyRule rule, string? target, HttpContext context) => ChangeProxyRule("add", rule, target, context.RequestAborted));
        server.MapDelete("/api/proxy/rules", (string destination, string exit, string? group, string? target, HttpContext context) =>
            ChangeProxyRule("remove", new(destination, exit, group), target, context.RequestAborted));
        server.MapPost("/api/proxy/rules/priority/{direction}", (string direction, WebProxyRule rule, string? target, HttpContext context) => direction switch
        {
            "up" => ChangeProxyRule("priority-up", rule, target, context.RequestAborted),
            "down" => ChangeProxyRule("priority-down", rule, target, context.RequestAborted),
            _ => Task.FromResult(Results.BadRequest(new { error = "Выберите направление изменения приоритета." }))
        });
        server.MapPut("/api/proxy/enabled", (WebProxyEnabled input, string? target, HttpContext context) => input.Enabled is { } enabled
            ? ChangeProxy(target, enabled ? "enable" : "disable", null, null, context.RequestAborted)
            : Task.FromResult(Results.BadRequest(new { error = "Укажите состояние прокси." })));
        server.MapGet("/assets/cesium/{**path}", (string? path, HttpContext context) => path is null
            ? Task.FromResult(Results.NotFound()) : Asset("assets/cesium/" + path, WebAssets.CesiumType(path), context, cache: true));
        MapAsset("/assets/geography.json", "assets/geography.json", "application/json; charset=utf-8", cache: true);
        server.MapGet("/api/cesium/ion/v1/assets/{asset:long}/endpoint",async (long asset,HttpContext context)=>
        {
            var config=db.Cesium();
            if(string.IsNullOrEmpty(config?.Token)||!config.Assets.Any(a=>a.Id==asset&&a.Enabled))
                return Results.NotFound(new{error="Датасет Cesium не подключён или выключен."});
            try
            {
                var endpoint=await new CesiumIonApi(ionClient).Endpoint(asset,config.Token,context.RequestAborted);
                if(db.Cesium()?.Id!=config.Id)return Results.Json(new{error="Настройка Cesium изменилась. Повторите запрос."},statusCode:409);
                return Results.Json(endpoint);
            }
            catch(IOException e){return Results.Json(new{error=e.Message},statusCode:502);}
        });
        server.MapGet("/api/imagery/nasa/{z:int}/{y:int}/{x:int}.jpg",imagery.Tile);
        server.MapGet("/api/state", () => Results.Json(State()));
        server.MapGet("/api/pki", (string? target, CancellationToken token) => PkiState(target, token));
        new WebStorage(db, Storage, SubmitNodeOperation).Map(server);
        server.MapGet("/api/storage/system/dev/cluster/sensors/{id}", async (string id, CancellationToken token) =>
        {
            if (db.Resolve(id) is not { Removed: false } node)
                return Results.NotFound(new { error = "Узел не найден." });
            if (ReadSensorFile is not { } read) return SensorUnavailable();
            try { return Results.Bytes(await read(node.Id, token), "application/json; charset=utf-8"); }
            catch (FileNotFoundException) { return Results.NotFound(new { error = "Файл датчиков узла не найден." }); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ObjectDisposedException)
            { return SensorUnavailable(); }
        });
        server.MapGet("/api/events",async (HttpContext context)=>
        {
            using var stop=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted,server.Lifetime.ApplicationStopping);
            var token=stop.Token;
            var access=db.Web();
            context.Response.ContentType="text/event-stream";
            context.Response.Headers["X-Accel-Buffering"]="no";
            try
            {
                while(!token.IsCancellationRequested&&db.Web() is {Enabled:true} current&&current.Id==access?.Id&&current.Version==access.Version)
                {
                    await context.Response.WriteAsync("data: "+JsonSerializer.Serialize(State(),App.Json)+"\n\n",token);
                    await context.Response.Body.FlushAsync(token);
                    await Task.Delay(2000,token);
                }
            }
            catch(OperationCanceledException)when(token.IsCancellationRequested){}
        });
        server.MapPut("/api/nodes/{id}/location", (string id, SetNodeLocation input, HttpContext context) =>
            ChangeNode(id, NodeLocationOperation, JsonSerializer.SerializeToElement(input, App.Json), context.RequestAborted));
        server.MapPut("/api/nodes/{id}/name", (string id, RenameNode input, HttpContext context) =>
        {
            var name=input.Name?.Trim();
            if(string.IsNullOrEmpty(name) || name.Length>64 || name.Any(char.IsControl))
                return Task.FromResult(Results.BadRequest(new {error="Имя: от 1 до 64 символов, без управляющих символов."}));
            return ChangeNode(id, NodeManagement.NameOperation, JsonSerializer.SerializeToElement(name, App.Json), context.RequestAborted);
        });
        server.MapGet("/api/nodes/{node}/interfaces",async (string node,HttpContext context) =>
        {
            try {return Results.Json(await Forwarding.GetInterfaces(db,cert,node,context.RequestAborted));}
            catch(ArgumentException e){return Results.BadRequest(new {error=e.Message});}
            catch(Exception e){return Results.Json(new {error=e.GetBaseException().Message},statusCode:503);}
        });
        server.MapPost("/api/forwards",async (CreateForward input,HttpContext context) =>
        {
            await forwardChanges.WaitAsync(context.RequestAborted);
            try {return Results.Json(await Forwarding.Create(db,cert,input,context.RequestAborted),statusCode:201);}
            catch(ArgumentException e){return Results.BadRequest(new {error=e.Message});}
            catch(Exception e){return Results.Json(new {error=e.GetBaseException().Message},statusCode:503);}
            finally{forwardChanges.Release();}
        });
        server.MapDelete("/api/forwards/{ruleId}",async (string ruleId,HttpContext context) =>
        {
            await forwardChanges.WaitAsync(context.RequestAborted);
            try
            {
                var rule=db.Rules().FirstOrDefault(r=>r.Id==ruleId && !r.Removed);
                if(rule is null)return Results.NotFound(new {error="Проброс не найден."});
                db.Put(rule with {Removed=true,Version=Math.Max(App.Now,rule.Version+1)});
                return Results.Ok(new {removed=ruleId});
            }
            finally{forwardChanges.Release();}
        });
        try
        {
            await server.StartAsync();
            app = server;
            ListeningPort=new Uri(server.Urls.First()).Port;
            geoStop=new();
            webCertificate = webCert;
            Firewall.Open(ListeningPort);
            Console.WriteLine($"pnt: web listening on HTTPS {ListeningPort}");
        }
        catch { await server.DisposeAsync(); DisposeWebCertificate(webCert); throw; }
    }

    async Task<IResult> PkiState(string? target, CancellationToken token)
    {
        var coordinator = PkiCoordinator?.Invoke() ?? CoordinatorState.LoadConfiguration(db, requireActivated: true)?.Coordinator;
        if (target is not null && !string.Equals(target, coordinator, StringComparison.OrdinalIgnoreCase)) return Results.NotFound();
        if (ReadPki is { } read)
        {
            try
            {
                var snapshot = await read(token);
                if (snapshot.ValueKind == JsonValueKind.Object) return Results.Json(snapshot);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ObjectDisposedException)
            { Console.Error.WriteLine("pnt: web pki: " + error.Message); }
        }
        return Results.Json(new { error = "Состояние центра сертификации недоступно." }, statusCode: StatusCodes.Status503ServiceUnavailable);
    }

    async Task<IResult> ChangeNode(string id, string kind, JsonElement input, CancellationToken token)
    {
        try
        {
            var rename = kind == NodeManagement.NameOperation;
            if (!rename) _ = ReadNodeLocation(input);
            if (db.Resolve(id) is not { } node) return Results.NotFound(new { error = "Узел не найден." });
            var operation = new CoordinatorNodeOperation(node.Id, kind, input);
            JsonElement? result;
            if (SubmitNodeOperation is { } submit)
                result = await submit(operation, token);
            else
            {
                if (node.Id != db.Get("self") || CoordinatorState.Load(db) is not null)
                    throw new IOException("Для изменения узла требуется связь с координатором PNT.");
                result = rename ? await NodeManagement.ApplyOperation(db, operation, HostReboot.Schedule) : ApplyNodeLocation(db, operation);
            }
            if (rename) return Results.Ok(new { id = node.Id, name = input.GetString() });
            return Results.Json(result ?? throw new IOException("Узел не подтвердил изменение координат."));
        }
        catch (ArgumentException error) { return Results.BadRequest(new { error = error.Message }); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { return Results.Json(new { error = "Истекло время ожидания подтверждения операции PNT." }, statusCode: 503); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or TimeoutException or InvalidOperationException
            or SocketException or AuthenticationException)
        { return Results.Json(new { error = error.GetBaseException().Message }, statusCode: 503); }
    }

    internal static JsonElement? ApplyNodeLocation(Store db, CoordinatorNodeOperation operation)
    {
        if (operation.Kind != NodeLocationOperation)
            throw new ArgumentException("Неподдерживаемая операция геолокации PNT.");
        if (db.Get("cluster") is null || db.Get("left") == "1" || db.Self() is not { Removed: false } self || self.Id != operation.Target)
            throw new UnauthorizedAccessException("Операция геолокации не относится к действующему локальному узлу PNT.");
        var location = ReadNodeLocation(operation.Payload);
        db.ChangeOwnNode(current => current with { Location = location });
        return JsonSerializer.SerializeToElement(new { id = self.Id, location }, App.Json);
    }

    static NodeLocation? ReadNodeLocation(JsonElement? payload)
    {
        if (payload is not { ValueKind: JsonValueKind.Object } input)
            throw new ArgumentException("Укажите координаты узла или геолокацию по IP.");
        SetNodeLocation? location;
        try { location = input.Deserialize<SetNodeLocation>(App.Json); }
        catch (JsonException error) { throw new ArgumentException("Некорректные параметры геолокации.", error); }
        if (location?.Automatic == true) return null;
        if (location is { Latitude: double latitude, Longitude: double longitude } &&
            GeoLocations.Valid(new(latitude, longitude, true)))
            return new(latitude, longitude, true, Updated: App.Now);
        throw new ArgumentException("Широта от −90 до 90, долгота от −180 до 180.");
    }

    Task<IResult> Asset(string path, string contentType, HttpContext context, bool cache = false, string? fallbackPath = null) =>
        Assets?.Serve(path, contentType, context, cache, fallbackPath) ?? Task.FromResult(Results.StatusCode(StatusCodes.Status503ServiceUnavailable));

    static IResult SensorUnavailable() => Results.Json(new { error = "Файл датчиков узла недоступен." },
        statusCode: StatusCodes.Status503ServiceUnavailable);

    WebProxyTarget ProxyTarget() => new(db, cert, proxy, SubmitNodeOperation, Routing);

    async Task<IResult> ProxyState(string? target, CancellationToken token)
    {
        try
        {
            var control = ProxyTarget();
            var currentNode = control.Resolve(target);
            return Results.Json(ProxySnapshot(currentNode, await control.Status(currentNode.Id, token)));
        }
        catch (ArgumentException error) { return Results.BadRequest(new { error = error.Message }); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { return Results.Json(new { error = "Не удалось получить состояние прокси вовремя." }, statusCode: 503); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SocketException or AuthenticationException or TimeoutException)
        { return Results.Json(new { error = error.Message }, statusCode: 503); }
    }

    object ProxySnapshot(Node? currentNode, ProxyStatus? status)
    {
        var nodes = db.Nodes().Where(node => !node.Removed)
            .OrderBy(node => node.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(node => node.Id)
            .Select(node => new { node.Id, node.Name, node.Ip }).ToArray();
        var exits = nodes.Where(node => node.Id != currentNode?.Id);
        var names = nodes.ToDictionary(node => node.Id, node => node.Name);
        var groups = db.ProxyGroupSnapshot().Where(group => !group.Removed).OrderBy(group => group.Name, StringComparer.OrdinalIgnoreCase)
            .Select(group => new
            {
                group.Id, group.Name,
                Addresses = group.Addresses.Where(address => !address.Removed).Select(address => address.Destination).Order(StringComparer.Ordinal),
                Targets = group.Targets.Where(target => target.Exits.Length > 0)
                    .OrderBy(target => names.GetValueOrDefault(target.Node) ?? target.Node, StringComparer.CurrentCultureIgnoreCase)
                    .ThenBy(target => target.Node).Select(target => new { target.Node, target.Exits })
            });
        return new { status, csrfToken, self = db.Self()?.Id, node = currentNode is null ? null : new { currentNode.Id, currentNode.Name }, nodes, exits, groups };
    }

    static bool ProxyConfirmationLost(Exception error, CancellationToken token) =>
        !token.IsCancellationRequested && error is OperationCanceledException or TimeoutException or SocketException or AuthenticationException;

    static IResult ProxyOutcomeUnknown() => Results.Json(new
    {
        error = "Не удалось получить подтверждение изменения прокси. Проверьте текущее состояние перед повтором.",
        outcomeUnknown = true
    }, statusCode: StatusCodes.Status503ServiceUnavailable);

    async Task<IResult> ChangeProxyGroup(Message request, CancellationToken token)
    {
        try
        {
            await proxy.GroupCommand(request, token);
            return await ProxyState(null, token);
        }
        catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        catch (Exception e) when (ProxyConfirmationLost(e, token)) { return ProxyOutcomeUnknown(); }
        catch (IOException e) { return Results.Json(new { error = e.Message }, statusCode: 409); }
    }

    async Task<IResult> ChangeProxyRule(string action, WebProxyRule input, string? target, CancellationToken token)
    {
        var destination = input.Destination?.Trim();
        var exit = input.Exit?.Trim();
        if (string.IsNullOrEmpty(destination) || action != "add" && destination.Length > 256 || exit is not { Length: > 0 and <= 64 })
            return Results.BadRequest(new { error = "Укажите назначение и узел выхода." });
        if (input.Group is not null)
        {
            var groupAction = action switch
            {
                "remove" => "group-node-remove",
                "priority-up" => "group-node-up",
                "priority-down" => "group-node-down",
                _ => null
            };
            if (groupAction is null) return Results.BadRequest(new { error = "Неверная команда группы прокси." });
            try
            {
                var control = ProxyTarget();
                var node = control.Resolve(target);
                await proxy.GroupCommand(new(ProxyControl.Local, Name: input.Group, Via: exit, Target: node.Id, Command: groupAction), token);
                return Results.Json(await control.Status(node.Id, token));
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
            catch (Exception e) when (ProxyConfirmationLost(e, token)) { return ProxyOutcomeUnknown(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            { return Results.Json(new { error = e.Message }, statusCode: 409); }
        }
        if (action == "add" && db.Resolve(exit)?.Id != exit)
            return Results.BadRequest(new { error = "Узел выхода недоступен." });
        return await ChangeProxy(target, action, destination, exit, token);
    }

    async Task<IResult> ChangeProxy(string? target, string action, string? destination, string? exit, CancellationToken token)
    {
        try { return Results.Json(await ProxyTarget().Change(target, action, destination, exit, token)); }
        catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        catch (Exception e) when (ProxyConfirmationLost(e, token)) { return ProxyOutcomeUnknown(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { return Results.Json(new { error = e.Message }, statusCode: 409); }
    }

    object State()
    {
        var now = App.Now;
        var self = db.Get("self");
        var members = db.Nodes().Where(node => !node.Removed).ToArray();
        var authority = CoordinatorState.LoadConfiguration(db, requireActivated: true);
        var roster = CoordinatorPartitionRankState.Project(db) ?? authority?.Members ?? [];
        var priorities = roster.ToDictionary(member => member.Node, member => (int?)member.Priority, StringComparer.Ordinal);
        var parents = NodePlacement.Parents(members, db.NodePlacements());
        var vpnServers = db.VpnServers().Where(server => !server.Removed).Select(server => server.Id).ToHashSet(StringComparer.Ordinal);
        var tapMap = TapControl.MapInfo(db);
        var tap = tapMap.Addresses.ToDictionary(address => address.Node, StringComparer.Ordinal);
        return new
        {
            self, csrfToken, coordinator = authority?.Coordinator, pkiCoordinator = PkiCoordinator?.Invoke() ?? authority?.Coordinator,
            tap = new { tapMap.Enabled, tapMap.Subnet, tapMap.Coordinated, tapMap.Authoritative },
            nodes = members.Select(node => new
            {
                node.Id, node.Name, node.Ip, node.Updating, node.UpdatingSince, node.BehindNat, node.Platform, node.RelayEnabled,
                parent = parents.GetValueOrDefault(node.Id), priority = priorities.GetValueOrDefault(node.Id),
                version = NodeVersionLookup.Known(node.SoftwareVersion) ? node.SoftwareVersion :
                    node.Id == self ? ComponentRelease.InstalledVersion : null,
                commit = node.SoftwareRevision ?? (node.Id == self ? ComponentRelease.Installed : null),
                tapIp = tap.GetValueOrDefault(node.Id)?.Address, tapApplied = tap.GetValueOrDefault(node.Id)?.Applied == true,
                seen = long.TryParse(db.Get("peer_sync_seen:" + node.Id), out var seen) ? (long?)seen : null,
                vpn = vpnServers.Contains(node.Id), location = geolocations.Get(node)
            }).ToArray(),
            pings = db.Pings(), links = db.Links().Where(link => link.Updated > now - 30_000), traffic = db.Traffic(),
            routes = members.SelectMany(node => db.Routes(node.Id)), rules = db.Rules().Where(rule => !rule.Removed),
            time = now, cesium = CesiumControl.Public(db.Cesium())
        };
    }

    X509Certificate2 LoadWebCertificate()
    {
        var path = Path.Combine(App.Dir, "web.pfx");
        var address = IPAddress.Parse(db.Self()!.Ip);
        if (File.Exists(path))
        {
            var existing = X509CertificateLoader.LoadPkcs12FromFile(path, null, X509KeyStorageFlags.Exportable);
            var san = existing.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
            if (san?.EnumerateIPAddresses().Contains(address) == true && existing.NotAfter > DateTime.Now.AddDays(7)) return existing;
            existing.Dispose();
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=PNT Web", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(address);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1")], false));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
        File.WriteAllBytes(path, created.Export(X509ContentType.Pkcs12));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
        return X509CertificateLoader.LoadPkcs12FromFile(path, null, X509KeyStorageFlags.Exportable);
    }

    bool Authorize(HttpContext context, WebConfig config)
    {
        var ip = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        lock (attempts)
        {
            if (attempts.TryGetValue(ip, out var state) && state.Until > App.Now) return false;
        }
        var valid = false;
        try
        {
            var header = context.Request.Headers.Authorization.ToString();
            if (header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) && header.Length < 2048)
            {
                var credentials = Encoding.UTF8.GetString(Convert.FromBase64String(header[6..]));
                var separator = credentials.IndexOf(':');
                if (separator >= 0 && credentials[..separator] == "admin")
                {
                    var computed = Rfc2898DeriveBytes.Pbkdf2(credentials[(separator + 1)..],
                        Convert.FromHexString(config.Salt), 210_000, HashAlgorithmName.SHA256, 32);
                    valid = CryptographicOperations.FixedTimeEquals(computed, Convert.FromHexString(config.Hash));
                }
            }
        }
        catch (FormatException) { }
        lock (attempts)
        {
            if (valid) attempts.Remove(ip);
            else
            {
                var failures = attempts.TryGetValue(ip, out var state) && state.Until > App.Now - 60_000 ? state.Failures + 1 : 1;
                attempts[ip] = (failures, failures >= 5 ? App.Now + 30_000 : App.Now);
            }
        }
        return valid;
    }

    async Task StopCore()
    {
        if (app is null) return;
        geoStop?.Cancel();await geoWork;geoStop?.Dispose();geoStop=null;
        var old = app;
        app = null;
        await old.StopAsync();
        await old.DisposeAsync();
        DisposeWebCertificate(webCertificate);
        webCertificate = null;
        Firewall.Close(ListeningPort);
        Console.WriteLine("pnt: web stopped");
    }

    static void DisposeWebCertificate(Lazy<X509Certificate2>? certificate)
    {
        if (certificate is { IsValueCreated: true }) certificate.Value.Dispose();
    }
}
