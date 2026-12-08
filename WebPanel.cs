using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Pnt;

record RenameNode(string? Name);
record WebProxyRule(string? Destination, string? Exit, string? Group = null);
record WebProxyEnabled(bool? Enabled);
record WebProxyGroup(string? Name);
record WebProxyGroupAddress(string? Address);
record WebProxyGroupNode(string? Target, string? Exit);

sealed class WebPanel(Store db, X509Certificate2 cert, ProxyService proxy, int listenPort=8016,HttpClient? ionClient=null)
{
    public const int Port = 8016;
    internal int ListeningPort {get;private set;}
    internal WebAssets? Assets { get; set; }
    readonly SemaphoreSlim gate = new(1, 1);
    readonly Dictionary<string, (int Failures, long Until)> attempts = new();
    readonly string csrfToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    readonly SemaphoreSlim forwardChanges = new(1,1);
    readonly GeoLocations geolocations=new(db);
    Task geoWork=Task.CompletedTask;
    CancellationTokenSource? geoStop;
    WebApplication? app;
    X509Certificate2? webCertificate;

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
        var webCert = LoadWebCertificate();
        builder.WebHost.ConfigureKestrel(options => { options.Limits.MaxRequestBodySize=16*1024; options.ListenAnyIP(listenPort, endpoint => endpoint.UseHttps(webCert)); });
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
        void MapAsset(string route, string file, string mime, bool cache = false)
        {
            Func<HttpContext, Task<IResult>> handler = context => Asset(file, mime, context, cache: cache);
            server.MapGet(route, handler);
        }
        MapAsset("/", "index.html", "text/html; charset=utf-8");
        MapAsset("/proxy", "proxy/index.html", "text/html; charset=utf-8");
        MapAsset("/assets/proxy.css", "proxy/proxy.css", "text/css; charset=utf-8");
        MapAsset("/assets/proxy.js", "proxy/proxy.js", "text/javascript; charset=utf-8");
        server.MapGet("/api/proxy", (CancellationToken token) => ProxyState(token));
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
        server.MapPost("/api/proxy/rules", (WebProxyRule rule, HttpContext context) => ChangeProxyRule("add", rule, context.RequestAborted));
        server.MapDelete("/api/proxy/rules", (string destination, string exit, string? group, HttpContext context) =>
            ChangeProxyRule("remove", new(destination, exit, group), context.RequestAborted));
        server.MapPost("/api/proxy/rules/priority/{direction}", (string direction, WebProxyRule rule, HttpContext context) => direction switch
        {
            "up" => ChangeProxyRule("priority-up", rule, context.RequestAborted),
            "down" => ChangeProxyRule("priority-down", rule, context.RequestAborted),
            _ => Task.FromResult(Results.BadRequest(new { error = "Выберите направление изменения приоритета." }))
        });
        server.MapPut("/api/proxy/enabled", (WebProxyEnabled input, HttpContext context) => input.Enabled is { } enabled
            ? ChangeProxy(new Message(ProxyControl.Local, Command: enabled ? "enable" : "disable"), context.RequestAborted)
            : Task.FromResult(Results.BadRequest(new { error = "Укажите состояние прокси." })));
        server.MapGet("/assets/cesium/{**path}", (string? path, HttpContext context) => path is null
            ? Task.FromResult(Results.NotFound()) : Asset(path, WebAssets.CesiumType(path), context, globe: true, cache: true));
        MapAsset("/assets/geography.json", "geography.json", "application/json; charset=utf-8", cache: true);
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
        server.MapPut("/api/nodes/{id}/location",async (string id,SetNodeLocation input,HttpContext context)=>
        {
            NodeLocation? location=null;
            if(!input.Automatic)
            {
                if(input.Latitude is not double lat||input.Longitude is not double lon||!GeoLocations.Valid(location=new(lat,lon,true,Updated:App.Now)))
                    return Results.BadRequest(new{error="Широта: от −90 до 90, долгота: от −180 до 180."});
            }
            await forwardChanges.WaitAsync(context.RequestAborted);
            try
            {
                var node=db.Resolve(id);
                if(node is null)return Results.NotFound(new{error="Узел не найден."});
                db.Put(node with{Location=location,Version=Math.Max(App.Now,node.Version+1)});
                return Results.Ok(new{id,location});
            }
            finally{forwardChanges.Release();}
        });
        server.MapPut("/api/nodes/{id}/name", async (string id,RenameNode input,HttpContext context) =>
        {
            var name=input.Name?.Trim();
            if(string.IsNullOrEmpty(name) || name.Length>64 || name.Any(char.IsControl))
                return Results.BadRequest(new {error="Имя: от 1 до 64 символов, без управляющих символов."});
            await forwardChanges.WaitAsync(context.RequestAborted);
            try
            {
                var node=db.Nodes().FirstOrDefault(n=>n.Id==id && !n.Removed);
                if(node is null)return Results.NotFound(new {error="Узел не найден."});
                var renamed=node with{Name=name,Version=Math.Max(App.Now,node.Version+1)};
                db.Put(renamed);
                return Results.Ok(new {renamed.Id,renamed.Name});
            }
            finally{forwardChanges.Release();}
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
        catch { await server.DisposeAsync(); webCert.Dispose(); throw; }
    }

    Task<IResult> Asset(string path, string contentType, HttpContext context, bool globe = false, bool cache = false) =>
        Assets?.Serve(path, contentType, context, globe, cache) ?? Task.FromResult(Results.StatusCode(StatusCodes.Status503ServiceUnavailable));

    async Task<IResult> ProxyState(CancellationToken token)
    {
        var status = await proxy.Command(new(ProxyControl.Local, Command: "status"), token);
        var currentNode = db.Self();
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
        return Results.Json(new { status, csrfToken, node = currentNode is null ? null : new { currentNode.Id, currentNode.Name }, nodes, exits, groups });
    }

    async Task<IResult> ChangeProxyGroup(Message request, CancellationToken token)
    {
        try
        {
            await proxy.GroupCommand(request, token);
            return await ProxyState(token);
        }
        catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        catch (IOException e) { return Results.Json(new { error = e.Message }, statusCode: 409); }
    }

    async Task<IResult> ChangeProxyRule(string action, WebProxyRule input, CancellationToken token)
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
                await proxy.GroupCommand(new(ProxyControl.Local, Name: input.Group, Via: exit, Command: groupAction), token);
                return Results.Json(await proxy.Command(new(ProxyControl.Local, Command: "status"), token));
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
            catch (IOException e) { return Results.Json(new { error = e.Message }, statusCode: 409); }
        }
        if (action == "add" && db.Resolve(exit)?.Id != exit)
            return Results.BadRequest(new { error = "Узел выхода недоступен." });
        return await ChangeProxy(new Message(ProxyControl.Local, Name: destination, Via: exit, Command: action), token);
    }

    async Task<IResult> ChangeProxy(Message request, CancellationToken token)
    {
        try { return Results.Json(await proxy.Command(request, token, ignoreExisting: false)); }
        catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        catch (IOException e) { return Results.Json(new { error = e.Message }, statusCode: 409); }
    }

    object State()=>new
    {
        self=db.Get("self"),csrfToken,
        nodes=db.Nodes().Where(x=>!x.Removed).Select(x=>new{x.Id,x.Name,x.Ip,x.Updating,x.UpdatingSince,x.BehindNat,x.Platform,vpn=db.VpnServers().Any(s=>s.Id==x.Id&&!s.Removed),location=geolocations.Get(x)}),
        pings=db.Pings(),links=db.Links().Where(p=>p.Updated>App.Now-30_000),traffic=db.Traffic(),
        routes=db.Nodes().Where(x=>!x.Removed).SelectMany(x=>db.Routes(x.Id)),rules=db.Rules().Where(x=>!x.Removed),time=App.Now,cesium=CesiumControl.Public(db.Cesium())
    };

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
        webCertificate?.Dispose();
        webCertificate = null;
        Firewall.Close(ListeningPort);
        Console.WriteLine("pnt: web stopped");
    }
}
