using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Pnt;

static class RoutingChecks
{
    static void Assert(bool condition, string message) { if (!condition) throw new Exception(message); }

    sealed class Host(Store db, X509Certificate2 cert, string ip, int delay, int port, bool legacy = false) : IDisposable
    {
        readonly TcpListener listener = new(IPAddress.Parse(ip), port);
        readonly Service service = new(db, cert, port);
        public int Delay = delay;
        public bool Online = true;
        public int Accepted;
        public void Start()
        {
            listener.Start();
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        var socket = await listener.AcceptTcpClientAsync();
                        Interlocked.Increment(ref Accepted);
                        _ = Task.Run(async () =>
                        {
                            try
                            {
                                if (!Online) { socket.Dispose(); return; }
                                await Task.Delay(Delay);
                                if (legacy) await AcceptLegacy(socket);
                                else await (Task)typeof(Service).GetMethod("Handle", BindingFlags.NonPublic|BindingFlags.Instance)!.Invoke(service,[socket])!;
                            }
                            catch { socket.Dispose(); }
                        });
                    }
                }
                catch { }
            });
        }
        async Task AcceptLegacy(TcpClient socket)
        {
            var self = Certificate.Id(cert);
            MultiplexPool.Register(self, async (stream, _, source) =>
            {
                if (await Peer.Read(stream) is not { Type: "route-open" } opening || opening.Target != self || opening.Id != source) return;
                await Peer.Send(stream, new Message("ready", Hops: opening.Hops, RequestId: opening.RequestId));
                if (await Peer.Read(stream) is { Type: "sync" } request && request.RequestId == opening.RequestId)
                    await Peer.Send(stream, new Message("sync", self, RequestId: request.RequestId));
            });
            using var peer = await Peer.Accept(socket, cert);
            if (await Peer.Read(peer.Stream) is { Type: "mux" } request)
                await MultiplexPool.Accept(peer, self, request.Name == "service", port);
        }
        public Task Maintain() => (Task)typeof(Service).GetMethod("Maintain",BindingFlags.NonPublic|BindingFlags.Instance)!.Invoke(service,null)!;
        public void Dispose()
        {
            ((CancellationTokenSource)typeof(Service).GetField("stop",BindingFlags.NonPublic|BindingFlags.Instance)!.GetValue(service)!).Cancel();
            listener.Stop();
            MultiplexPool.CloseLocal(Certificate.Id(cert));
        }
    }

    public static async Task Main(string[] args)
    {
        var folder = Path.Combine(Path.GetTempPath(),"pnt-routing-check-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        Environment.SetEnvironmentVariable("PNT_DATA_DIR",folder);
        Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL","0");
        CheckCacheBookkeeping();
        CheckIncompleteRefresh();
        await CheckBoundedWriter(folder);
        using (var rpc = Certificate.Load(Path.Combine(folder, "cache-rpc.pfx")))
        {
            await CheckBusyRpcAndSingleCas(rpc);
            await CheckRpcDeadline(rpc, cancelByCaller: false);
            await CheckRpcDeadline(rpc, cancelByCaller: true);
        }
        if (args is ["--cache-only"])
        {
            Console.WriteLine("PASS: live channel with failed persistence, incomplete refresh, measured failure, bounded writer and RPC, cancellation, and single CAS");
            Directory.Delete(folder, true);
            return;
        }
        var available = new TcpListener(IPAddress.Loopback, 0);
        available.Start();
        var port = ((IPEndPoint)available.LocalEndpoint).Port;
        available.Stop();
        using var a = Certificate.Load(Path.Combine(folder,"a.pfx"));
        using var b = Certificate.Load(Path.Combine(folder,"b.pfx"));
        using var c = Certificate.Load(Path.Combine(folder,"c.pfx"));
        using var d = Certificate.Load(Path.Combine(folder,"d.pfx"));
        var ids = new[]{a,b,c,d}.Select(Certificate.Id).ToArray();
        var certs = new[]{a,b,c,d};
        var ips = new[]{"127.0.0.1","127.0.0.2","127.0.0.4","127.0.0.3"};
        Store MakeStore(int own)
        {
            var db = new Store(Path.Combine(folder,own+".db"));
            db.Set("self",ids[own]); db.Set("cluster","test");
            for (var i=0;i<4;i++) db.Put(new Node(ids[i],"node-"+i,own==0&&i==2?"127.0.0.9":ips[i],Certificate.Fingerprint(certs[i]),App.Now));
            return db;
        }
        using var da=MakeStore(0);using var db=MakeStore(1);using var dc=MakeStore(2);using var dd=MakeStore(3);
        using var ha=new Host(da,a,ips[0],0,port);using var hb=new Host(db,b,ips[1],10,port);
        using var hc=new Host(dc,c,ips[2],0,port);using var hd=new Host(dd,d,ips[3],200,port);
        ha.Start();hb.Start();hc.Start();hd.Start();
        var router=new RouteTransport(da,a,port);
        await router.Refresh(ids[2]);
        var saved=da.Routes(ids[2]);
        Assert(saved.Count(r=>r.Updated>0)>=2,"Missing alternate routes");
        var initial=saved.Single(r=>r.Primary);
        Assert(initial.Ms==saved.Where(r=>r.Updated>0).Min(r=>r.Ms),"Did not prefer measured fast route");
        using(var disk=new Store(Path.Combine(folder,"0.db"))) Assert(disk.Routes(ids[2]).Count>=2,"Routes not persisted");
        Assert(dc.Self()!.Name=="node-2","Discovery executed a task");
        using (var interfaces = await router.Connect(ids[2]))
        {
            var inventory = await RouteTransport.SendTask(interfaces, new Message("interfaces", ids[0], Target: ids[2]));
            Assert((await RouteTransport.ReadResult(interfaces, inventory.RequestId, TimeSpan.FromSeconds(5))).Interfaces is { Length: > 0 },
                "Interface inventory through relays failed");
        }
        using(var peer=await new RouteTransport(da,a,port).Connect(ids[2]))
        {
            Assert(peer.RouteReady!.Hops!.SequenceEqual(initial.Path),"Wrong fixed path");
            Assert(peer.Transport == "pnt-route-channel", "A compatible endpoint did not use the routed channel");
            var request=await RouteTransport.SendTask(peer,new Message("sync",ids[0],Nodes:[dc.Self()! with{Name="applied",Version=App.Now+1}]));
            var result=await RouteTransport.ReadResult(peer,request.RequestId,TimeSpan.FromSeconds(5));
            Assert(result.Type=="sync"&&dc.Self()!.Name=="applied","Task did not reach endpoint");
        }
        using(var peer=await router.Connect(ids[2]))
        {
            var request=await RouteTransport.SendTask(peer,new Message("sync",ids[0],Nodes:[dc.Self()! with{Name="expired",Version=App.Now+1}]),-1);
            var result=await RouteTransport.ReadResult(peer,request.RequestId,TimeSpan.FromSeconds(5));
            Assert(result.Type=="error"&&dc.Self()!.Name=="applied","Expired task executed");
        }
        var accepted=hb.Accepted;
        await Task.WhenAll(Enumerable.Range(0,20).Select(async _ =>
        {
            using var peer=await Peer.Connect(ips[1],Certificate.Fingerprint(b),a,port:port);
            await Peer.Send(peer.Stream,new Message("route-info",ids[0]));
            Assert((await Peer.Read(peer.Stream))?.Type=="route-info","Concurrent logical stream failed");
        }));
        Assert(hb.Accepted==accepted,"TLS socket was recreated for logical streams");
        var sink=new TcpListener(IPAddress.Loopback,0);sink.Start();
        using(var busy=await router.Connect(ids[1]))
        {
            var request=await RouteTransport.SendTask(busy,new Message("tunnel",ids[0],Target:ids[1],Port:((IPEndPoint)sink.LocalEndpoint).Port));
            using var socket=await sink.AcceptTcpClientAsync();socket.ReceiveBufferSize=1024;
            Assert((await RouteTransport.ReadResult(busy,request.RequestId,TimeSpan.FromSeconds(5))).Type=="ready","Tunnel failed");
            var transfer=busy.Stream.WriteAsync(new byte[16*1024*1024].AsMemory()).AsTask();
            await Task.Delay(300);
            using(var other=await Peer.Connect(ips[1],Certificate.Fingerprint(b),a,port:port))
            {
                await Peer.Send(other.Stream,new Message("route-info",ids[0]));
                Assert((await Peer.Read(other.Stream).WaitAsync(TimeSpan.FromSeconds(3)))?.Type=="route-info","Slow stream blocked control traffic");
            }
            busy.Dispose();socket.Dispose();
            try{await transfer.WaitAsync(TimeSpan.FromSeconds(5));}catch(OperationCanceledException){}catch(IOException){}
        }
        sink.Stop();
        var echo=new TcpListener(IPAddress.Loopback,0);echo.Start();
        var echoWork=Task.Run(async()=>
        {
            using var socket=await echo.AcceptTcpClientAsync();var network=socket.GetStream();var buffer=new byte[8192];
            int count;while((count=await network.ReadAsync(buffer))>0)await network.WriteAsync(buffer.AsMemory(0,count));
        });
        using(var tunnel=await router.Connect(ids[1]))
        {
            var request=await RouteTransport.SendTask(tunnel,new Message("tunnel",ids[0],Target:ids[1],Port:((IPEndPoint)echo.LocalEndpoint).Port));
            Assert((await RouteTransport.ReadResult(tunnel,request.RequestId,TimeSpan.FromSeconds(5))).Type=="ready","Echo tunnel failed");
            var sent=System.Security.Cryptography.RandomNumberGenerator.GetBytes(512*1024);var received=new byte[sent.Length];
            await Task.WhenAll(tunnel.Stream.WriteAsync(sent.AsMemory()).AsTask(),tunnel.Stream.ReadExactlyAsync(received).AsTask()).WaitAsync(TimeSpan.FromSeconds(10));
            Assert(sent.SequenceEqual(received),"Multiplexed forwarding corrupted data");
        }
        echo.Stop();await echoWork.WaitAsync(TimeSpan.FromSeconds(5));
        var failedId=initial.Path[1]; var failedHost=failedId==ids[1]?hb:hd;
        failedHost.Online=false; MultiplexPool.CloseLocal(failedId);
        await WaitUntil(() => !Peer.HasSession(ids[0], Certificate.Fingerprint(failedId == ids[1] ? b : d), port));
        using(var peer=await router.Connect(ids[2])) Assert(!peer.RouteReady!.Hops!.Contains(failedId),"Did not use backup after primary failure");
        failedHost.Online=true;
        await CheckLongLivedRoutes(folder, router, da, dc, a, b, c, ha, hb, hc, ips[1], ips[2], port);
        var before=da.Routes(ids[2]).Max(r=>r.Streak);
        var maintenance=ha.Maintain();
        await Task.Delay(36_000);
        Assert(da.Routes(ids[2]).Any(r=>r.Streak>before),"Background discovery stopped while routes were available");
        hb.Delay=200;hd.Delay=0;
        var old=new[]{new CachedRoute("t",["a","b","t"],100,App.Now,5,0,5,true)};
        var measurements=new[]{(Path:new[]{"a","b","t"},Ms:100.0),(Path:new[]{"a","d","t"},Ms:50.0)};
        var round1=RouteCache.Apply(old,"t",measurements);
        var round2=RouteCache.Apply(round1,"t",measurements);
        Assert(round2.Single(r=>r.Primary).Path[1]=="b","Route switched before three checks");
        var round3=RouteCache.Apply(round2,"t",measurements);
        Assert(round3.Single(r=>r.Primary).Path[1]=="d","Did not switch to stable faster route");
        using var cancelled=new CancellationTokenSource();cancelled.Cancel();
        try { using var peer=await router.Connect(ids[2],cancellation:cancelled.Token);throw new Exception("Cancellation ignored"); }
        catch(OperationCanceledException) { }
        Console.WriteLine("PASS: discovery, persisted backups, deadlines, bidirectional routed channels, relay failover, direct recovery, legacy routing, background refresh, hysteresis and cancellation");
        // The OS temp directory is retained for diagnostics; it contains only test identities.
    }

    static async Task WaitUntil(Func<bool> condition)
    {
        using var due = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        while (!condition()) await Task.Delay(100, due.Token);
    }

    static async Task CheckLongLivedRoutes(string folder, RouteTransport router, Store da, Store dc,
        X509Certificate2 a, X509Certificate2 b, X509Certificate2 c, Host ha, Host hb, Host hc, string relayIp, string directIp, int port)
    {
        var source = Certificate.Id(a);
        var target = Certificate.Id(c);
        var fingerprint = Certificate.Fingerprint(c);
        MultiplexPool.SetAddress(source, fingerprint, directIp);
        using var stop = new CancellationTokenSource();
        var recovery = router.MaintainDirectLinks(stop.Token);
        try
        {
            await WaitUntil(() => Peer.HasSession(source, fingerprint, port));
            using (var direct = await router.Connect(target))
            {
                Assert(direct.RouteReady!.Hops!.SequenceEqual(new[] { source, target }), "Traffic did not return to the recovered direct link");
                var request = await RouteTransport.SendTask(direct, new Message("sync", source));
                Assert((await RouteTransport.ReadResult(direct, request.RequestId, TimeSpan.FromSeconds(5))).Type == "sync", "Recovered route did not carry traffic");
            }
            var accepted = ha.Accepted + hc.Accepted;
            using (var reverse = await new RouteTransport(dc, c, port).Connect(source))
            {
                Assert(reverse.Transport == "pnt-route-channel" && reverse.RouteReady!.Hops!.SequenceEqual(new[] { target, source }),
                    "The accepted route did not support reverse traffic");
                var request = await RouteTransport.SendTask(reverse, new Message("sync", target));
                Assert((await RouteTransport.ReadResult(reverse, request.RequestId, TimeSpan.FromSeconds(5))).Type == "sync", "Reverse request failed");
            }
            Assert(ha.Accepted + hc.Accepted == accepted, "Reverse route created a new physical connection");
        }
        finally { stop.Cancel(); await recovery; }

        // A-C is unreachable again. Warm both relay legs before sending the next routed request.
        MultiplexPool.SetAddress(source, fingerprint, "127.0.0.9");
        MultiplexPool.CloseLocal(target);
        await WaitUntil(() => !Peer.HasSession(source, fingerprint, port));
        var relay = Certificate.Id(b);
        using (await Peer.Connect(relayIp, Certificate.Fingerprint(b), a, port: port)) { }
        using (await Peer.Connect(directIp, fingerprint, b, port: port)) { }
        da.ChangeRoutes(target, _ => [new(target, [source, relay, target], 1, App.Now, 1, 0, 1, true)]);
        var relayConnections = hb.Accepted + hc.Accepted;
        using (var failedOver = await router.Connect(target))
        {
            Assert(failedOver.RouteReady!.Hops!.SequenceEqual(new[] { source, relay, target }), "The existing relay links did not carry traffic after the break");
            var request = await RouteTransport.SendTask(failedOver, new Message("sync", source));
            Assert((await RouteTransport.ReadResult(failedOver, request.RequestId, TimeSpan.FromSeconds(5))).Type == "sync", "Relayed response failed");
        }
        Assert(hb.Accepted + hc.Accepted == relayConnections, "Failover reopened either live relay link");

        const string legacyIp = "127.0.0.5";
        using var legacyIdentity = Certificate.Load(Path.Combine(folder, "legacy.pfx"));
        var legacy = Certificate.Id(legacyIdentity);
        var legacyFingerprint = Certificate.Fingerprint(legacyIdentity);
        da.Put(new Node(legacy, "legacy", legacyIp, legacyFingerprint, App.Now));
        using var legacyHost = new Host(da, legacyIdentity, legacyIp, 0, port, legacy: true);
        legacyHost.Start();
        using (await Peer.Connect(legacyIp, legacyFingerprint, a, port: port)) { }
        using var fallback = await router.Connect(legacy);
        Assert(fallback.RouteReady?.Name is null && fallback.Transport != "pnt-route-channel", "The newer service forced the channel protocol on a legacy peer");
        var sync = await RouteTransport.SendTask(fallback, new Message("sync", source));
        Assert((await RouteTransport.ReadResult(fallback, sync.RequestId, TimeSpan.FromSeconds(5))).Type == "sync", "Legacy route fallback did not carry the original task");
    }

    static void CheckCacheBookkeeping()
    {
        using var stream = new MemoryStream();
        using var peer = new Peer(stream, "fingerprint", "target") { RouteReady = new Message("ready", Hops: ["source", "target"]) };
        var route = RouteTransport.CompleteOpen(peer, 42, () => throw new SqliteException("Injected cache failure", 5), default);
        Assert(ReferenceEquals(route, peer) && stream.CanWrite && route.RouteReady?.PingMs == 42,
            "Failed persistence discarded a confirmed route");

        using var cancelledStream = new MemoryStream();
        using var cancelledPeer = new Peer(cancelledStream, "fingerprint", "target") { RouteReady = peer.RouteReady };
        using var cancel = new CancellationTokenSource();
        try
        {
            RouteTransport.CompleteOpen(cancelledPeer, 42, () =>
            {
                cancel.Cancel();
                throw new IOException("Injected local store timeout");
            }, cancel.Token);
            throw new Exception("Cancellation was ignored after opening a route");
        }
        catch (OperationCanceledException) { }
        Assert(!cancelledStream.CanWrite, "Cancelled caller leaked the opened channel");

        using var deniedStream = new MemoryStream();
        using var deniedPeer = new Peer(deniedStream, "fingerprint", "target") { RouteReady = peer.RouteReady };
        try
        {
            RouteTransport.CompleteOpen(deniedPeer, 42, () => throw new UnauthorizedAccessException(), default);
            throw new Exception("Authorization failure was ignored");
        }
        catch (UnauthorizedAccessException) { }
        Assert(!deniedStream.CanWrite, "Rejected caller leaked the opened channel");
    }

    static void CheckIncompleteRefresh()
    {
        var now = App.Now;
        var direct = new CachedRoute("target", ["source", "target"], 10, now - 1_000, 5, 1, 3, true);
        var failed = new CachedRoute("target", ["source", "relay", "target"], 15, now - 1_000, 4, 2, 2);
        var omitted = new CachedRoute("target", ["source", "omitted", "target"], 30, now - 2_000, 8, 2, 4);
        var expired = new CachedRoute("target", ["source", "expired", "target"], 1, now - RouteCache.FreshFor - 1_000, 5, 6, 2);
        string[] successful = ["source", "backup", "target"];
        var routes = RouteCache.Apply([direct, failed, omitted], "target", [(successful, 50)], completed: [failed.Path, successful]);

        Assert(routes.Single(item => item.Path.SequenceEqual(direct.Path)) == direct && routes.Single(item => item.Primary) == direct,
            "Scan deadline changed a fresh route that was not measured");
        Assert(routes.Single(item => item.Path.SequenceEqual(failed.Path)) == failed with { Updated = 0, Streak = 0, Failures = 3 },
            "A completed failure must make a route stale");
        Assert(routes.Single(item => item.Path.SequenceEqual(omitted.Path)) == omitted,
            "A fresh route omitted from the selected candidates was invalidated");
        Assert(RouteCache.Apply([expired], "target", [], completed: []).Single() == expired,
            "A skipped stale route must stay expired without counting a failure");
        Assert(routes.Single(item => item.Path.SequenceEqual(successful)) is { Updated: > 0, Ms: 50, Successes: 1, Streak: 1 },
            "Successful probe was not recorded alongside skipped routes");
    }

    static async Task CheckBoundedWriter(string folder)
    {
        using var store = new Store(Path.Combine(folder, "cache-writer.db"));
        var enqueue = typeof(Store).GetMethod("QueueWrite", BindingFlags.Instance | BindingFlags.NonPublic)!
            .MakeGenericMethod(typeof(bool)).CreateDelegate<Func<Func<SqliteConnection, bool>, CancellationToken, Task<bool>>>(store);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        var writer = enqueue(_ =>
        {
            entered.SetResult();
            return release.Wait(TimeSpan.FromSeconds(10));
        }, default);
        Task<bool>[] queued = [];
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(2));
            await Task.Run(() => store.TryChangeRoutes("queued", AddRoute, default)).WaitAsync(TimeSpan.FromSeconds(2));
            // One canceled optional update is already queued behind the held writer.
            queued = Enumerable.Range(0, 255).Select(_ => enqueue(_ => true, default)).ToArray();
            await Task.Run(() => store.TryChangeRoutes("full", AddRoute, default)).WaitAsync(TimeSpan.FromSeconds(2));
            var result = await Task.Run(() => store.Dispatch("ReplaceRoutes", JsonSerializer.SerializeToElement(
                new object?[] { "full", null, AddRoute([]), App.Now + 200 }, App.Json))).WaitAsync(TimeSpan.FromSeconds(2));
            Assert(result is false && !writer.IsCompleted, "An optional route update waited for the saturated writer");
        }
        finally { release.Set(); }
        await Task.WhenAll(queued.Prepend(writer));
        Assert(store.Routes("queued").Count == 0 && store.Routes("full").Count == 0,
            "Route mutations survived their expired write deadlines");
    }

    static List<CachedRoute> AddRoute(List<CachedRoute> old) => [.. old, new CachedRoute("target", ["source", "target"], 10, App.Now, 1, 0, 1)];

    static async Task CheckBusyRpcAndSingleCas(X509Certificate2 cert)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var store = Store.Connect(cert, ((IPEndPoint)listener.LocalEndpoint).Port);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = Serve();
        var busy = Task.Run(() => store.Get("held"));
        try
        {
            await entered.Task.WaitAsync(timeout.Token);
            await Task.Run(() => store.TryChangeRoutes("busy", AddRoute, default)).WaitAsync(TimeSpan.FromSeconds(2));
            Assert(!busy.IsCompleted, "Optional update interrupted the shared peer while the RPC lock was held");
        }
        finally { release.TrySetResult(); }
        Assert(await busy == "held-response", "The in-flight RPC did not survive optional cache bookkeeping");
        await Task.Run(() => store.TryChangeRoutes("racing", AddRoute, default)).WaitAsync(TimeSpan.FromSeconds(2));
        Assert(store.Get("barrier") == "same-peer", "Failed optional CAS replaced an otherwise healthy RPC peer");
        await server;

        async Task Serve()
        {
            using var socket = await listener.AcceptTcpClientAsync(timeout.Token);
            using var peer = await Peer.Accept(socket, cert);
            await ReadRpc(peer, "Get", "held", timeout.Token);
            entered.SetResult();
            await release.Task.WaitAsync(timeout.Token);
            await ReplyRpc(peer, "held-response", timeout.Token);
            await ReadRpc(peer, "Get", "routes:racing", timeout.Token);
            await ReplyRpc(peer, "[]", timeout.Token);
            var replace = await ReadRpc(peer, "ReplaceRoutes", "racing", timeout.Token);
            Assert(replace.StoreData!.Value[1].GetString() == "[]", "Optional CAS did not compare the value actually read");
            await ReplyRpc(peer, false, timeout.Token);
            await ReadRpc(peer, "Get", "barrier", timeout.Token);
            await ReplyRpc(peer, "same-peer", timeout.Token);
        }
    }

    static async Task CheckRpcDeadline(X509Certificate2 cert, bool cancelByCaller)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var store = Store.Connect(cert, ((IPEndPoint)listener.LocalEndpoint).Port);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancellation = new CancellationTokenSource();
        var replacing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = Serve();
        Assert(store.Get("warm") == "ready", "Could not warm the test RPC connection");
        var optional = Task.Run(() => store.TryChangeRoutes("slow", AddRoute, cancellation.Token));
        await replacing.Task.WaitAsync(TimeSpan.FromSeconds(2));
        if (cancelByCaller)
        {
            cancellation.Cancel();
            try
            {
                await optional.WaitAsync(TimeSpan.FromSeconds(2));
                throw new Exception("In-flight optional RPC ignored caller cancellation");
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        }
        else await optional.WaitAsync(TimeSpan.FromSeconds(2));
        Assert(store.Get("reconnect") == "recovered", "Expired optional RPC left a partially used peer in the connection pool");
        await server;

        async Task Serve()
        {
            using (var socket = await listener.AcceptTcpClientAsync(timeout.Token))
            using (var peer = await Peer.Accept(socket, cert))
            {
                await ReadRpc(peer, "Get", "warm", timeout.Token);
                await ReplyRpc(peer, "ready", timeout.Token);
                await ReadRpc(peer, "Get", "routes:slow", timeout.Token);
                var readAt = App.Now;
                await Task.Delay(70, timeout.Token);
                await ReplyRpc(peer, "[]", timeout.Token);
                var replace = await ReadRpc(peer, "ReplaceRoutes", "slow", timeout.Token);
                Assert(replace.StoreData!.Value[3].GetInt64() <= readAt + 250,
                    "CAS created a new deadline after the read");
                replacing.SetResult();
                try
                {
                    Assert(await Peer.Read(peer.Stream, timeout.Token) is null, "Expired RPC kept its interrupted peer open");
                }
                catch (IOException) { }
            }
            using var next = await listener.AcceptTcpClientAsync(timeout.Token);
            using var recovered = await Peer.Accept(next, cert);
            await ReadRpc(recovered, "Get", "reconnect", timeout.Token);
            await ReplyRpc(recovered, "recovered", timeout.Token);
        }
    }

    static async Task<Message> ReadRpc(Peer peer, string operation, string key, CancellationToken token)
    {
        var request = await Peer.Read(peer.Stream, token);
        Assert(request?.Type == LocalStore.RequestType && request.Command == operation &&
            request.StoreData!.Value[0].GetString() == key, $"Expected {operation} for {key}");
        return request!;
    }

    static Task ReplyRpc<T>(Peer peer, T value, CancellationToken token) =>
        Peer.Send(peer.Stream, new Message("local-store-result", StoreData: JsonSerializer.SerializeToElement(value, App.Json)), token);
}
