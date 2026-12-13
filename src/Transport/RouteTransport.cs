using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Data.Sqlite;
using Pnt.Cluster;
using Pnt.Core;

namespace Pnt.Transport;

// Discovery opens control channels only. Application tasks are sent after a route is selected.
sealed class RouteTransport(Store db, X509Certificate2 cert, int controlPort = 442)
{
    readonly SemaphoreSlim topologyGate = new(1, 1);
    internal int ControlPort { get; set; } = controlPort == 0 ? 442 : controlPort;
    long topologyTime;

    readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> scans = new();
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> scanTimes = new();
    readonly Dictionary<string, (double Cost, int Count, long Until)> searches = new();

    public async Task<Peer> Connect(string target, Action<string>? progress = null, CancellationToken cancellation = default)
    {
        cancellation.ThrowIfCancellationRequested();
        var self = Certificate.Id(cert);
        if (target == self)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            limit.CancelAfter(TimeSpan.FromSeconds(8));
            return await OpenPath([self], Guid.NewGuid().ToString("N"), limit.Token);
        }
        if (MultiplexPool.IsService(self))
        {
            var warm = await TryWarmRoute(self, target, reserve: false, progress, cancellation);
            if (warm is not null) return warm;
        }
        else if (await ConnectViaService(self, target, progress, cancellation) is { } routed)
            return routed;
        for (var pass = 0; pass < 3; pass++)
        {
            var members = ActiveMembers();
            var active = members.Select(n => n.Id).ToHashSet();
            if (!active.Contains(self) || !active.Contains(target)) throw new IOException("Узел исключён или недоступен.");
            var policy = new RelayPolicy(members);
            if (pass == 2 && MultiplexPool.IsService(self) &&
                await TryWarmRoute(self, target, reserve: true, progress, cancellation) is { } backup) return backup;
            foreach (var route in db.Routes(target).Where(r => App.Now-r.Updated < RouteCache.FreshFor && r.Path.All(active.Contains)&&(policy.ReserveCount(r.Path)>0)==(pass==2))
                .OrderBy(r=>policy.Rank(r.Path)).ThenByDescending(r=>r.Primary).ThenBy(r=>r.Ms))
            {
                cancellation.ThrowIfCancellationRequested();
                Peer peer;
                try
                {
                    progress?.Invoke("Соединение по маршруту: " + string.Join(" → ", route.Path.Select(Name)));
                    using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                    limit.CancelAfter(TimeSpan.FromSeconds(8));
                    peer = await OpenApplicationPath(route.Path, Guid.NewGuid().ToString("N"), existingOnly: false, limit.Token);
                }
                catch when (!cancellation.IsCancellationRequested)
                {
                    RecordCache(() => db.TryChangeRoutes(target, old => old.Select(r => r.Path.SequenceEqual(route.Path)
                        ? r with { Updated = 0, Failures = r.Failures + 1, Streak = 0, Primary = false } : r).ToList(), cancellation), cancellation);
                    continue;
                }
                return CompleteOpen(peer, route.Ms, () => db.TryChangeRoutes(target, old => old.Select(r => r.Path.SequenceEqual(route.Path)
                    ? r with { Updated = App.Now, Successes = r.Successes + 1, Primary = true } : r with { Primary = false }).ToList(), cancellation), cancellation);
            }
            if (pass == 0)
            {
                progress?.Invoke("Нет свежего маршрута; ожидание поиска...");
                await Refresh(target, cancellation);
            }
        }
        throw new IOException("Нет подтверждённого маршрута к узлу.");
    }

    internal const string LocalRoute = "route-local";

    async Task<Peer?> ConnectViaService(string self, string target, Action<string>? progress, CancellationToken token)
    {
        Peer? local = null;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(22));
        try
        {
            local = await Peer.Connect("127.0.0.1", Certificate.Fingerprint(cert), cert, budget.Token, ControlPort);
            await Peer.Send(local.Stream, new Message(LocalRoute, self, Target: target), budget.Token);
            var result = await Peer.Read(local.Stream, budget.Token);
            // An older local service does not recognize route-local. No application task has been sent yet.
            if (result?.Name != LocalRoute) return null;
            if (result.Type != "ready" || result.RequestId is not { Length: 32 } || result.Hops is not { Length: > 1 } path ||
                path[0] != self || path[^1] != target)
                throw new IOException(result.Error ?? "Маршрут PNT не подтверждён.");
            progress?.Invoke("Соединение по маршруту: " + string.Join(" → ", path.Select(Name)));
            local.RouteReady = result;
            var peer = local;
            local = null;
            return peer;
        }
        finally { local?.Dispose(); }
    }

    async Task<Peer?> TryWarmRoute(string self, string target, bool reserve, Action<string>? progress, CancellationToken token)
    {
        var members = ActiveMembers().ToDictionary(node => node.Id);
        if (!members.ContainsKey(self) || !members.TryGetValue(target, out var remote)) return null;
        var policy = new RelayPolicy(members.Values);
        var known = db.Routes(target).Where(route => route.Updated > 0 && App.Now - route.Updated < RouteCache.FreshFor).ToArray();
        var direct = new[] { self, target };
        var pool = RoutedChannels.Find(self);
        var attempted = new HashSet<string>(StringComparer.Ordinal);
        var warm = await TryPaths(new[] { direct }.Concat(pool?.PathsTo(remote) ?? []).Concat(known.Select(route => route.Path)));
        if (warm is not null) return warm;
        return members.Values.Any(node => node.Id != self && node.Id != target && Peer.HasSession(self, node.Cert, ControlPort))
            ? await TryPaths(RoutePlanner.Paths(db, self, target)) : null;

        async Task<Peer?> TryPaths(IEnumerable<string[]> choices)
        {
            var paths = choices.Where(path => path.Length >= 2 && path[0] == self && path[^1] == target && path.All(members.ContainsKey))
                .Where(path => (policy.ReserveCount(path) != 0) == reserve)
                .Where(path => pool?.HasPath(path, remote.Cert) == true || Peer.HasSession(self, members[path[1]].Cert, ControlPort))
                .OrderBy(policy.Rank).ThenByDescending(path => known.Any(route => route.Primary && route.Path.SequenceEqual(path)));
            foreach (var path in paths)
            {
                token.ThrowIfCancellationRequested();
                if (!attempted.Add(string.Join('/', path))) continue;
                try
                {
                    using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                    limit.CancelAfter(TimeSpan.FromSeconds(3));
                    var peer = await OpenApplicationPath(path, Guid.NewGuid().ToString("N"), existingOnly: true, limit.Token);
                    try
                    {
                        progress?.Invoke("Соединение по маршруту: " + string.Join(" → ", path.Select(node => members[node].Name)));
                        peer.RouteReady = peer.RouteReady! with { PingMs = known.FirstOrDefault(route => route.Path.SequenceEqual(path))?.Ms };
                        return peer;
                    }
                    catch { peer.Dispose(); throw; }
                }
                catch (Exception error) when (!token.IsCancellationRequested && error is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException) { }
            }
            token.ThrowIfCancellationRequested();
            return null;
        }
    }

    internal static Peer CompleteOpen(Peer peer, double latency, Action recordSuccess, CancellationToken cancellation)
    {
        try
        {
            RecordCache(recordSuccess, cancellation);
            peer.RouteReady = peer.RouteReady! with { PingMs = latency };
            return peer;
        }
        catch
        {
            peer.Dispose();
            throw;
        }
    }

    static void RecordCache(Action record, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        try { record(); }
        // The cache describes the route and has no bearing on an already authenticated channel.
        catch (Exception error) when (error is IOException or SqliteException or InvalidOperationException) { }
        cancellation.ThrowIfCancellationRequested();
    }

    internal Task<Peer> OpenApplicationPath(string[] path, string requestId, bool existingOnly, CancellationToken token)
    {
        var pool = RoutedChannels.Find(Certificate.Id(cert));
        if (pool is not null && path.Length > 1 && !HasRevokedHop(path) && ResolveActive(path[^1]) is { } target)
            return pool.Open(path, target, requestId, existingOnly,
                (offer, cancellation) => OpenPath(path, requestId, cancellation, offer), token);
        return OpenPath(path, requestId, token, existingOnly ? RoutedChannels.WarmRoute : null);
    }

    async Task<Peer> OpenPath(string[] path, string requestId, CancellationToken token, string? offer = null)
    {
        var self = Certificate.Id(cert);
        if (HasRevokedHop(path)) throw new IOException("Маршрут проходит через исключённый узел.");
        var next = ResolveActive(!MultiplexPool.IsService(self) || path.Length == 1 ? self : path[1]) ??
            throw new IOException("Узел исключён.");
        Peer? peer = null;
        try
        {
            peer = RoutedChannels.ExistingOnly(offer)
                ? await Peer.OpenExisting(self, next.Cert, token, ControlPort) ?? throw new IOException("Прямой канал PNT закрыт.")
                : await Peer.Connect(next.Id == self ? "127.0.0.1" : next.Ip, next.Cert, cert, token, ControlPort);
            await Peer.Send(peer.Stream, new Message("route-open", self, Name: offer, Target: path[^1], Hops: path,
                RequestId: requestId, Deadline: App.Now+20_000)).WaitAsync(token);
            var reply = await Peer.Read(peer.Stream).WaitAsync(token);
            if (reply?.Type != "ready" || reply.RequestId != requestId || reply.Hops is null || !reply.Hops.SequenceEqual(path))
                throw new IOException(reply?.Error ?? "Маршрут не подтверждён.");
            if (HasRevokedHop(path)) throw new IOException("Маршрут проходит через исключённый узел.");
            peer.RouteReady = reply with { PingMs = path.Length==1?0:null };
            return peer;
        }
        catch { peer?.Dispose(); throw; }
    }

    public async Task Refresh(string target, CancellationToken cancellation = default)
    {
        var gate = scans.GetOrAdd(target, _ => new SemaphoreSlim(1,1));
        await gate.WaitAsync(cancellation);
        try
        {
            if (scanTimes.TryGetValue(target, out var scanned) && App.Now-scanned<10_000) return;
            if (ResolveActive(target) is null) return;
            await RefreshTopology(cancellation);
            var self = Certificate.Id(cert);
            var discovered = await Search(new Message("route-search", self, Target: target, Hops: [],
                RequestId: Guid.NewGuid().ToString("N"), Deadline: App.Now+10_000, PingMs: 0));
            var members = ActiveMembers().ToDictionary(n => n.Id);
            var policy = new RelayPolicy(members.Values);
            var paths = policy.KeepBackup(discovered.Concat(RoutePlanner.Paths(db,self,target))
                .Where(path => path.All(members.ContainsKey)).DistinctBy(p => string.Join("/",p)).OrderBy(policy.Rank),p=>p,48).ToArray();
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            budget.CancelAfter(TimeSpan.FromSeconds(15));
            using var slots = new SemaphoreSlim(8);
            var measured = await Task.WhenAll(paths.Select(async path =>
            {
                var entered = false;
                try
                {
                    await slots.WaitAsync(budget.Token); entered=true;
                    using var peer = await OpenPath(path, Guid.NewGuid().ToString("N"), budget.Token,
                        RoutedChannels.Find(self)?.MaintainsDirectLinks == true ? RoutedChannels.WarmRoute : null);
                    return (Path: path, Ms: (double?)await LatencyProbe.Measure(peer,self,target,budget.Token,1));
                }
                // The shared scan deadline does not establish that this path is unavailable.
                catch (OperationCanceledException) when (budget.IsCancellationRequested) { return (Path: path, Ms: (double?)null); }
                catch { return (Path: path, Ms: (double?)double.PositiveInfinity); }
                finally { if(entered) slots.Release(); }
            }));
            cancellation.ThrowIfCancellationRequested();
            members = ActiveMembers().ToDictionary(n => n.Id);
            var eligible = measured.Where(probe => probe.Path.All(members.ContainsKey)).ToArray();
            db.ChangeRoutes(target, old => RouteCache.Apply(old.Where(route => route.Path.All(members.ContainsKey)), target,
                eligible.Where(probe => probe.Ms is { } ms && double.IsFinite(ms)).Select(probe => (probe.Path, probe.Ms.GetValueOrDefault())),
                n => members.TryGetValue(n, out var member) && member.BehindNat,
                n => members.TryGetValue(n, out var member) && !member.RelayEnabled,
                completed: eligible.Where(probe => probe.Ms.HasValue).Select(probe => probe.Path)));
            scanTimes[target] = App.Now;
        }
        finally { gate.Release(); }
    }

    // Bounded flooding: paths travel with the request and replies return on the same streams.
    public async Task<string[][]> Search(Message request)
    {
        var self=Certificate.Id(cert); var path=request.Hops ?? [];
        var members = ActiveMembers().Select(node => node.Id).ToHashSet();
        if (!members.Contains(self) || request.Target is null || !members.Contains(request.Target) || !path.All(members.Contains)) return [];
        if (!MultiplexPool.IsService(self))
        {
            using var local = await Peer.Connect("127.0.0.1", Certificate.Fingerprint(cert), cert, port: ControlPort);
            await Peer.Send(local.Stream, request with { Id = self, Hops = [] });
            var found = await Peer.Read(local.Stream).WaitAsync(TimeSpan.FromSeconds(12));
            var active = ActiveMembers().Select(node => node.Id).ToHashSet();
            return found?.Type == "route-found" && found.RequestId == request.RequestId
                ? (found.Routes ?? []).Where(route => route.All(active.Contains)).ToArray() : [];
        }
        if(request.RequestId is not {Length:32} ||
            path.Contains(self) || path.Length>8 || request.Deadline<=App.Now || request.Deadline>App.Now+15_000) return [];
        var cost=request.PingMs ?? 0;
        if(!double.IsFinite(cost) || cost<0) return [];
        lock(searches)
        {
            foreach(var expired in searches.Where(p => p.Value.Until<App.Now).Select(p=>p.Key).ToArray()) searches.Remove(expired);
            var key=request.RequestId+request.Target;
            if(searches.TryGetValue(key,out var old) && (old.Cost<=cost || old.Count>=2)) return [];
            searches[key]=(cost,old.Count+1,request.Deadline);
        }
        path=path.Append(self).ToArray();
        if(request.Target==self) return [path];
        using var budget=new CancellationTokenSource(TimeSpan.FromMilliseconds(Math.Max(1,request.Deadline-App.Now)));
        using var slots=new SemaphoreSlim(8);
        var replies=await Task.WhenAll(RoutePlanner.Candidates(db,self,request.Target,path)
            .Where(next => members.Contains(next.Id))
            .OrderBy(n=>n.Id==request.Target?0:1).ThenBy(n=>n.RelayEnabled?0:1).ThenBy(n=>n.BehindNat?1:0).ThenBy(_=>Random.Shared.Next()).Select(async next =>
        {
            var entered=false;
            try
            {
                await slots.WaitAsync(budget.Token);entered=true;
                if (ResolveActive(next.Id) is not { } current) return [];
                var watch=Stopwatch.StartNew();
                using var peer = await OpenKnownLink(self, current, budget.Token);
                if (peer is null) return [];
                await Peer.Send(peer.Stream,request with {Id=self,Hops=path,PingMs=cost+watch.Elapsed.TotalMilliseconds}).WaitAsync(budget.Token);
                var reply=await Peer.Read(peer.Stream).WaitAsync(budget.Token);
                return reply?.Type=="route-found" && reply.RequestId==request.RequestId ? reply.Routes ?? [] : Array.Empty<string[]>();
            }
            catch { return Array.Empty<string[]>(); }
            finally {if(entered) slots.Release();}
        }));
        var available = ActiveMembers();
        var activeMembers = available.Select(node => node.Id).ToHashSet();
        var policy = new RelayPolicy(available);
        return policy.KeepBackup(replies.SelectMany(p=>p).Where(p=>p.Length<=10 && p.Length>=path.Length && p.Take(path.Length).SequenceEqual(path) &&
            p[^1]==request.Target && p.Distinct().Count()==p.Length && p.All(activeMembers.Contains))
            .DistinctBy(p=>string.Join("/",p)).OrderBy(policy.Rank).ThenBy(p=>p.Length),p=>p,8).ToArray();
    }

    public static async Task<Message> SendTask(Peer peer, Message task, int startWithinSeconds = 20)
    {
        var request = task with { RequestId = peer.RouteReady!.RequestId, Deadline = App.Now + startWithinSeconds * 1000L };
        await Peer.Send(peer.Stream, request).WaitAsync(TimeSpan.FromSeconds(8));
        return request;
    }

    public static async Task<Message> ReadResult(Peer peer, string? requestId, TimeSpan timeout, CancellationToken token = default)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(timeout);
        var result = await Peer.Read(peer.Stream).WaitAsync(budget.Token) ?? throw new IOException("Соединение закрыто без результата.");
        if (result.RequestId != requestId) throw new IOException("Ответ относится к другому запросу.");
        return result;
    }

    internal async Task RefreshTopology(CancellationToken token)
    {
        await topologyGate.WaitAsync(token);
        try
        {
            if (App.Now - topologyTime < 5_000) return;
            topologyTime = App.Now;
            var self = Certificate.Id(cert);
            var members = ActiveMembers();
            if (!members.Any(node => node.Id == self)) return;
            if (!MultiplexPool.IsService(self))
            {
                using var local = await Peer.Connect("127.0.0.1", Certificate.Fingerprint(cert), cert, token, ControlPort);
                await Peer.Send(local.Stream, new Message("route-info", self)).WaitAsync(TimeSpan.FromSeconds(5), token);
                var reply = await Peer.Read(local.Stream).WaitAsync(TimeSpan.FromSeconds(5), token);
                foreach (var link in reply?.Links ?? []) db.PutLink(link);
                return;
            }
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(TimeSpan.FromSeconds(8));
            using var slots = new SemaphoreSlim(8);
            await Task.WhenAll(members.Where(n => n.Id != self).Select(async node =>
            {
                var entered = false;
                try
                {
                    await slots.WaitAsync(limit.Token); entered = true;
                    if (ResolveActive(node.Id) is not { } current) return;
                    using var peer = await OpenKnownLink(self, current, limit.Token);
                    if (peer is null) return;
                    await Peer.Send(peer.Stream, new Message("route-info", self)).WaitAsync(limit.Token);
                    var reply = await Peer.Read(peer.Stream).WaitAsync(limit.Token);
                    if (reply?.Type == "route-info")
                    {
                        foreach (var ping in reply.Links ?? reply.Pings ?? []) db.PutLink(ping);
                    }
                    if (ResolveActive(node.Id) is not { } measuredNode) return;
                    using var measurement = await OpenKnownLink(self, measuredNode, limit.Token);
                    if (measurement is null) return;
                    var ms=await LatencyProbe.Measure(measurement,self,node.Id,limit.Token);
                    db.PutLink(new PingReport(self,node.Id,ms,App.Now,true,[self,node.Id]));
                }
                catch { }
                finally { if (entered) slots.Release(); }
            }));
        }
        finally { topologyGate.Release(); }
    }

    internal async Task MaintainDirectLinks(CancellationToken token)
    {
        var self = Certificate.Id(cert);
        using var maintenance = RoutedChannels.Find(self)?.MaintainLinks();
        var pending = new Dictionary<string, (long NextTry, int Failures)>();
        using var parallel = new SemaphoreSlim(4);
        long nextLog = 0;
        try
        {
            while (!token.IsCancellationRequested)
            {
                try { await Reconnect(); }
                catch (Exception error) when (!token.IsCancellationRequested && error is IOException or SqliteException or InvalidOperationException)
                {
                    if (Environment.TickCount64 >= nextLog)
                    {
                        Console.Error.WriteLine("pnt: direct links: " + error.GetBaseException().Message);
                        nextLog = Environment.TickCount64 + 30_000;
                    }
                }
                await Task.Delay(2_000, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }

        async Task Reconnect()
        {
            var members = ActiveMembers();
            if (!members.Any(node => node.Id == self)) return;
            var peers = members.Where(node => node.Id != self).ToArray();
            var missing = peers.Where(node => !Peer.HasSession(self, node.Cert, ControlPort)).ToArray();
            var missingKeys = missing.Select(node => node.Cert).ToHashSet(StringComparer.Ordinal);
            foreach (var fingerprint in pending.Keys.Where(key => !missingKeys.Contains(key)).ToArray()) pending.Remove(fingerprint);

            var now = Environment.TickCount64;
            var attempts = await Task.WhenAll(missing.Where(node => pending.GetValueOrDefault(node.Cert).NextTry <= now).Select(async node =>
            {
                await parallel.WaitAsync(token);
                try
                {
                    if (Peer.HasSession(self, node.Cert, ControlPort)) return (node.Cert, Connected: true);
                    using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                    limit.CancelAfter(TimeSpan.FromSeconds(7));
                    using var link = await Peer.Connect(node.Ip, node.Cert, cert, limit.Token, ControlPort);
                    return (node.Cert, Connected: Peer.HasSession(self, node.Cert, ControlPort));
                }
                catch (Exception error) when (!token.IsCancellationRequested && error is IOException or OperationCanceledException or
                    System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException or InvalidOperationException)
                { return (node.Cert, Connected: false); }
                finally { parallel.Release(); }
            }));
            foreach (var attempt in attempts)
            {
                if (attempt.Connected) { pending.Remove(attempt.Cert); continue; }
                var failures = Math.Min(4, pending.GetValueOrDefault(attempt.Cert).Failures + 1);
                pending[attempt.Cert] = (Environment.TickCount64 + (2_000 << failures) + Random.Shared.Next(0, 1_000), failures);
            }
        }
    }

    Task<Peer?> OpenKnownLink(string self, Node remote, CancellationToken token) =>
        RoutedChannels.Find(self)?.MaintainsDirectLinks == true
            ? Peer.OpenExisting(self, remote.Cert, token, ControlPort)
            : OpenLegacyLink(remote, token);

    async Task<Peer?> OpenLegacyLink(Node remote, CancellationToken token) =>
        await Peer.Connect(remote.Ip, remote.Cert, cert, token, ControlPort);

    Node[] ActiveMembers()
    {
        var revoked = CoordinatorRevocations.Load(db).Select(record => (record.Decision.Node, record.Decision.Fingerprint)).ToHashSet();
        return db.Nodes().Where(node => !node.Removed && !revoked.Contains((node.Id, node.Cert))).ToArray();
    }

    Node? ResolveActive(string id) => db.Resolve(id) is { Removed: false } node && node.Id == id &&
        !CoordinatorRevocations.Contains(db, node) ? node : null;

    internal bool HasRevokedHop(string[] path)
    {
        var revoked = CoordinatorRevocations.Load(db).Where(record => path.Contains(record.Decision.Node))
            .Select(record => record.Decision).ToArray();
        if (revoked.Length == 0) return false;
        var members = db.Nodes().ToDictionary(node => node.Id);
        return revoked.Any(decision => !members.TryGetValue(decision.Node, out var node) || decision.Fingerprint == node.Cert);
    }

    string Name(string id) => db.Resolve(id)?.Name ?? id;
}
