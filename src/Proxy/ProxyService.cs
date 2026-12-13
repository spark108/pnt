using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Tap;
using Pnt.Transport;

namespace Pnt.Proxy;

sealed class ProxyService(Store db, X509Certificate2 certificate, ProxyService.Runtime? testRuntime = null)
{
    internal sealed record Runtime(Func<ProxyPlan, CancellationToken, Task<ProxyRuntime>> Start, string LegacyHostsFile, TimeSpan RetryInterval,
        Func<IPAddress[]>? ProtectedAddresses = null);
    readonly string self = Certificate.Id(certificate);
    readonly RouteTransport routing = new(db, certificate);
    internal TapService? Tap { get; set; }
    internal Func<string, JsonElement?, CancellationToken, Task<JsonElement?>>? SubmitSettingsOperation { get; set; }
    readonly SemaphoreSlim mutations = new(1, 1);
    readonly Channel<bool> groupRefresh = Channel.CreateBounded<bool>(1);
    internal Action? GroupChanged { get; set; }
    internal void RefreshGroups() => groupRefresh.Writer.TryWrite(true);
    readonly ProxyPlan.DomainAddresses domainAddresses = new();
    readonly SemaphoreSlim sessions = new(256, 256);
    readonly ConcurrentDictionary<Channel<ProxyEvent>, byte> traces = new();
    readonly ConcurrentDictionary<string, (ProxyEvent Event, ProxyTransfer.Counters Counters)> active = new();
    ProxyRuntime? runtime;
    ProxySettings? applied;
    string? failure;
    bool initialized;

    internal async Task Run(CancellationToken token)
    {
        try
        {
            var interval = testRuntime?.RetryInterval ?? TimeSpan.FromSeconds(15);
            do
            {
                await mutations.WaitAsync(token);
                try { await Apply(Effective(ProxyControl.Read(db), db.ProxyGroupSnapshot()), token); }
                catch (Exception e) when (e is not OperationCanceledException || !token.IsCancellationRequested) { RecordFailure(e); }
                finally { mutations.Release(); }
                using var wait = CancellationTokenSource.CreateLinkedTokenSource(token);
                wait.CancelAfter(interval);
                try { await groupRefresh.Reader.ReadAsync(wait.Token); }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            } while (!token.IsCancellationRequested);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            await mutations.WaitAsync();
            try
            {
                await Stop();
                if (testRuntime is null) await ProxyBindConfiguration.Clear(CancellationToken.None);
            }
            catch (Exception e) { RecordFailure(e); }
            finally { mutations.Release(); }
        }
    }

    void RecordFailure(Exception error)
    {
        var message = error.Message;
        if (failure != message) Console.Error.WriteLine("pnt: proxy: " + message);
        failure = message;
    }

    internal async Task Control(Stream stream, Message request, CancellationToken token)
    {
        if (request.Command == "trace")
        {
            await Trace(stream, request, token);
            return;
        }
        Message response;
        try
        {
            object status = request.Command switch
            {
                "dns-bind" => await BindConfiguration(token),
                { } command when command.StartsWith("group-", StringComparison.Ordinal) => await GroupCommand(request, token),
                _ => await Command(request, token)
            };
            response = new Message("proxy-result", RequestId: request.RequestId, StoreData: JsonSerializer.SerializeToElement(status, App.Json));
        }
        catch (Exception e) when (e is not OperationCanceledException || !token.IsCancellationRequested)
        {
            response = new Message("proxy-result", RequestId: request.RequestId, Error: e.Message);
        }
        await Peer.Send(stream, response, token);
    }

    async Task<string> BindConfiguration(CancellationToken token)
    {
        if (!OperatingSystem.IsLinux()) throw new IOException("Интеграция с BIND доступна только на Linux.");
        var external = ProxyDnsPolicy.ReadExternalSettings();
        if (external is null && await ProxyBindConfiguration.Detect(explicitPort: false, token) is not null)
            external = ProxyDnsPolicy.DefaultBindSettings();
        if (external is null)
            throw new IOException("BIND не обнаружен. Для ручной настройки задайте PNT_PROXY_DNS_PORT в /etc/default/pnt.");
        await mutations.WaitAsync(token);
        try
        {
            var settings = Effective(ProxyControl.Read(db), db.ProxyGroupSnapshot());
            return ProxyDnsPolicy.BindConfiguration(Plan(settings), external);
        }
        finally { mutations.Release(); }
    }

    internal async Task<ProxyStatus> Command(Message request, CancellationToken token, bool ignoreExisting = true)
    {
        if (!ProxyControl.ChangesSettings(request.Command)) return await ApplyCommand(request, token, ignoreExisting);
        if (request.Type != ProxyControl.Local)
            throw new UnauthorizedAccessException("Изменение прокси другого узла разрешает координатор PNT.");
        if (CoordinatorState.Load(db) is null) return await ApplyCommand(request, token, ignoreExisting);
        var submit = SubmitSettingsOperation ?? throw new IOException("Служба координации изменений PNT недоступна.");
        var change = new ProxySettingsChange(request.Command!, request.Name, request.Via, ignoreExisting);
        var result = await submit(ProxyControl.SettingsOperation, JsonSerializer.SerializeToElement(change, App.Json), token);
        var state = result?.Deserialize<ProxyStatus>(App.Json) ?? throw new IOException("Нет состояния проксирования.");
        return state with { Rules = (await ApplyCommand(new(ProxyControl.Local, Command: "status"), token, true)).Rules };
    }

    internal async Task<JsonElement?> ApplyCoordinatedSettings(JsonElement? payload, CancellationToken token)
    {
        if (payload?.Deserialize<ProxySettingsChange>(App.Json) is not { } change || !ProxyControl.ChangesSettings(change.Action) ||
            (change.Action is "enable" or "disable" ? change.Destination is not null || change.Exit is not null :
                string.IsNullOrWhiteSpace(change.Destination) || string.IsNullOrWhiteSpace(change.Exit)))
            throw new ArgumentException("Некорректное поручение PNT для прокси.");
        var status = await ApplyCommand(new(ProxyControl.Local, self, Target: self, Name: change.Destination, Via: change.Exit, Command: change.Action),
            token, change.IgnoreExisting);
        if (status.Error is { } error) throw new IOException(error);
        return JsonSerializer.SerializeToElement(status with { Rules = [] }, App.Json);
    }

    async Task<ProxyStatus> ApplyCommand(Message request, CancellationToken token, bool ignoreExisting)
    {
        await mutations.WaitAsync(token);
        try
        {
            var settings = ProxyControl.Read(db);
            var next = Change(settings, request, ignoreExisting);
            if (next != settings)
            {
                if (next.Enabled) _ = Plan(next);
                db.Set(ProxyControl.StateKey, JsonSerializer.Serialize(next, App.Json));
            }
            var groups = db.ProxyGroupSnapshot();
            var effective = Effective(next, groups);
            if (request.Command is "enable" or "disable" or "add" or "remove" || next != settings)
            {
                try { await Apply(effective, token); }
                catch (Exception e) when (e is not OperationCanceledException || !token.IsCancellationRequested) { RecordFailure(e); }
            }
            return new ProxyStatus(next.Enabled, runtime is { Running: true } activeRuntime ? activeRuntime.Plan.DestinationCount : 0,
                [.. next.Rules, .. ProxyGroups.Rows(groups, self)], failure,
                effective.Rules.Select(rule => rule.Destination).Distinct().Count());
        }
        finally { mutations.Release(); }
    }

    internal async Task<ProxyGroup> GroupCommand(Message request, CancellationToken token)
    {
        var action = request.Command;
        if (action is not ("group-create" or "group-remove" or "group-address-add" or "group-address-remove" or "group-address-list" or
            "group-node-add" or "group-node-remove" or "group-node-list" or "group-node-up" or "group-node-down") || request.Name is null)
            throw new ArgumentException("Неизвестная команда группы прокси.");
        var name = ProxyGroups.Name(request.Name);
        await mutations.WaitAsync(token);
        try
        {
            if (db.Get("cluster") is null || db.Get("left") == "1" || db.Self()?.Removed != false)
                throw new IOException("Узел не состоит в активном кластере.");
            if (action is "group-address-list" or "group-node-list")
                return ProxyGroups.Change(ProxyGroups.Find(db.ProxyGroupSnapshot(), name), name, action, self, [], self, null);

            var target = self;
            string? exit = null;
            string[] addresses = [];
            if (action.StartsWith("group-node-", StringComparison.Ordinal))
            {
                target = ResolveGroupNode(request.Target ?? self, action != "group-node-add");
                exit = ResolveGroupNode(request.Via, action != "group-node-add");
                if (target == exit) throw new ArgumentException("Выберите другой узел PNT в качестве выхода.");
            }
            if (action is "group-address-add" or "group-address-remove")
            {
                var input = request.Host ?? throw new ArgumentException("Укажите адрес.");
                addresses = action == "group-address-add" ? ProxyControl.NormalizeList(input) : [ProxyControl.Normalize(input)];
                if (action == "group-address-add" && !addresses.All(address => ProxyPlan.AllowsGroupDestination(address, [], true)))
                    throw new ArgumentException("Адрес пересекается со служебной или зарезервированной подсетью.");
            }
            ProxyGroup? result = null;
            if (db.ChangeProxyGroups(groups =>
            {
                var old = ProxyGroups.Find(groups, name);
                result = ProxyGroups.Change(old, name, action, self, addresses, target, exit);
                return result == old ? null : [.. groups.Where(group => group != old), result];
            }))
            {
                RefreshGroups();
                GroupChanged?.Invoke();
            }
            return result!;
        }
        finally { mutations.Release(); }
    }

    string ResolveGroupNode(string? value, bool allowRemoved)
    {
        if (value is not null && db.Resolve(value) is { } node) return node.Id;
        if (allowRemoved && ProxyGroups.NodeId(value)) return value!;
        throw new ArgumentException("Узел PNT не найден.");
    }

    ProxySettings Effective(ProxySettings local, ProxyGroup[] groups)
    {
        var assigned = groups.Where(group => !group.Removed && group.Targets.Any(target => target.Node == self && target.Exits.Length > 0))
            .OrderBy(group => group.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        if (assigned.Length == 0) return local;
        var destinations = local.Rules.Select(rule => rule.Destination).ToHashSet(StringComparer.Ordinal);
        var rules = local.Rules.ToList();
        var protectedAddresses = ProtectedAddresses();
        foreach (var group in assigned)
        {
            var exits = group.Targets.Single(target => target.Node == self).Exits;
            foreach (var entry in group.Addresses.Where(entry => !entry.Removed).OrderBy(entry => entry.Destination, StringComparer.Ordinal))
                if (ProxyPlan.AllowsGroupDestination(entry.Destination, protectedAddresses, Socket.OSSupportsIPv6) && destinations.Add(entry.Destination))
                    rules.AddRange(exits.Select((exit, index) => new ProxyRule(entry.Destination, exit, index + 1)));
        }
        return local with { Rules = [.. rules] };
    }

    ProxySettings Change(ProxySettings settings, Message request, bool ignoreExisting)
    {
        if (request.Command is "status" or "list") return settings;
        if (request.Command == "disable") return settings with { Enabled = false };
        if (db.Get("cluster") is null || db.Get("left") == "1" || db.Self()?.Removed != false)
            throw new IOException("Узел не состоит в активном кластере.");
        if (request.Command == "enable") return settings with { Enabled = true };
        if (request.Command is not ("add" or "remove" or "priority-up" or "priority-down") || request.Name is null || request.Via is null)
            throw new ArgumentException("Неверное правило проксирования.");
        var exit = db.Resolve(request.Via)?.Id ?? (request.Command == "add" ? null : request.Via);
        if (exit is null || exit == self) throw new ArgumentException("Выберите другой узел PNT в качестве выхода.");
        if (request.Command == "add") return AddRules(settings, ProxyControl.NormalizeList(request.Name), exit, ignoreExisting);
        var destination = ProxyControl.Normalize(request.Name);
        var rules = settings.Rules;
        var index = Array.FindIndex(rules, rule => rule.Destination == destination && rule.Exit == exit);
        if (index < 0) throw new ArgumentException("Такое правило проксирования не найдено.");
        var selected = rules[index];
        if (request.Command == "remove")
        {
            var remaining = rules.Where(rule => rule != selected).Select(rule => rule.Destination == destination && rule.Priority > selected.Priority
                ? rule with { Priority = rule.Priority - 1 } : rule).ToArray();
            return settings with { Rules = remaining };
        }
        var priorityToSwap = selected.Priority + (request.Command == "priority-up" ? -1 : 1);
        var adjacent = Array.FindIndex(rules, rule => rule.Destination == destination && rule.Priority == priorityToSwap);
        if (adjacent < 0) return settings;
        var updated = rules.ToArray();
        updated[adjacent] = selected with { Priority = priorityToSwap };
        updated[index] = rules[adjacent] with { Priority = selected.Priority };
        return settings with { Rules = updated };
    }

    ProxySettings AddRules(ProxySettings settings, string[] destinations, string exit, bool ignoreExisting)
    {
        var existing = settings.Rules.ToLookup(rule => rule.Destination, StringComparer.Ordinal);
        var added = new List<ProxyRule>();
        foreach (var destination in destinations)
        {
            var exits = existing[destination];
            if (exits.Any(rule => rule.Exit == exit))
            {
                if (ignoreExisting) continue;
                throw new ArgumentException($"Узел выхода уже добавлен для назначения {destination}.");
            }
            added.Add(new(destination, exit, exits.Count() + 1));
        }
        if (added.Count == 0) return settings;
        var rules = settings.Rules.Concat(added).OrderBy(rule => rule.Destination, StringComparer.Ordinal).ToArray();
        if (!settings.Enabled) _ = new ProxyPlan(rules, ProtectedAddresses());
        return settings with { Rules = rules };
    }

    IPAddress[] ProtectedAddresses() => testRuntime?.ProtectedAddresses?.Invoke() ?? ProxyPlan.ProtectedAddresses(db, Tap?.ProxyPort);

    ProxyPlan Plan(ProxySettings settings) => new(settings.Rules, ProtectedAddresses(), Socket.OSSupportsIPv6);

    async Task Apply(ProxySettings settings, CancellationToken token)
    {
        if (initialized && applied is not null && applied.Enabled == settings.Enabled && applied.Rules.SequenceEqual(settings.Rules) &&
            (runtime is { Running: true } || (!settings.Enabled || settings.Rules.Length == 0) && runtime is null)) return;
        if (settings.Enabled && applied is not null && runtime is { Running: true } activeRuntime &&
            applied.Rules.Select(rule => rule.Destination).ToHashSet(StringComparer.Ordinal).SetEquals(settings.Rules.Select(rule => rule.Destination)))
        {
            // The installed routes and DNS policy depend only on the destinations.
            activeRuntime.UpdatePlan(new ProxyPlan(settings.Rules, ProtectedAddresses(), Socket.OSSupportsIPv6, domainAddresses));
            applied = settings;
            failure = null;
            return;
        }
        applied = null;
        await Stop();
        if (testRuntime is null && (!settings.Enabled || settings.Rules.All(rule => ProxyControl.Network(rule.Destination) is not null)))
            await ProxyBindConfiguration.Clear(token);
        if (!initialized && db.Get(ProxyControl.StateKey) is not null)
            await ProxyLegacyHosts.Remove(testRuntime?.LegacyHostsFile, token);
        initialized = true;
        if (settings.Enabled && settings.Rules.Length > 0)
        {
            if (db.Get("cluster") is null || db.Get("left") == "1" || db.Self()?.Removed != false)
                throw new IOException("Для проксирования требуется активное участие в кластере.");
            var plan = new ProxyPlan(settings.Rules, ProtectedAddresses(), Socket.OSSupportsIPv6, domainAddresses);
            runtime = await (testRuntime?.Start(plan, token) ?? ProxyRuntime.Start(this, plan, token));
        }
        applied = settings;
        failure = null;
    }

    async Task Stop()
    {
        var previous = runtime;
        runtime = null;
        if (previous is not null) await previous.DisposeAsync();
        else if (testRuntime is null)
        {
            try { await ProxyDnsPolicy.Cleanup(CancellationToken.None); }
            finally
            {
                await ProxyTapRoutes.CleanupWindows(CancellationToken.None);
                try { await ProxyCapture.CleanupWindows(CancellationToken.None); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                { Console.Error.WriteLine("pnt: proxy legacy adapter: " + e.Message); }
            }
        }
    }

    internal void StartFlow(ProxyEvent entry, ProxyTransfer.Counters counters)
    {
        active[entry.Id] = (entry, counters);
        Log(entry);
    }

    internal void EndFlow(ProxyEvent entry, string? error)
    {
        if (active.TryRemove(entry.Id, out var flow))
            Log(Snapshot(flow, error is null ? "закрытие" : "ошибка") with { Error = error });
    }

    static ProxyEvent Snapshot((ProxyEvent Event, ProxyTransfer.Counters Counters) flow, string state) =>
        flow.Event with { Time = DateTimeOffset.UtcNow, State = state,
            Sent = Interlocked.Read(ref flow.Counters.Sent), Received = Interlocked.Read(ref flow.Counters.Received) };

    internal void Log(ProxyEvent entry)
    {
        Console.Error.WriteLine("pnt: proxy: " + entry);
        foreach (var channel in traces.Keys) channel.Writer.TryWrite(entry);
    }

    async Task Trace(Stream stream, Message request, CancellationToken token)
    {
        var channel = Channel.CreateBounded<ProxyEvent>(new BoundedChannelOptions(512)
        {
            FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true
        });
        traces.TryAdd(channel, 0);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var disconnect = Peer.Read(stream, stop.Token);
        try
        {
            await Peer.Send(stream, new Message("proxy-result", RequestId: request.RequestId), stop.Token);
            foreach (var flow in active.Values) channel.Writer.TryWrite(Snapshot(flow, "передача"));
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
            var tick = timer.WaitForNextTickAsync(stop.Token).AsTask();
            var next = channel.Reader.ReadAsync(stop.Token).AsTask();
            while (true)
            {
                var ready = await Task.WhenAny(disconnect, tick, next);
                if (ready == disconnect) break;
                if (ready == tick)
                {
                    if (!await tick) break;
                    foreach (var flow in active.Values) channel.Writer.TryWrite(Snapshot(flow, "передача"));
                    tick = timer.WaitForNextTickAsync(stop.Token).AsTask();
                    continue;
                }
                await Peer.Send(stream, new Message("proxy-event", StoreData: JsonSerializer.SerializeToElement(await next, App.Json)), stop.Token);
                next = channel.Reader.ReadAsync(stop.Token).AsTask();
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            traces.TryRemove(channel, out _);
            stop.Cancel();
            try { await disconnect; } catch (Exception e) when (e is IOException or OperationCanceledException) { }
        }
    }

    internal async Task<(Peer Peer, ProxyRule Rule)> Connect(ProxyRule[] exits, string host, int port, string protocol,
        CancellationToken token, Action<ProxyRule, string>? failed = null)
    {
        for (var i = 0; i < exits.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var rule = exits[i];
            var hasBackup = i + 1 < exits.Length;
            try { return (await ConnectExit(rule, host, port, protocol, hasBackup, token), rule); }
            catch (Exception e) when (!token.IsCancellationRequested && e is IOException or SocketException or OperationCanceledException or TimeoutException)
            {
                var error = e is OperationCanceledException or TimeoutException
                    ? "Истекло время ожидания ответа узла выхода." : e.GetBaseException().Message;
                failed?.Invoke(rule, error);
                if (!hasBackup) throw;
            }
        }
        throw new IOException("Для назначения не настроены узлы выхода.");
    }

    async Task<Peer> ConnectExit(ProxyRule rule, string host, int port, string protocol, bool hasBackup, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(35));
        using var routeTimeout = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        if (hasBackup) routeTimeout.CancelAfter(TimeSpan.FromSeconds(8));
        var peer = await routing.Connect(rule.Exit, cancellation: routeTimeout.Token);
        try
        {
            var request = await ProxyControl.Send(peer, new Message(ProxyControl.Open, self, Name: rule.Destination,
                Target: rule.Exit, Host: host, Port: port, Command: protocol), certificate, timeout.Token);
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(15), timeout.Token);
            if (reply.Type != "ready") throw new IOException(reply.Error ?? "Выходной узел не открыл соединение.");
            return peer;
        }
        catch { peer.Dispose(); throw; }
    }

    internal async Task Exit(Stream stream, Message request, CancellationToken token)
    {
        var accepted = false;
        var entered = false;
        try
        {
            if (request.Id == self || request.Name is null || request.Host is null || request.Port is < 1 or > 65535 ||
                request.Command is not ("tcp" or "udp") || ProxyControl.Normalize(request.Name) != request.Name ||
                !ProxyControl.Matches(request.Name, request.Host))
                throw new IOException("Назначение соединения не соответствует правилу проксирования.");
            entered = await sessions.WaitAsync(0, token);
            if (!entered) throw new IOException("Слишком много соединений через прокси.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));
            var addresses = IPAddress.TryParse(request.Host, out var direct) ? [direct] :
                await Dns.GetHostAddressesAsync(request.Host, timeout.Token);
            var addressesToTry = addresses.Where(address => runtime?.Plan.Match(address) is null).ToArray();
            if (addressesToTry.Length == 0) throw new IOException("Адрес ресурса не найден или образует петлю проксирования.");

            if (request.Command == "udp")
            {
                using var udp = new UdpClient(addressesToTry[0].AddressFamily);
                udp.Connect(addressesToTry[0], request.Port);
                await Peer.Send(stream, new Message("ready", RequestId: request.RequestId), timeout.Token);
                accepted = true;
                await ProxyTransfer.Udp(
                    async t => (await udp.ReceiveAsync(t)).Buffer,
                    (packet, t) => udp.SendAsync(packet, t).AsTask(),
                    stream, new(), token);
                return;
            }
            using var tcp = Socket.OSSupportsIPv6 ? new TcpClient(AddressFamily.InterNetworkV6) : new TcpClient(AddressFamily.InterNetwork);
            if (Socket.OSSupportsIPv6) tcp.Client.DualMode = true;
            await tcp.ConnectAsync(addressesToTry, request.Port, timeout.Token);
            await Peer.Send(stream, new Message("ready", RequestId: request.RequestId), timeout.Token);
            accepted = true;
            await ProxyTransfer.Tcp(tcp, stream, new(), token);
        }
        catch (Exception e) when (!token.IsCancellationRequested)
        {
            if (!accepted) await Peer.Send(stream, new Message("error", Error: e.GetBaseException().Message, RequestId: request.RequestId), token);
        }
        finally { if (entered) sessions.Release(); }
    }
}

sealed class ProxyRuntime : IAsyncDisposable
{
    readonly ProxyService service;
    readonly CancellationTokenSource stop;
    readonly TcpListener socks = new(IPAddress.Loopback, 0);
    readonly string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    readonly ConcurrentDictionary<long, Task> pending = new();
    ProxyCapture? capture;
    Task accept = Task.CompletedTask;
    long sequence;
    volatile ProxyPlan plan;
    internal ProxyPlan Plan => plan;
    internal void UpdatePlan(ProxyPlan updated) => plan = updated;
    internal bool Running => capture is { Running: true };

    ProxyRuntime(ProxyService service, ProxyPlan plan, CancellationToken token)
    {
        this.service = service;
        this.plan = plan;
        stop = CancellationTokenSource.CreateLinkedTokenSource(token);
    }

    internal static async Task<ProxyRuntime> Start(ProxyService service, ProxyPlan plan, CancellationToken token)
    {
        var runtime = new ProxyRuntime(service, plan, token);
        try
        {
            runtime.socks.Start(64);
            runtime.accept = runtime.Accept();
            var tap = service.Tap?.ProxyPort ?? throw new IOException("Адаптер PNT TAP не готов. Проверьте pnt tap status.");
            runtime.capture = await ProxyCapture.Start(plan, tap, (IPEndPoint)runtime.socks.LocalEndpoint, runtime.password, token);
            return runtime;
        }
        catch
        {
            await runtime.DisposeAsync();
            throw;
        }
    }

    async Task Accept()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var client = await socks.AcceptTcpClientAsync(stop.Token);
                if (pending.Count >= 256) { client.Dispose(); continue; }
                var id = ++sequence;
                var task = Handle(client, stop.Token);
                pending[id] = task;
                _ = task.ContinueWith(completed => pending.TryRemove(id, out _), CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (Exception e) when (stop.IsCancellationRequested && e is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }

    async Task Handle(TcpClient client, CancellationToken token)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(TimeSpan.FromSeconds(8));
                var request = await SocksRequest.Read(stream, password, limit.Token);
                if (request.Command == 3) await Udp(stream, token);
                else if (request.Command == 1) await Tcp(client, request.Endpoint, token);
                else await SocksRequest.Reply(stream, 7, null, token);
            }
            catch (Exception e) when (e is OperationCanceledException or IOException or SocketException) { }
        }
    }

    async Task Tcp(TcpClient client, IPEndPoint destination, CancellationToken token)
    {
        var stream = client.GetStream();
        var plan = Plan;
        if (plan.Match(destination.Address) is not { } match)
        {
            await SocksRequest.Reply(stream, 2, null, token);
            return;
        }
        var opened = false;
        await Transfer(plan.ExitsFor(match.Rule.Destination), match.Host, destination.Port, "tcp", async (peer, counters) =>
        {
            await SocksRequest.Reply(stream, 0, null, token);
            opened = true;
            await ProxyTransfer.Tcp(client, peer, counters, token);
        }, token);
        if (!opened && !token.IsCancellationRequested) await SocksRequest.Reply(stream, 4, null, token);
    }

    async Task Udp(Stream control, CancellationToken token)
    {
        using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var end = CancellationTokenSource.CreateLinkedTokenSource(token);
        end.CancelAfter(TimeSpan.FromSeconds(90));
        var t = end.Token;
        await SocksRequest.Reply(control, 0, (IPEndPoint)socket.Client.LocalEndPoint!, t);
        var disconnected = control.ReadAsync(new byte[1], t).AsTask();
        var firstPacket = socket.ReceiveAsync(t).AsTask();
        try
        {
            if (await Task.WhenAny(disconnected, firstPacket) == disconnected) return;
            var first = await firstPacket;
            var plan = Plan;
            if (!SocksRequest.ParseDatagram(first.Buffer, out var destination, out var header) ||
                plan.Match(destination.Address) is not { } match) return;
            socket.Connect(first.RemoteEndPoint);
            var transfer = Transfer(plan.ExitsFor(match.Rule.Destination), match.Host, destination.Port, "udp", async (stream, counters) =>
            {
                async ValueTask<byte[]> Receive(CancellationToken cancellation)
                {
                    if (first.Buffer.Length != 0)
                    {
                        var payload = first.Buffer[header..];
                        first = new UdpReceiveResult([], first.RemoteEndPoint);
                        return payload;
                    }
                    while (true)
                    {
                        var packet = await socket.ReceiveAsync(cancellation);
                        if (SocksRequest.ParseDatagram(packet.Buffer, out var target, out var offset) && target.Equals(destination))
                            return packet.Buffer[offset..];
                    }
                }
                Task<int> Send(byte[] packet, CancellationToken cancellation) =>
                    socket.SendAsync(SocksRequest.Datagram(destination, packet), cancellation).AsTask();
                await ProxyTransfer.Udp(Receive, Send, stream, counters, t, () => end.CancelAfter(TimeSpan.FromSeconds(90)));
            }, t);
            await Task.WhenAny(transfer, disconnected);
            end.Cancel();
            await transfer;
        }
        finally
        {
            end.Cancel();
            try { await disconnected; } catch (Exception e) when (e is IOException or OperationCanceledException) { }
            try { await firstPacket; } catch (Exception e) when (e is SocketException or OperationCanceledException) { }
        }
    }

    async Task Transfer(ProxyRule[] exits, string host, int port, string protocol,
        Func<Stream, ProxyTransfer.Counters, Task> copy, CancellationToken token)
    {
        var id = Guid.NewGuid().ToString("N")[..12];
        var counters = new ProxyTransfer.Counters();
        ProxyEvent? entry = null;
        string? error = null;
        try
        {
            var (connected, rule) = await service.Connect(exits, host, port, protocol, token, (failed, reason) =>
                service.Log(new(DateTimeOffset.UtcNow, id, "ошибка", protocol, host, port, failed.Exit, Error: reason)));
            using var peer = connected;
            entry = new ProxyEvent(DateTimeOffset.UtcNow, id, "открытие", protocol, host, port, rule.Exit);
            service.StartFlow(entry, counters);
            await copy(peer.Stream, counters);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or TimeoutException)
        {
            if (!token.IsCancellationRequested) error = e.GetBaseException().Message;
        }
        finally
        {
            if (entry is not null) service.EndFlow(entry, error);
        }
    }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        socks.Stop();
        try
        {
            if (capture is not null) await capture.DisposeAsync();
            await accept;
            await Task.WhenAll(pending.Values.ToArray());
        }
        finally { stop.Dispose(); }
    }
}

readonly record struct SocksRequest(byte Command, IPEndPoint Endpoint)
{
    internal static async Task<SocksRequest> Read(Stream stream, string password, CancellationToken token)
    {
        async Task<byte[]> Bytes(int length)
        {
            var buffer = new byte[length];
            await stream.ReadExactlyAsync(buffer, token);
            return buffer;
        }
        var greeting = await Bytes(2);
        if (greeting[0] != 5 || !(await Bytes(greeting[1])).Contains((byte)2)) throw new IOException("Требуется SOCKS5 с паролем.");
        await stream.WriteAsync(new byte[] { 5, 2 }, token);
        var auth = await Bytes(2);
        var user = await Bytes(auth[1]);
        var pass = await Bytes((await Bytes(1))[0]);
        var authorized = auth[0] == 1 && user.SequenceEqual("pnt"u8.ToArray()) &&
            CryptographicOperations.FixedTimeEquals(pass, Encoding.ASCII.GetBytes(password));
        await stream.WriteAsync(new byte[] { 1, authorized ? (byte)0 : (byte)1 }, token);
        if (!authorized) throw new IOException("Недействительный пароль SOCKS5.");
        var request = await Bytes(4);
        if (request[0] != 5 || request[2] != 0) throw new IOException("Некорректный заголовок SOCKS5.");
        var addressLength = request[3] switch { 1 => 4, 4 => 16, _ => throw new IOException("Ожидается IP-адрес SOCKS5.") };
        var address = new IPAddress(await Bytes(addressLength));
        var port = BinaryPrimitives.ReadUInt16BigEndian(await Bytes(2));
        return new SocksRequest(request[1], new IPEndPoint(address, port));
    }

    internal static ValueTask Reply(Stream stream, byte code, IPEndPoint? address, CancellationToken token)
    {
        address ??= new IPEndPoint(IPAddress.Loopback, 0);
        var reply = Datagram(address, []);
        reply[0] = 5;
        reply[1] = code;
        return stream.WriteAsync(reply, token);
    }

    internal static bool ParseDatagram(byte[] datagram, out IPEndPoint destination, out int offset)
    {
        destination = new IPEndPoint(IPAddress.None, 0);
        offset = 0;
        if (datagram.Length < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0) return false;
        var count = datagram[3] switch { 1 => 4, 4 => 16, _ => 0 };
        if (count == 0 || datagram.Length < 6 + count) return false;
        destination = new IPEndPoint(new IPAddress(datagram.AsSpan(4, count)), BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(4 + count)));
        offset = 6 + count;
        return destination.Port > 0;
    }

    internal static byte[] Datagram(IPEndPoint destination, byte[] payload)
    {
        var address = destination.Address.GetAddressBytes();
        var packet = new byte[6 + address.Length + payload.Length];
        packet[3] = address.Length == 4 ? (byte)1 : (byte)4;
        address.CopyTo(packet, 4);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4 + address.Length), (ushort)destination.Port);
        payload.CopyTo(packet, 6 + address.Length);
        return packet;
    }
}

static class ProxyTransfer
{
    internal sealed class Counters { internal long Sent, Received; }

    static async Task<int> Read(Stream stream, Memory<byte> data, CancellationToken token)
    {
        var header = new byte[2];
        await stream.ReadExactlyAsync(header, token);
        var size = BinaryPrimitives.ReadUInt16BigEndian(header);
        await stream.ReadExactlyAsync(data[..size], token);
        return size;
    }

    static async Task Write(Stream stream, ReadOnlyMemory<byte> data, CancellationToken token)
    {
        var header = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(header, (ushort)data.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(data, token);
    }

    internal static async Task Tcp(TcpClient tcp, Stream peer, Counters counters, CancellationToken token)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var t = stop.Token;
        var socket = tcp.GetStream();
        async Task Send()
        {
            var buffer = ArrayPool<byte>.Shared.Rent(16_384);
            try
            {
                while (true)
                {
                    var size = await socket.ReadAsync(buffer.AsMemory(0, 16_384), t);
                    await Write(peer, buffer.AsMemory(0, size), t);
                    if (size == 0) return;
                    Interlocked.Add(ref counters.Sent, size);
                }
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }
        async Task Receive()
        {
            var buffer = ArrayPool<byte>.Shared.Rent(65_536);
            try
            {
                while (true)
                {
                    var size = await Read(peer, buffer, t);
                    if (size == 0)
                    {
                        tcp.Client.Shutdown(SocketShutdown.Send);
                        return;
                    }
                    await socket.WriteAsync(buffer.AsMemory(0, size), t);
                    Interlocked.Add(ref counters.Received, size);
                }
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }
        await Run(Send(), Receive(), stop, halfClose: true);
    }

    internal static async Task Udp(Func<CancellationToken, ValueTask<byte[]>> receive,
        Func<byte[], CancellationToken, Task<int>> send, Stream peer, Counters counters, CancellationToken token, Action? activity = null)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var t = stop.Token;
        async Task Send()
        {
            while (true)
            {
                var packet = await receive(t);
                if (packet.Length > 65_507) throw new IOException("Слишком большая UDP-датаграмма.");
                await Write(peer, packet, t);
                Interlocked.Add(ref counters.Sent, packet.Length);
                activity?.Invoke();
            }
        }
        async Task Receive()
        {
            var buffer = ArrayPool<byte>.Shared.Rent(65_536);
            try
            {
                while (true)
                {
                    var size = await Read(peer, buffer, t);
                    if (size > 65_507) throw new IOException("Слишком большая UDP-датаграмма.");
                    Interlocked.Add(ref counters.Received, await send(buffer[..size], t));
                    activity?.Invoke();
                }
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }
        await Run(Send(), Receive(), stop, halfClose: false);
    }

    static async Task Run(Task send, Task receive, CancellationTokenSource stop, bool halfClose)
    {
        try
        {
            await await Task.WhenAny(send, receive);
            if (halfClose) await Task.WhenAll(send, receive);
        }
        finally
        {
            stop.Cancel();
            try { await Task.WhenAll(send, receive); } catch { }
        }
    }
}
