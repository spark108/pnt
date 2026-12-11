using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Security.Cryptography.X509Certificates;

namespace Pnt;

record TapConfig(string Id, long Version, bool Enabled, string Subnet);
record TapPool(string Id, string Allocator, long Revision, Dictionary<string, int> Octets);
record TapLink(string Node, double Ms);
record TapPing(string Node, long Ms, long Updated);
record TapStatus(string Node, string? Epoch, string? Address, string? Mac, string State, string? Error, long Updated, TapLink[] Links, int Port = 0, TapPing[]? Pings = null);
internal sealed record TapAddressInfo(string Node, string? Address, int? Octet, bool Applied);
internal sealed record TapMapInfo(bool Coordinated, bool Authoritative, bool Enabled, string? Subnet, string? Configuration,
    Guid? Authority, long? Generation, string? Epoch, TapAddressInfo[] Addresses, string[] Unassigned, CoordinatorTapAddressChange[] Changes);

static class TapControl
{
    internal const string DefaultSubnet = "37.0.0.0/24";
    internal const string RestartRequest = "local-tap-restart";
    internal const string RestartReply = "local-tap-restarted";
    internal static bool Hex(string? value, int length) => value?.Length == length && value.All(Uri.IsHexDigit);
    internal static bool Active(Store db) => db.Get("cluster") is not null && db.Get("left") != "1" && db.Self() is { Removed: false };

    internal static bool ValidSubnet(string? subnet) => subnet?.Split('/') is [var ip, "24"] &&
        IPAddress.TryParse(ip, out var parsed) && parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
        parsed.ToString() == ip && parsed.GetAddressBytes() is [> 0 and < 224 and not 127, _, _, 0];

    internal static bool ValidConfig(TapConfig? config) =>
        config is { Version: > 0 and < long.MaxValue } && Hex(config.Id, 32) && ValidSubnet(config.Subnet);

    internal static bool ValidPool(TapPool? pool) =>
        pool is { Revision: > 0 and < long.MaxValue, Octets.Count: > 0 and <= 254 } && Hex(pool.Id, 32) &&
        Hex(pool.Allocator, 16) && pool.Octets.ContainsKey(pool.Allocator) &&
        pool.Octets.All(pair => Hex(pair.Key, 16) && pair.Value is >= 1 and <= 254) &&
        pool.Octets.Values.Distinct().Count() == pool.Octets.Count;

    internal static IPAddress Address(string subnet, int octet)
        => IPAddress.Parse(subnet[..(subnet.LastIndexOf('.') + 1)] + octet);

    internal static string? Epoch(TapConfig? config, TapPool? pool)
        => config is { Enabled: true } && pool is not null ? config.Id + pool.Id : null;

    internal static TapPool Allocate(TapPool pool, IEnumerable<Node> members)
    {
        var octets = new Dictionary<string, int>(pool.Octets, StringComparer.Ordinal);
        var free = new Queue<int>(Enumerable.Range(1, 254).Except(octets.Values));
        // Keep retired numbers reserved, including when the prefix changes.
        foreach (var node in members.Where(n => !n.Removed).OrderBy(n => n.Id, StringComparer.Ordinal))
            if (!octets.ContainsKey(node.Id) && free.TryDequeue(out var octet)) octets[node.Id] = octet;
        return octets.Count == pool.Octets.Count ? pool : pool with { Revision = pool.Revision + 1, Octets = octets };
    }

    internal static async Task Command(Store db, X509Certificate2 cert, string[] args)
    {
        if (args is ["restart"])
        {
            await CoordinatorNodeOperations.Request(cert, Certificate.Id(cert), NodeManagement.TapRestartOperation);
            Console.WriteLine("Локальный TAP перезапущен.");
            return;
        }
        if (!Active(db)) throw new IOException("Узел не состоит в активном кластере.");
        var self = Certificate.Id(cert);
        if (args is ["watch"] or ["watch", _])
        {
            await Watch(db, args.Length == 2 ? args[1] : self);
            return;
        }
        if (args is ["map"] or ["map", "--json"])
        {
            Console.WriteLine(JsonSerializer.Serialize(MapInfo(db), App.Json));
            return;
        }
        if (args is ["address", _] or ["address", _, "--json"])
        {
            var id = args[1].ToLowerInvariant();
            if (!Hex(id, 16) || !db.Nodes().Any(node => !node.Removed && node.Id == id))
                throw new ArgumentException("Укажите точный ID действующего узла PNT.");
            var map = MapInfo(db);
            var address = map.Addresses.FirstOrDefault(node => node.Node == id);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                Node = id, Address = address?.Address, Octet = address?.Octet, Applied = address?.Applied == true,
                map.Coordinated, map.Authoritative, map.Enabled, map.Subnet, map.Configuration,
                map.Authority, map.Generation, map.Epoch, Unassigned = map.Unassigned.Contains(id, StringComparer.Ordinal)
            }, App.Json));
            return;
        }
        if (args is ["enable"] or ["enable", "--subnet", _] or ["disable"])
        {
            var enabled = args[0] == "enable";
            if (args.Length == 3 && !ValidSubnet(args[2])) throw new ArgumentException("Укажите IPv4-подсеть /24, например 10.234.42.0/24.");
            var subnet = args.Length == 3 ? args[2] : null;
            var mode = CoordinatorState.Load(db)?.Configuration.Mode;
            if (mode == CoordinatorState.Audit) throw new IOException("Изменение TAP приостановлено на время холодного перехода PNT.");
            if (mode == CoordinatorState.Ready)
            {
                LocalAccess.DemandAdministrator();
                await CoordinatorTapRequest.Request(cert, enabled, subnet);
            }
            else db.ChangeTapConfig(self, enabled, subnet);
            var result = await App.Broadcast(db, cert);
            var config = db.TapConfig()!;
            Console.WriteLine($"TAP: {(config.Enabled ? "включён" : "выключен")}. Подсеть: {config.Subnet}. Подтвердили синхронизацию: {result}.");
            return;
        }
        var target = args is ["status"] ? db.Self() : args is ["status", var node] ? db.Resolve(node) : null;
        if (target is null) throw new ArgumentException("Узел не найден.");
        var state = db.TapStatus(target.Id);
        var live = target.Id == self && state is not null && App.Now - state.Updated < 15_000;
        if (target.Id != self)
        {
            try
            {
                using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                using var peer = await new RouteTransport(db, cert).Connect(target.Id, cancellation: stop.Token);
                var request = await RouteTransport.SendTask(peer, new Message("tap-status", self, Target: target.Id)).WaitAsync(stop.Token);
                var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(4), stop.Token);
                if (reply.Type == "tap-status" && reply.TapStatuses is [{ } current] && current.Node == target.Id)
                { db.PutTapStatus(current); state = current; live = true; }
            }
            catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or System.Net.Sockets.SocketException) { }
        }
        var desired = db.TapConfig();
        Console.WriteLine($"Узел: {target.Id}. TAP в кластере: {(desired?.Enabled == true ? "включён" : "выключен")}. Подсеть: {desired?.Subnet ?? DefaultSubnet}.");
        if (state is null) { Console.WriteLine("Состояние адаптера неизвестно."); return; }
        Console.WriteLine($"Состояние: {state.State}{(live ? "" : " (последнее известное)")}. Проверка: {DateTimeOffset.FromUnixTimeMilliseconds(state.Updated):u}");
        if (state.Address is not null) Console.WriteLine($"IP: {state.Address}. MAC: {state.Mac}.");
        if (state.Port > 0) Console.WriteLine($"UDP-порт TAP: {state.Port}.");
        if (state.Error is not null) Console.WriteLine(state.Error);
        if (state.Links.Length > 0) CliOutput.Table(["Прямой TAP-канал", "RTT UDP, мс"], state.Links.Select(l => new CliCell[] { l.Node, l.Ms.ToString("F1") }));
        if (target.Id != self && live && desired is { Enabled: true } && state.Epoch == Epoch(desired, db.TapPool()) &&
            db.TapStatus(self) is { Address: not null } local && local.Epoch == state.Epoch && App.Now - local.Updated < 10_000 &&
            db.TapPool()?.Octets.TryGetValue(target.Id, out var octet) == true && state.Address == Address(desired.Subnet, octet).ToString())
        {
            try
            {
                using var ping = new Ping();
                var icmp = await ping.SendPingAsync(IPAddress.Parse(state.Address), 1300);
                Console.WriteLine(icmp.Status == IPStatus.Success ? $"ICMP через TAP: {icmp.RoundtripTime} мс." : "ICMP через TAP: нет ответа.");
            }
            catch (PingException) { Console.WriteLine("ICMP через TAP: проверка недоступна."); }
        }
    }

    internal static TapMapInfo MapInfo(Store db)
    {
        var coordinated = CoordinatorState.Load(db)?.Configuration.Mode == CoordinatorState.Ready;
        var published = coordinated ? CoordinatorTap.Published(db)?.Map : null;
        var desired = published?.Config ?? db.TapConfig();
        var pool = coordinated ? published?.Pool : db.TapPool();
        var epoch = Epoch(desired, pool);
        var statuses = epoch is null ? new Dictionary<string, TapStatus>(StringComparer.Ordinal) : db.TapStatuses().ToDictionary(status => status.Node);
        var now = App.Now;
        var addresses = db.Nodes().Where(node => !node.Removed).OrderBy(node => node.Id, StringComparer.Ordinal).Select(node =>
        {
            int? octet = pool?.Octets.TryGetValue(node.Id, out var assigned) == true ? assigned : null;
            var address = epoch is not null && desired is not null && octet is { } number ? Address(desired.Subnet, number).ToString() : null;
            var applied = address is not null && statuses.TryGetValue(node.Id, out var current) &&
                current.Epoch == epoch && current.Address == address && now - current.Updated is >= 0 and < 15_000 &&
                current.State is "готов" or "адаптер поднят, UDP-путь не подтверждён" && Hex(current.Mac, 12) && current.Port > 0;
            return new TapAddressInfo(node.Id, address, octet, applied);
        }).ToArray();
        return new(coordinated, published is not null, desired?.Enabled == true, desired?.Subnet, desired?.Id,
            published?.Authority, published?.Generation, epoch, addresses, published?.Unassigned ?? [], published?.Changes ?? []);
    }

    internal static async Task Watch(Store db, string? target, CancellationToken cancel = default)
    {
        var node = target?.ToLowerInvariant() ?? db.Self()?.Id;
        if (node is null || !Hex(node, 16) || !db.Nodes().Any(member => !member.Removed && member.Id == node))
            throw new ArgumentException("Укажите точный ID действующего узла PNT.");

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        ConsoleCancelEventHandler interrupt = (_, args) => { args.Cancel = true; stop.Cancel(); };
        Console.CancelKeyPress += interrupt;
        try { await TapAddressWatch.Write(() => MapInfo(db), node, Console.Out, stop.Token); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { Console.CancelKeyPress -= interrupt; }
    }

    internal static async Task RestartLocal(X509Certificate2 cert, int port = 442)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        using var peer = await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(cert), cert, timeout.Token, port);
        await Peer.Send(peer.Stream, new Message(RestartRequest), timeout.Token);
        Message? reply;
        try { reply = await Peer.Read(peer.Stream, timeout.Token); }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        { throw new IOException("Истекло время ожидания перезапуска TAP. Проверьте pnt tap status."); }
        if (reply?.Type != RestartReply || reply.Error is not null)
            throw new IOException(reply?.Error ?? "Служба не подтвердила перезапуск TAP. Проверьте версию службы PNT.");
    }
}

sealed partial class Store
{
    const string TapConfigKey = "tap_config", TapPoolKey = "tap_pool";
    internal TapConfig? TapConfig() => JsonSerializer.Deserialize<TapConfig>(Get(TapConfigKey) ?? "null", App.Json);
    internal TapPool? TapPool() => JsonSerializer.Deserialize<TapPool>(Get(TapPoolKey) ?? "null", App.Json);
    internal TapStatus? TapStatus(string node) => JsonSerializer.Deserialize<TapStatus>(Get("tap_status:" + node) ?? "null", App.Json);

    internal void ChangeTapConfig(string self, bool enabled, string? subnet)
    {
        if (remote is not null) { remote.Call(nameof(ChangeTapConfig), self, enabled, subnet); return; }
        var members = Nodes().ToArray();
        TapWrite((read, write) =>
        {
            if (CoordinatorState.Load(this) is not null)
                throw new UnauthorizedAccessException("Настройки TAP применяет только действующий координатор PNT.");
            var old = read.Get<TapConfig>(TapConfigKey);
            var selected = subnet ?? old?.Subnet ?? TapControl.DefaultSubnet;
            if (!TapControl.ValidSubnet(selected)) throw new ArgumentException("Некорректная TAP-подсеть.");
            if (enabled && read.Get<TapPool>(TapPoolKey) is null)
                write(TapPoolKey, TapControl.Allocate(new(Guid.NewGuid().ToString("N"), self, 0, []), members));
            if (old is null || enabled != old.Enabled || selected != old.Subnet)
                write(TapConfigKey, new TapConfig(Guid.NewGuid().ToString("N"), (old?.Version ?? 0) + 1, enabled, selected));
        });
    }

    internal void AllocateTapOctets(string self)
    {
        if (remote is not null) { remote.Call(nameof(AllocateTapOctets), self); return; }
        var pool = TapPool();
        if (pool?.Allocator != self || CoordinatorState.Load(this) is not null) return;
        var members = Nodes().ToArray();
        if (members.All(node => node.Removed || pool.Octets.ContainsKey(node.Id))) return;
        TapWrite((read, write) =>
        {
            if (read.Get<TapPool>(TapPoolKey) is not { } old || old.Allocator != self ||
                CoordinatorState.Load(this) is not null) return;
            var next = TapControl.Allocate(old, members);
            if (next != old) write(TapPoolKey, next);
        });
    }

    internal void MergeTap(Message message)
    {
        if (remote is not null) { remote.Call(nameof(MergeTap), message); return; }
        var config = message.Tap;
        var pool = message.TapAddresses;
        var statuses = (message.TapStatuses ?? []).Where(ValidTapStatus).ToArray();
        if (config is null && pool is null && statuses.Length == 0) return;
        TapWrite((read, write) =>
        {
            var legacy = CoordinatorState.Load(this) is null;
            if (legacy && config is not null && TapControl.ValidConfig(config))
            {
                var old = read.Get<TapConfig>(TapConfigKey);
                if (old is null || old.Version < config.Version || old.Version == config.Version && string.CompareOrdinal(old.Id, config.Id) < 0)
                    write(TapConfigKey, config);
            }
            if (legacy && pool is not null && TapControl.ValidPool(pool))
            {
                var old = read.Get<TapPool>(TapPoolKey);
                if (old is null || string.CompareOrdinal(pool.Id, old.Id) < 0 || pool.Id == old.Id && pool.Allocator == old.Allocator &&
                    pool.Revision > old.Revision && old.Octets.All(p => pool.Octets.GetValueOrDefault(p.Key) == p.Value)) write(TapPoolKey, pool);
            }
            foreach (var status in statuses) SaveTapStatus(read, write, status);
        });
    }

    internal void PutTapStatus(TapStatus value)
    {
        if (remote is not null) { remote.Call(nameof(PutTapStatus), value); return; }
        if (ValidTapStatus(value)) TapWrite((read, write) => SaveTapStatus(read, write, value));
    }

    static bool ValidTapStatus(TapStatus value)
    {
        if (value is null) return false;
        if (!TapControl.Hex(value.Node, 16) || value.Updated <= 0 || value.Updated > App.Now + 60_000 ||
            value.Links is not { Length: <= 254 } || value.Links.Any(l => l is null || !TapControl.Hex(l.Node, 16) || !double.IsFinite(l.Ms) || l.Ms < 0) ||
            value.Epoch is not null && !TapControl.Hex(value.Epoch, 64) || value.Port is < 0 or > 65535 || value.Error?.Length > 1024) return false;
        return value.Pings is not { } pings || (pings.Length <= 254 &&
            pings.All(p => p is not null && TapControl.Hex(p.Node, 16) && p.Ms is >= 0 and <= 1300 && p.Updated > 0 && p.Updated <= value.Updated));
    }

    static void SaveTapStatus(ITapRead read, Action<string, object?> write, TapStatus value)
    {
        var key = "tap_status:" + value.Node;
        if (value.Updated > (read.Get<TapStatus>(key)?.Updated ?? 0)) write(key, value);
    }

    internal TapStatus[] TapStatuses()
    {
        if (remote is not null) return remote.Call<TapStatus[]>(nameof(TapStatuses));
        using var c = OpenRead(); using var q = c.CreateCommand();
        q.CommandText = "SELECT v FROM meta WHERE k LIKE 'tap_status:%'";
        using var rows = q.ExecuteReader(); var result = new List<TapStatus>();
        while (rows.Read()) if (JsonSerializer.Deserialize<TapStatus>(rows.GetString(0), App.Json) is { } status) result.Add(status);
        return result.ToArray();
    }

    internal interface ITapRead { T? Get<T>(string key) where T : class; }
    void TapWrite(Action<ITapRead, Action<string, object?>> change) => Write(c =>
    {
        using var tx = c.BeginTransaction(deferred: false);
        change(new TapReader(tx), (key, value) =>
        {
            using var command = c.CreateCommand(); command.Transaction = tx;
            command.CommandText = "INSERT INTO meta VALUES($k,$v) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
            command.Parameters.AddWithValue("$k", key); command.Parameters.AddWithValue("$v", JsonSerializer.Serialize(value, App.Json)); command.ExecuteNonQuery();
        });
        tx.Commit();
    });
    sealed class TapReader(Microsoft.Data.Sqlite.SqliteTransaction tx) : ITapRead
    {
        public T? Get<T>(string key) where T : class
        {
            using var command = tx.Connection!.CreateCommand(); command.Transaction = tx;
            command.CommandText = "SELECT v FROM meta WHERE k=$k"; command.Parameters.AddWithValue("$k", key);
            return JsonSerializer.Deserialize<T>(command.ExecuteScalar() as string ?? "null", App.Json);
        }
    }
}
