using System.Text.Json;
using Pnt.Cluster;
using Pnt.Tap;
using Pnt.Transport;

namespace Pnt.Core;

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
