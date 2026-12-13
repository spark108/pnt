using System.Text.Json;
using Microsoft.Data.Sqlite;
using Pnt.Cluster;
using Pnt.Transport;
using Pnt.Update;
using Pnt.Vpn;

namespace Pnt.Core;

sealed partial class Store
{
    internal Task MergeState(Message message, CancellationToken token = default) =>
        QueueWrite(connection =>
        {
            token.ThrowIfCancellationRequested();
            using var batch = new SyncBatch(connection);
            var nodes = batch.Read<Node>("nodes").ToDictionary(n => n.Id);
            var roster = CoordinatorState.LoadConfiguration(this)?.Members.ToDictionary(member => member.Node, StringComparer.Ordinal);
            var self = batch.Scalar("SELECT v FROM meta WHERE k='self'") as string;
            foreach (var incoming in message.Nodes ?? [])
            {
                token.ThrowIfCancellationRequested();
                if (incoming is not { Id: not null, Ip: not null, Name: not null }) continue;
                nodes.TryGetValue(incoming.Id, out var old);
                if (old is not null && old.Cert != incoming.Cert || incoming.Ip.Length > 64 || incoming.Name.Length > 64 ||
                    incoming.Location is {} location && !GeoLocations.Valid(location)) continue;
                var value = incoming;
                if (roster is not null)
                {
                    if (old is null || incoming.Removed != old.Removed ||
                        !roster.TryGetValue(incoming.Id, out var member) || member.Fingerprint != incoming.Cert) continue;
                    value = incoming with { RelayEnabled = member.RelayEnabled ?? old.RelayEnabled };
                    if (incoming.Id == self)
                        value = value with { Name = old.Name, Location = old.Location, Updating = old.Updating,
                            UpdatingSince = old.UpdatingSince, SupportsCoordinatedDeparture = old.SupportsCoordinatedDeparture };
                }
                if (old?.Removed == true && !value.Removed) continue;
                if (old?.Removed == false && value.Removed && value.Version <= old.Version) value = value with { Version = old.Version + 1 };
                if (old is not null && value.Version <= old.Version) continue;
                batch.Versioned("nodes", value.Id, value.Version, value);
                nodes[value.Id] = value;
            }
            if (roster is null && message.Rules is { Length: > 0 })
            {
                var rules = batch.Read<Rule>("rules").ToDictionary(r => r.Id);
                foreach (var incoming in message.Rules)
                {
                    rules.TryGetValue(incoming.Id, out var old);
                    var value = incoming;
                    if (old?.Removed == true && !value.Removed) continue;
                    if (old?.Removed == false && value.Removed && value.Version <= old.Version) value = value with { Version = old.Version + 1 };
                    if (old is not null && value.Version <= old.Version) continue;
                    batch.Versioned("rules", value.Id, value.Version, value);
                    rules[value.Id] = value;
                }
            }
            batch.Vpn(CoordinatorRolloutRuntime.LocalVpnRestricted(this) ? message with { VpnDevices = null } : message, roster is null);
            foreach (var notification in message.VpnNotifications ?? [])
            {
                if (!notification.Valid()) continue;
                batch.Execute(InsertVpnNotification, ("$id", notification.Id), ("$client", notification.Client),
                    ("$text", notification.Text), ("$created", notification.Created));
            }
            var active = nodes.Values.Where(n => !n.Removed).ToArray();
            var ids = active.Select(n => n.Id).ToHashSet();
            bool Known(string id) => ids.Contains(id) || active.Any(n => n.Name.Equals(id, StringComparison.OrdinalIgnoreCase) || n.Ip == id);
            var now = App.Now;
            if (message.NodePlacements is { Length: > 0 } placements &&
                batch.Scalar($"SELECT v FROM meta WHERE k='{CoordinatorState.Key}'") is null or "null")
                foreach (var placement in placements)
                    if (placement is not null && placement.Valid(now + 60_000) && nodes.ContainsKey(placement.Child) &&
                        (placement.Parent is null || nodes.ContainsKey(placement.Parent))) batch.PutPlacement(placement);
            var links = batch.Times("direct_links");
            void Link(PingReport report)
            {
                if (!report.Direct || !double.IsFinite(report.Ms) || report.Ms < 0 || report.Updated < now - 60_000 ||
                    report.Updated > now + 60_000 || !Known(report.Source) || !Known(report.Target)) return;
                batch.Report("direct_links", report.Source, report.Target, report.Updated, report, links);
            }
            var pings = batch.Times("peer_pings");
            foreach (var report in message.Pings ?? [])
            {
                if (report.Direct) Link(report);
                if (report.Source.Length != 16 || report.Target.Length != 16 || !double.IsFinite(report.Ms) || report.Ms < 0 ||
                    report.Updated > now + 60_000 || report.Updated < now - 60_000 || !ids.Contains(report.Source) || !ids.Contains(report.Target)) continue;
                if (report.Route is { Length: > 0 } route && (route.Length > 10 || route[0] != report.Source || route[^1] != report.Target ||
                    route.Any(n => n is null || n.Length != 16 || !n.All(Uri.IsHexDigit)))) continue;
                var key = (report.Source, report.Target);
                if (pings.TryGetValue(key, out var timestamp) && timestamp >= report.Updated) continue;
                batch.Execute("INSERT INTO peer_pings(source,target,ms,updated,direct,route) VALUES($s,$t,$ms,$u,$direct,$route) " +
                    "ON CONFLICT(source,target) DO UPDATE SET ms=excluded.ms,updated=excluded.updated,direct=excluded.direct,route=excluded.route WHERE excluded.updated>peer_pings.updated",
                    ("$s", report.Source), ("$t", report.Target), ("$ms", report.Ms), ("$u", report.Updated),
                    ("$direct", report.Direct ? 1 : 0), ("$route", JsonSerializer.Serialize(report.Route ?? [], App.Json)));
                pings[key] = report.Updated;
            }
            foreach (var report in message.Links ?? []) Link(report);
            var traffic = batch.Times("link_traffic");
            foreach (var report in message.Traffic ?? [])
            {
                if (report.Source == self || report.Source == report.Target || !Known(report.Source) || !Known(report.Target) ||
                    report.Updated < now - 30_000 || report.Updated > now + 60_000 || report.IntervalMs is < 1000 or > 30_000 ||
                    !double.IsFinite(report.SentBytesPerSecond) || !double.IsFinite(report.ReceivedBytesPerSecond) ||
                    report.SentBytesPerSecond < 0 || report.ReceivedBytesPerSecond < 0) continue;
                batch.Report("link_traffic", report.Source, report.Target, report.Updated, report, traffic);
            }
            token.ThrowIfCancellationRequested();
            batch.Commit();
            return true;
        }, token);

    internal void MergeVpnState(Message message)
    {
        if (remote is not null) { remote.Call(nameof(MergeVpnState), message); return; }
        if (message.VpnServers is not { Length: > 0 } && message.VpnClients is not { Length: > 0 } && message.VpnDevices is not { Length: > 0 }) return;
        Write(connection =>
        {
            using var batch = new SyncBatch(connection);
            batch.Vpn(CoordinatorRolloutRuntime.LocalVpnRestricted(this) ? message with { VpnDevices = null } : message, LegacyClusterSettings);
            batch.Commit();
        });
    }

    sealed class SyncBatch : IDisposable
    {
        readonly SqliteConnection connection;
        readonly SqliteTransaction transaction;
        readonly Dictionary<string, SqliteCommand> commands = new();

        public SyncBatch(SqliteConnection connection)
        {
            this.connection = connection;
            transaction = connection.BeginTransaction(deferred: false);
        }

        SqliteCommand Command(string sql, params (string Name, object Value)[] parameters)
        {
            if (!commands.TryGetValue(sql, out var command))
            {
                command = connection.CreateCommand(); command.Transaction = transaction; command.CommandText = sql;
                commands.Add(sql, command);
                foreach (var parameter in parameters) command.Parameters.AddWithValue(parameter.Name, parameter.Value);
            }
            else foreach (var parameter in parameters) command.Parameters[parameter.Name].Value = parameter.Value;
            return command;
        }

        public object? Scalar(string sql, params (string Name, object Value)[] parameters) => Command(sql, parameters).ExecuteScalar();
        public void Execute(string sql, params (string Name, object Value)[] parameters) => Command(sql, parameters).ExecuteNonQuery();
        public List<T> Read<T>(string table)
        {
            using var reader = Command($"SELECT json FROM {table}").ExecuteReader();
            var result = new List<T>();
            while (reader.Read()) result.Add(JsonSerializer.Deserialize<T>(reader.GetString(0), App.Json)!);
            return result;
        }
        public Dictionary<(string, string), long> Times(string table)
        {
            using var reader = Command($"SELECT source,target,updated FROM {table}").ExecuteReader();
            var result = new Dictionary<(string, string), long>();
            while (reader.Read()) result[(reader.GetString(0), reader.GetString(1))] = reader.GetInt64(2);
            return result;
        }
        public void Versioned<T>(string table, string id, long version, T value) => Execute(UpsertSql(table),
            ("$id", id), ("$version", version), ("$json", JsonSerializer.Serialize(value, App.Json)));
        public void PutPlacement(NodePlacement value) => Execute("""
            INSERT INTO node_placements(id,json,version) VALUES($id,$json,$version)
            ON CONFLICT(id) DO UPDATE SET json=excluded.json,version=excluded.version
            WHERE (excluded.version, json_extract(excluded.json,'$.parent') IS NULL, coalesce(json_extract(excluded.json,'$.parent'),''))
                > (node_placements.version, json_extract(node_placements.json,'$.parent') IS NULL, coalesce(json_extract(node_placements.json,'$.parent'),''))
            """, ("$id", value.Child), ("$version", value.Version), ("$json", JsonSerializer.Serialize(value, App.Json)));
        public void Report<T>(string table, string source, string target, long updated, T value, Dictionary<(string, string), long> times)
        {
            var key = (source, target);
            if (times.TryGetValue(key, out var old) && old >= updated) return;
            Execute($"INSERT INTO {table} VALUES($s,$t,$j,$u) ON CONFLICT(source,target) DO UPDATE SET json=excluded.json,updated=excluded.updated WHERE excluded.updated>{table}.updated",
                ("$s", source), ("$t", target), ("$j", JsonSerializer.Serialize(value, App.Json)), ("$u", updated));
            times[key] = updated;
        }
        public void Vpn(Message message, bool legacySettings)
        {
            if (legacySettings && message.VpnServers is { Length: > 0 })
            {
                foreach (var value in message.VpnServers)
                {
                    if (!VpnControl.Valid(value)) continue;
                    Execute(VpnServerSql,
                        ("$id", value.Id), ("$json", JsonSerializer.Serialize(value, App.Json)), ("$version", value.Version));
                }
            }
            if (legacySettings && message.VpnClients is { Length: > 0 })
            {
                var clients = Read<VpnClient>("vpn_clients").ToDictionary(c => c.Id);
                foreach (var incoming in message.VpnClients)
                {
                    if (!VpnControl.Valid(incoming)) continue;
                    clients.TryGetValue(incoming.Id, out var old);
                    if (old is not null && (old.Cert != incoming.Cert || old.DeviceAuthority is not null && incoming.DeviceAuthority is not null && old.DeviceAuthority != incoming.DeviceAuthority ||
                        old.Removed && !incoming.Removed || old.Version >= incoming.Version && !(incoming.Removed && !old.Removed))) continue;
                    Execute(VpnClientSql, ("$id", incoming.Id), ("$json", JsonSerializer.Serialize(incoming, App.Json)), ("$version", incoming.Version));
                    clients[incoming.Id] = incoming with { ProtectedIdentity = incoming.ProtectedIdentity ?? old?.ProtectedIdentity, DeviceAuthority = old?.DeviceAuthority ?? incoming.DeviceAuthority };
                }
            }
            foreach (var device in message.VpnDevices ?? [])
            {
                if (!device.Valid()) continue;
                Execute("""
                    INSERT INTO vpn_devices(client,epoch,device_key,version)
                    SELECT $id,$epoch,$key,$version FROM vpn_clients
                    WHERE id=$id AND json_extract(json,'$.cert')=$cert AND coalesce(json_extract(json,'$.removed'),0)=0
                    ON CONFLICT(client) DO UPDATE SET epoch=excluded.epoch,device_key=excluded.device_key,version=excluded.version
                    WHERE (excluded.version, excluded.epoch<>'', excluded.device_key IS NULL, excluded.epoch, coalesce(excluded.device_key,''))
                        > (vpn_devices.version, vpn_devices.epoch<>'', vpn_devices.device_key IS NULL, vpn_devices.epoch, coalesce(vpn_devices.device_key,''))
                    """,
                    ("$id", device.Client), ("$cert", device.Fingerprint), ("$epoch", device.Epoch),
                    ("$key", (object?)device.Key ?? DBNull.Value), ("$version", device.Version));
            }
        }
        public void Commit() => transaction.Commit();
        public void Dispose()
        {
            foreach (var command in commands.Values) command.Dispose();
            transaction.Dispose();
        }
    }
}
