using System.Text.Json;
using Pnt.Cluster;
using Pnt.Vpn;

namespace Pnt.Core;

sealed partial class Store
{
    internal VpnSplitPolicy ChangeVpnSplit(string id, string action, string[] values) => remote is null
        ? ChangeVpnSplit(id, previous => VpnSplit.Change(previous, action, values))
        : remote.Call<VpnSplitPolicy>(nameof(ChangeVpnSplit), id, action, values);

    internal VpnSplitPolicy ChangeVpnSplit(string id, Func<VpnSplitPolicy?, VpnSplitPolicy> change)
    {
        if (!LegacyClusterSettings)
        {
            if (VpnServers().FirstOrDefault(server => server.Id == id) is not { Removed: false } current) throw new ArgumentException("VPN-сервер не найден.");
            var policy = change(current.SplitPolicy);
            if (policy != current.SplitPolicy)
                RouteSetting(CoordinatorClusterSettings.VpnServer, id, current, current with { SplitPolicy = policy });
            return policy;
        }
        return Write(connection =>
        {
            RequireLegacyClusterSettings();
            using var transaction = connection.BeginTransaction(deferred: false);
            using var read = connection.CreateCommand();
            read.Transaction = transaction;
            read.CommandText = "SELECT json FROM vpn_servers WHERE id=$id";
            read.Parameters.AddWithValue("$id", id);
            if (read.ExecuteScalar() is not string json ||
                JsonSerializer.Deserialize<VpnServer>(json, App.Json) is not { Removed: false } server)
                throw new ArgumentException("VPN-сервер не найден.");
            var policy = change(server.SplitPolicy);
            using var write = connection.CreateCommand();
            write.Transaction = transaction;
            write.CommandText = "UPDATE vpn_servers SET json=$json WHERE id=$id";
            write.Parameters.AddWithValue("$id", id);
            write.Parameters.AddWithValue("$json", JsonSerializer.Serialize(server with { SplitPolicy = policy }, App.Json));
            write.ExecuteNonQuery();
            transaction.Commit();
            return policy;
        });
    }

    internal const string VpnServerSql = """
        INSERT INTO vpn_servers VALUES($id,$json,$version)
        ON CONFLICT(id) DO UPDATE SET
            version=max(vpn_servers.version,excluded.version),
            json=json_set(
                CASE WHEN excluded.version>vpn_servers.version THEN excluded.json ELSE vpn_servers.json END,
                '$.splitPolicy',
                json(CASE WHEN
                    (coalesce(json_extract(excluded.json,'$.splitPolicy.version'),0),coalesce(json_extract(excluded.json,'$.splitPolicy.changeId'),''))
                    >
                    (coalesce(json_extract(vpn_servers.json,'$.splitPolicy.version'),0),coalesce(json_extract(vpn_servers.json,'$.splitPolicy.changeId'),''))
                THEN json_extract(excluded.json,'$.splitPolicy')
                ELSE json_extract(vpn_servers.json,'$.splitPolicy') END))
        WHERE excluded.version>vpn_servers.version OR
            (coalesce(json_extract(excluded.json,'$.splitPolicy.version'),0),coalesce(json_extract(excluded.json,'$.splitPolicy.changeId'),''))
            >
            (coalesce(json_extract(vpn_servers.json,'$.splitPolicy.version'),0),coalesce(json_extract(vpn_servers.json,'$.splitPolicy.changeId'),''))
        """;
}
