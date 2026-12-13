using System.Text.Json;
using Pnt.Cluster;
using Pnt.Proxy;
using Pnt.Transport;
using Pnt.Vpn;

namespace Pnt.Core;

sealed partial class Store
{
    internal Func<CoordinatorSettingEdit[], bool>? SubmitCoordinatorSettings { get; set; }
    internal bool LegacyClusterSettings => Get(CoordinatorState.Key) is null or "null";

    void RequireLegacyClusterSettings()
    {
        if (!LegacyClusterSettings) throw new IOException("Кластер PNT перешёл на подписанные настройки. Повторите команду через координатора.");
    }

    bool RouteSetting<T>(string kind, string key, T? previous, T value) where T : class =>
        RouteSettings(() => [CoordinatorClusterSettings.Change(kind, key, previous, value)]);

    bool RouteSettings(Func<CoordinatorSettingEdit[]> change)
    {
        if (CoordinatorState.Load(this)?.Configuration is not { } state) return false;
        if (state.Mode != CoordinatorState.Ready || SubmitCoordinatorSettings is null)
            throw new IOException("Изменение общекластерных настроек требует действующего координатора PNT.");
        var edits = change();
        if (edits.Length != 0 && !SubmitCoordinatorSettings(edits))
            throw new IOException("Координатор не подтвердил изменение настроек PNT.");
        return true;
    }

    CoordinatorSetting[]? ScopedSettings(string kind)
    {
        if (CoordinatorPartitionSettings.Active(this) is not { } journal ||
            !journal.Requests.SelectMany(request => request.Edits).Any(edit => edit.Setting.Kind == kind)) return null;
        return CoordinatorPartitionSettings.Settings(journal.Proof, journal.Requests).Values.Where(value => value.Kind == kind).ToArray();
    }

    List<T> ClusterRows<T>(string table, string kind) => ScopedSettings(kind) is not { } scoped ? All<T>(table) :
        scoped.Select(value => value.Value.Deserialize<T>(App.Json)!).ToList();

    string? ScopedMetadata(string key) => key switch
    {
        "web_config" => ScopedSettings(CoordinatorClusterSettings.Web)?.FirstOrDefault()?.Value.GetRawText(),
        "ftp_config" => ScopedSettings(CoordinatorClusterSettings.Ftp)?.FirstOrDefault()?.Value.GetRawText(),
        "cesium_config" => ScopedSettings(CoordinatorClusterSettings.Cesium)?.FirstOrDefault()?.Value.GetRawText(),
        "proxy_groups" => ScopedSettings(CoordinatorClusterSettings.Proxy) is { } groups
            ? JsonSerializer.Serialize(groups.Select(item => item.Value), App.Json) : null,
        _ => null
    };

    internal void ImportEnrollmentSettings(Message settings)
    {
        var items = new List<CoordinatorSetting>();
        if (settings.Web is { } web) items.Add(CoordinatorClusterSettings.Item(CoordinatorClusterSettings.Web, "", web));
        if (settings.Ftp is { } ftp) items.Add(CoordinatorClusterSettings.Item(CoordinatorClusterSettings.Ftp, "", ftp));
        if (settings.Cesium is { } cesium) items.Add(CoordinatorClusterSettings.Item(CoordinatorClusterSettings.Cesium, "", cesium));
        items.AddRange((settings.Rules ?? []).Select(value => CoordinatorClusterSettings.Item(CoordinatorClusterSettings.Forward, value.Id, value)));
        items.AddRange((settings.ProxyGroups ?? []).Select(value => CoordinatorClusterSettings.Item(CoordinatorClusterSettings.Proxy, value.Name.ToUpperInvariant(), value)));
        items.AddRange((settings.VpnServers ?? []).Select(value => CoordinatorClusterSettings.Item(CoordinatorClusterSettings.VpnServer, value.Id, value)));
        items.AddRange((settings.VpnClients ?? []).Select(value => CoordinatorClusterSettings.Item(CoordinatorClusterSettings.VpnClient, value.Id, value)));
        ChangeCoordinatorMembership(tx =>
        {
            if (CoordinatorState.Load(this)?.Configuration is { SettingsHash: null } &&
                CoordinatorClusterSettings.ValidChange(new(Guid.NewGuid(), Get("self")!, items.ToArray(), [])))
                tx.ApplyClusterSettings(items);
            return true;
        });
    }

    internal sealed partial class CoordinatorMembershipWrite
    {
        internal string? ReadMetadata(string key) => batch.Scalar("SELECT v FROM meta WHERE k=$key", ("$key", key)) as string;
        internal void WriteMetadata(string key, object? value)
        {
            if (value is null) batch.Execute("DELETE FROM meta WHERE k=$key", ("$key", key));
            else Metadata(key, JsonSerializer.Serialize(value, App.Json));
        }

        internal void ApplyClusterSettings(IEnumerable<CoordinatorSetting> settings)
        {
            batch.Execute("DELETE FROM meta WHERE k IN ('web_config','ftp_config','cesium_config','proxy_groups')");
            batch.Execute("DELETE FROM rules");
            batch.Execute("DELETE FROM vpn_servers");
            batch.Execute("DELETE FROM vpn_clients");
            var proxy = new List<ProxyGroup>();
            foreach (var value in settings)
            {
                var kind = value.Kind;
                var json = JsonSerializer.Serialize(value.Value, App.Json);
                if (kind == CoordinatorClusterSettings.Proxy) proxy.Add(value.Value.Deserialize<ProxyGroup>(App.Json)!);
                else if (kind == CoordinatorClusterSettings.Web) Metadata("web_config", json);
                else if (kind == CoordinatorClusterSettings.Ftp) Metadata("ftp_config", json);
                else if (kind == CoordinatorClusterSettings.Cesium) Metadata("cesium_config", json);
                else if (kind is CoordinatorClusterSettings.Forward or CoordinatorClusterSettings.VpnServer or CoordinatorClusterSettings.VpnClient)
                {
                    var (table, version) = kind switch
                    {
                        CoordinatorClusterSettings.Forward => ("rules", value.Value.Deserialize<Rule>(App.Json)!.Version),
                        CoordinatorClusterSettings.VpnServer => ("vpn_servers", value.Value.Deserialize<VpnServer>(App.Json)!.Version),
                        _ => ("vpn_clients", value.Value.Deserialize<VpnClient>(App.Json)!.Version)
                    };
                    batch.Execute($"INSERT INTO {table}(id,json,version) VALUES($id,$json,$version)", ("$id", value.Key),
                        ("$json", json), ("$version", version));
                }
            }
            if (proxy.Count > 0) Metadata("proxy_groups", JsonSerializer.Serialize(proxy, App.Json));
        }
    }
}
