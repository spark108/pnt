using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

record VpnSplitPolicy(string? Mode, string[] Targets, long Version, string ChangeId);

static class VpnSplit
{
    internal const int ProtocolVersion = 1;
    internal static bool IsMode(string? mode) => mode is "all-except" or "only-listed";

    internal static bool Valid(VpnSplitPolicy? policy) => policy is null ||
        policy is { Version: > 0, ChangeId.Length: 32, Targets.Length: <= 256 } && policy.ChangeId.All(Uri.IsHexDigit) &&
        (policy.Mode is null || IsMode(policy.Mode) && policy.Targets.Length > 0) &&
        policy.Targets.All(target => target is not null && Normalize(target) == target) &&
        policy.Targets.Distinct(StringComparer.Ordinal).Count() == policy.Targets.Length;

    internal static string? Normalize(string value)
    {
        if (value.Length is < 1 or > 254 || value.Any(char.IsWhiteSpace)) return null;
        var parts = value.Split('/');
        if (parts.Length > 2 || parts[0].Contains('%')) return null;
        if (IPAddress.TryParse(parts[0], out var ip) && (ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() == parts[0]))
        {
            if (ip.IsIPv4MappedToIPv6) return null;
            if (parts.Length == 1) return ip.ToString();
            var bytes = ip.GetAddressBytes();
            if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix) ||
                prefix < 0 || prefix > bytes.Length * 8) return null;
            for (var index = 0; index < bytes.Length; index++)
            {
                var bits = Math.Clamp(prefix - index * 8, 0, 8);
                bytes[index] &= (byte)(0xff << (8 - bits));
            }
            return prefix == bytes.Length * 8 ? new IPAddress(bytes).ToString() : $"{new IPAddress(bytes)}/{prefix}";
        }
        if (parts.Length != 1) return null;
        try
        {
            var host = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(value.EndsWith('.') ? value[..^1] : value).ToLowerInvariant();
            var labels = host.Split('.');
            return host.Length <= 253 && labels.Length >= 2 && labels[^1].Any(char.IsAsciiLetter) &&
                labels.All(label => label.Length is > 0 and <= 63 && label[0] != '-' && label[^1] != '-' &&
                    label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) ? host : null;
        }
        catch (ArgumentException) { return null; }
    }

    internal static VpnSplitPolicy Change(VpnSplitPolicy? previous, string action, string[] values)
    {
        var mode = previous?.Mode;
        var targets = previous?.Targets ?? [];
        if (action == "enable")
        {
            if (values is not [var requested] || !IsMode(requested))
                throw new ArgumentException("Укажите all-except или only-listed.");
            mode = requested;
        }
        else if (action == "disable") mode = null;
        else
        {
            var entries = values.Select(value => Normalize(value) ?? throw new ArgumentException($"Некорректный адрес: {value}"))
                .Distinct(StringComparer.Ordinal).ToArray();
            targets = action switch
            {
                "set" => entries,
                "add" => targets.Union(entries, StringComparer.Ordinal).ToArray(),
                "remove" => Remove(targets, entries),
                _ => throw new ArgumentException("Неизвестная команда split.")
            };
        }
        if (targets.Length > 256) throw new ArgumentException("В списке допускается до 256 записей.");
        if (mode is not null && targets.Length == 0)
            throw new ArgumentException("Для активной политики нужен хотя бы один адрес. Чтобы очистить список, сначала выполните split disable.");
        return new(mode, targets, Math.Max(App.Now, (previous?.Version ?? 0) + 1), Guid.NewGuid().ToString("N"));
    }

    static string[] Remove(string[] targets, string[] entries)
    {
        var missing = entries.Except(targets, StringComparer.Ordinal).ToArray();
        if (missing.Length > 0) throw new ArgumentException($"Нет записей: {string.Join(", ", missing)}. Список сохранён.");
        return targets.Except(entries, StringComparer.Ordinal).ToArray();
    }

    internal static async Task Command(Store db, X509Certificate2 cert, VpnServer server, string action, string[] values)
    {
        var policy = action == "show" ? server.SplitPolicy : db.ChangeVpnSplit(server.Id, action, values);
        if (action != "show")
        {
            var updated = db.VpnServers().Single(s => s.Id == server.Id);
            Console.WriteLine($"Синхронизация узлов: {await App.Broadcast(db, cert, [updated])}.");
        }
        Console.WriteLine($"{server.Name} ({server.Id}): {policy?.Mode ?? "disabled"}");
        CliOutput.Table(["Адрес"], (policy?.Targets ?? []).Select(address => new CliCell[] { address }));
    }
}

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
