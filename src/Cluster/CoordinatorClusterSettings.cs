using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Ftps;
using Pnt.Proxy;
using Pnt.Transport;
using Pnt.Update;
using Pnt.Vpn;
using Pnt.Web;

namespace Pnt.Cluster;

internal sealed record CoordinatorSetting(string Kind, string Key, JsonElement Value);
internal sealed record CoordinatorSettingEdit(string? Expected, CoordinatorSetting Setting);
internal sealed record CoordinatorSettingsIntent(Guid Request, Guid Revision, string Sender, string Cluster, string Coordinator, CoordinatorSettingEdit[] Edits);
internal sealed record CoordinatorSettingsChange(Guid Request, string Sender, CoordinatorSetting[]? Baseline, CoordinatorSettingEdit[] Edits);

internal static class CoordinatorClusterSettings
{
    internal const string Web = "web", Ftp = "ftps", Cesium = "cesium", Proxy = "proxy-group", Forward = "forward", VpnServer = "vpn-server", VpnClient = "vpn-client";
    internal const int MaxEdits = 128;
    const int MaxSettings = 4096;

    internal static CoordinatorSetting Item<T>(string kind, string key, T value) => new(kind, key, JsonSerializer.SerializeToElement(value, App.Json));
    internal static CoordinatorSettingEdit Change<T>(string kind, string key, T? previous, T value) where T : class =>
        new(previous is null ? null : Digest(Item(kind, key, previous)), Item(kind, key, value));

    internal static string Digest<T>(T value) => Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value, App.Json)));
    internal static void CheckWireSize<T>(T value)
    {
        // Leave room in a synchronization message for the authority, scoped journals and membership evidence.
        if (JsonSerializer.SerializeToUtf8Bytes(value, App.Json).Length > Peer.MaxMessageBytes / 4)
            throw new IOException("Подписанные настройки превышают размер сообщения синхронизации PNT.");
    }
    internal static (string Kind, string Key) Key(CoordinatorSetting item) => (item.Kind, item.Key);
    internal static string StepHash(string? prior, CoordinatorSettingsChange change) => Digest(new { Prior = prior, Change = change });
    internal static IEnumerable<CoordinatorSettingsChange> Changes(SignedCoordinatorConfiguration state) =>
        state.Authority is not { } proof ? [] : proof.Steps.Select(step => step.Settings).Append(proof.Settings).OfType<CoordinatorSettingsChange>();

    internal static CoordinatorSetting[] Snapshot(Store db)
    {
        var result = new List<CoordinatorSetting>();
        if (db.Web() is { } web) result.Add(Item(Web, "", web));
        if (db.Ftp() is { } ftp) result.Add(Item(Ftp, "", ftp));
        if (db.Cesium() is { } cesium) result.Add(Item(Cesium, "", cesium));
        result.AddRange(db.ProxyGroupSnapshot().Select(value => Item(Proxy, value.Name.ToUpperInvariant(), value)));
        result.AddRange(db.Rules().Select(value => Item(Forward, value.Id, value)));
        result.AddRange(db.VpnServers().Select(value => Item(VpnServer, value.Id, value)));
        result.AddRange(db.VpnClients().Select(value => Item(VpnClient, value.Id, value)));
        return result.OrderBy(value => value.Kind, StringComparer.Ordinal).ThenBy(value => value.Key, StringComparer.Ordinal).ToArray();
    }

    internal static CoordinatorSetting[] Materialize(SignedCoordinatorConfiguration state)
    {
        var result = new Dictionary<(string, string), CoordinatorSetting>();
        foreach (var change in Changes(state))
            if (!Fold(change, result)) throw new InvalidDataException("Повреждена история подписанных настроек PNT.");
        return result.Values.ToArray();
    }

    internal static bool Fold(CoordinatorSettingsChange change, Dictionary<(string, string), CoordinatorSetting> state)
    {
        if (!ValidChange(change)) return false;
        if (change.Baseline is { } baseline)
            foreach (var item in baseline)
                if (!state.TryAdd(Key(item), item)) return false;
        foreach (var edit in change.Edits)
        {
            var item = edit.Setting;
            var key = Key(item);
            state.TryGetValue(key, out var old);
            if (edit.Expected != (old is null ? null : Digest(old)) || !Allowed(old, item)) return false;
            state[key] = item;
        }
        return state.Count <= MaxSettings && Compatible(state.Values, change.Edits.Select(edit => edit.Setting));
    }

    internal static bool ValidEdits(CoordinatorSettingEdit[]? edits) => edits is { Length: <= MaxEdits } &&
        edits.All(edit => edit is { Setting: { } value } && Valid(value) &&
            (edit.Expected is null || edit.Expected.Length == 64 && edit.Expected.All(char.IsAsciiHexDigitLower))) &&
        edits.Select(edit => Key(edit.Setting)).Distinct().Count() == edits.Length;

    internal static bool ValidChange(CoordinatorSettingsChange value) => value.Request != Guid.Empty && ProxyGroups.NodeId(value.Sender) &&
        ValidEdits(value.Edits) && (value.Baseline is { Length: <= MaxSettings } baseline
            ? baseline.All(Valid) && baseline.Select(Key).Distinct().Count() == baseline.Length : value.Baseline is null && value.Edits.Length > 0);

    static bool Valid(CoordinatorSetting? item)
    {
        if (item is not { Kind: not null, Key: { Length: <= 64 }, Value.ValueKind: JsonValueKind.Object } || item.Value.GetRawText().Length > 262_144) return false;
        try
        {
            return item.Kind switch
            {
                Web => item.Key == "" && item.Value.Deserialize<WebConfig>(App.Json) is { } web && web.Version > 0 &&
                    Guid.TryParseExact(web.Id, "N", out _) && (web.Enabled
                        ? web.Salt is { Length: 64 } && web.Hash is { Length: 64 } && web.Salt.All(char.IsAsciiHexDigit) && web.Hash.All(char.IsAsciiHexDigit)
                        : web.Salt == "" && web.Hash == ""),
                Ftp => item.Key == "" && item.Value.Deserialize<FtpConfig>(App.Json) is { Version: > 0 } ftp && Guid.TryParseExact(ftp.Id, "N", out _),
                Cesium => item.Key == "" && item.Value.Deserialize<CesiumConfig>(App.Json) is { } cesium && CesiumControl.Valid(cesium),
                Proxy => item.Value.Deserialize<ProxyGroup>(App.Json) is { Name: { } name } group && item.Key == name.ToUpperInvariant() && ProxyGroups.Valid(group),
                Forward => item.Value.Deserialize<Rule>(App.Json) is { Id.Length: 12, InPort: > 0 and <= 65535, ToPort: > 0 and <= 65535,
                    To.Length: > 0 and <= 255, InAddress: { }, Version: > 0 } rule && item.Key == rule.Id && rule.Id.All(char.IsAsciiHexDigit) &&
                    ProxyGroups.NodeId(rule.In) && (rule.Via is null || ProxyGroups.NodeId(rule.Via)) && Ipv4(rule.InAddress) &&
                    (ProxyGroups.NodeId(rule.To) || rule.Via is not null && Ipv4(rule.To) && rule.To != "0.0.0.0") &&
                    (string.IsNullOrEmpty(rule.OutAddress) || Ipv4(rule.OutAddress)) && rule.InInterface?.Length is null or <= 128 && rule.OutInterface?.Length is null or <= 128,
                VpnServer => item.Value.Deserialize<VpnServer>(App.Json) is { Name: not null } server && item.Key == server.Id && VpnControl.Valid(server),
                VpnClient => item.Value.Deserialize<VpnClient>(App.Json) is { Name: not null, Cert: not null, Servers: not null } client &&
                    item.Key == client.Id && VpnControl.Valid(client),
                _ => false
            };
        }
        catch (Exception error) when (error is JsonException or ArgumentException or NullReferenceException) { return false; }
    }

    static bool Ipv4(string value) => IPAddress.TryParse(value, out var address) &&
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.ToString() == value;

    static bool Allowed(CoordinatorSetting? previous, CoordinatorSetting current)
    {
        if (previous is null) return true;
        if (current.Kind == VpnClient)
        {
            var old = previous.Value.Deserialize<VpnClient>(App.Json)!;
            var next = current.Value.Deserialize<VpnClient>(App.Json)!;
            return old.Cert == next.Cert && (!old.Removed || next.Removed) && next.Version > old.Version &&
                (old.DeviceAuthority is null || old.DeviceAuthority == next.DeviceAuthority) &&
                (old.ProtectedIdentity is null || old.ProtectedIdentity == next.ProtectedIdentity);
        }
        if (current.Kind == Forward)
        {
            var old = previous.Value.Deserialize<Rule>(App.Json)!;
            var next = current.Value.Deserialize<Rule>(App.Json)!;
            return (!old.Removed || next.Removed) && next.Version > old.Version;
        }
        return true;
    }

    static bool Compatible(IEnumerable<CoordinatorSetting> values, IEnumerable<CoordinatorSetting> edited)
    {
        var settings = values.ToArray();
        var ports = settings.Where(value => value.Kind == Forward).Select(value => value.Value.Deserialize<Rule>(App.Json)!).Where(rule => !rule.Removed).ToArray();
        var web = settings.FirstOrDefault(value => value.Kind == Web)?.Value.Deserialize<WebConfig>(App.Json)?.Enabled == true;
        var ftp = settings.FirstOrDefault(value => value.Kind == Ftp)?.Value.Deserialize<FtpConfig>(App.Json)?.Enabled == true;
        static bool FtpPort(int port) => port == FtpGateway.Port || port is >= FtpGateway.PassiveFirst and <= FtpGateway.PassiveLast;
        bool Reserved(int port) => port == 442 || web && port == WebPanel.Port || ftp && FtpPort(port);
        foreach (var value in edited)
        {
            if (value.Kind == Forward && value.Value.Deserialize<Rule>(App.Json) is { Removed: false } rule &&
                (Reserved(rule.InPort) || ports.Any(other => other.Id != rule.Id && other.In == rule.In && other.InPort == rule.InPort &&
                    (other.InAddress == rule.InAddress || other.InAddress == "0.0.0.0" || rule.InAddress == "0.0.0.0")))) return false;
            if (value.Kind == Web && web && ports.Any(rule => rule.InPort == WebPanel.Port) ||
                value.Kind == Ftp && ftp && ports.Any(rule => FtpPort(rule.InPort))) return false;
        }
        return true;
    }
}

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration ChangeSettings(Store db, X509Certificate2 identity, CoordinatorSettingsIntent intent)
    {
        return db.ChangeCoordinatorMembership(tx =>
        {
            var local = Read(tx.State) ?? throw new IOException("Координатор PNT не настроен.");
            var current = local.State.Configuration;
            if (intent.Cluster != current.Cluster || intent.Coordinator != current.Coordinator || Certificate.Id(identity) != current.Coordinator ||
                !current.Members.Any(member => member.Node == intent.Sender && !CoordinatorRevocations.Contains(db, member.Node, member.Fingerprint)))
                throw new UnauthorizedAccessException("Заявка настроек поступила вне действующего состава PNT.");
            if (CoordinatorClusterSettings.Changes(local.State).FirstOrDefault(change => change.Request == intent.Request) is { } known)
            {
                if (known.Sender != intent.Sender || CoordinatorClusterSettings.Digest(known.Edits) != CoordinatorClusterSettings.Digest(intent.Edits))
                    throw new UnauthorizedAccessException("Идентификатор уже принадлежит другой заявке настроек PNT.");
                return local.State;
            }
            RequireChange(db, identity, intent.Revision, tx.State);
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db)) throw new IOException("Настройки заморожены на время обновления PNT.");

            var change = new CoordinatorSettingsChange(intent.Request, intent.Sender,
                current.SettingsHash is null ? CoordinatorClusterSettings.Snapshot(db) : null, intent.Edits);
            var previous = CoordinatorClusterSettings.Materialize(local.State).ToDictionary(CoordinatorClusterSettings.Key);
            if (!CoordinatorClusterSettings.Fold(change, previous) || BuildSettingsStep(current, Guid.NewGuid(), change) is not { } next)
                throw new InvalidOperationException("Настройка изменилась или конфликтует с действующей конфигурацией PNT.");
            var state = Sign(next, identity, settings: change) with { Authority = AdvanceProof(local.State, null, settings: change) };
            CoordinatorClusterSettings.CheckWireSize(state);
            tx.ApplyClusterSettings(previous.Values);
            tx.SetState(Serialize(local with { State = state }));
            return state;
        });
    }

    static CoordinatorConfiguration? BuildSettingsStep(CoordinatorConfiguration previous, Guid revision, CoordinatorSettingsChange change) =>
        (previous.SettingsHash is null) == (change.Baseline is not null) && CoordinatorClusterSettings.ValidChange(change) &&
        previous.Members.Any(member => member.Node == change.Sender)
            ? NextAuthority(previous, previous.Coordinator, revision) with { SettingsHash = CoordinatorClusterSettings.StepHash(previous.SettingsHash, change) }
            : null;
}
