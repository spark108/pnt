using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorTapAddressChange(string Node, int Previous, int? Current);
internal sealed record CoordinatorTapMap(string Cluster, Guid Authority, string Coordinator, TapConfig Config, long Generation,
    TapPool? Pool, CoordinatorTapAddressChange[] Changes, string[] Unassigned);
internal sealed record SignedCoordinatorTap(CoordinatorTapMap Map, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorTapReconciliation(TapPool Pool, CoordinatorTapAddressChange[] Changes, string[] Unassigned);

internal static class CoordinatorTap
{
    internal const string Key = "coordinator:tap";

    internal static SignedCoordinatorTap? Published(Store db) =>
        ReadyAuthority(db) is { } authority ? Published(db, authority) : null;

    internal static SignedCoordinatorTap? Published(Store db, CoordinatorConfiguration authority)
    {
        if (authority.Mode != CoordinatorState.Ready || authority.Cluster != db.Get("cluster")) return null;
        var saved = JsonSerializer.Deserialize<SignedCoordinatorTap>(db.Get(Key) ?? "null", App.Json);
        return saved is { Map: { } map } && map.Config == db.TapConfig() &&
            SamePool(map.Pool, db.TapPool()) && Valid(saved, authority) ? saved : null;
    }

    internal static bool Accept(Store db, SignedCoordinatorTap incoming) => db.ChangeCoordinatorTap((_, _, previous) =>
    {
        var authority = ReadyAuthority(db);
        if (authority is null || !Valid(incoming, authority) || previous is not null &&
            (incoming.Map.Config.Version < previous.Map.Config.Version ||
             incoming.Map.Config.Version == previous.Map.Config.Version && incoming.Map.Config != previous.Map.Config ||
             previous.Map.Authority == incoming.Map.Authority && previous.Map.Generation >= incoming.Map.Generation))
            return null;
        return incoming;
    }) is not null;

    internal static SignedCoordinatorTap Configure(Store db, X509Certificate2 identity, Guid expectedAuthority,
        string? expectedConfig, bool enabled, string? subnet)
    {
        if (subnet is not null && (!enabled || !TapControl.ValidSubnet(subnet)))
            throw new ArgumentException("Укажите IPv4-подсеть /24 только при включении TAP.");
        SignedCoordinatorTap? result = null;
        db.ChangeCoordinatorTap((config, local, previous) =>
        {
            var authority = LocalAuthority(db, identity);
            if (authority is null || authority.Revision != expectedAuthority)
                throw new UnauthorizedAccessException("Изменять TAP может только действующий координатор PNT.");
            if (UpdateBlocksTap(db))
                throw new InvalidOperationException("Настройки TAP временно заблокированы при обновлении PNT.");
            if (config?.Id != expectedConfig)
                throw new InvalidOperationException("Конфигурация TAP изменилась. Повторите команду после синхронизации.");

            var selected = subnet ?? config?.Subnet ?? TapControl.DefaultSubnet;
            var desired = config is not null && config.Enabled == enabled && config.Subnet == selected ? config :
                new TapConfig(Guid.NewGuid().ToString("N"), checked((config?.Version ?? 0) + 1), enabled, selected);
            if (!TapControl.ValidConfig(desired)) throw new InvalidOperationException("Ревизия конфигурации TAP исчерпана.");
            result = SignMap(db, identity, authority, desired, local, previous, null);
            if (result is not null) return result;
            result = previous;
            return null;
        }, identity);
        return result!;
    }

    // The transport supplies the authenticated peer ID. A raw snapshot is evidence only from its allocator.
    internal static SignedCoordinatorTap? Observe(Store db, X509Certificate2 identity, string? sender = null,
        TapConfig? configuration = null, TapPool? pool = null) => db.ChangeCoordinatorTap((config, local, previous) =>
    {
        var authority = LocalAuthority(db, identity);
        if (authority is null || UpdateBlocksTap(db) || config is null || !TapControl.ValidConfig(config) ||
            pool is not null && (!config.Enabled || configuration != config || !TapControl.ValidPool(pool) ||
                sender != pool.Allocator || !db.Nodes().Any(node => !node.Removed && node.Id == sender &&
                    authority.Members.Any(member => member.Node == sender && member.Fingerprint == node.Cert)))) return null;
        return SignMap(db, identity, authority, config, local, previous, pool);
    }, identity);

    static bool UpdateBlocksTap(Store db) => CoordinatorRolloutRuntime.LocalMode(db) is
        CoordinatorRolloutRuntime.AuditUpdate or CoordinatorRolloutRuntime.AuditAdministrator;

    static SignedCoordinatorTap? SignMap(Store db, X509Certificate2 identity, CoordinatorConfiguration authority, TapConfig config,
        TapPool? local, SignedCoordinatorTap? previous, TapPool? foreign)
    {
        var pool = local;
        CoordinatorTapAddressChange[] changes = [];
        string[] unassigned = [];
        if (config.Enabled)
        {
            var nodes = db.Nodes().ToDictionary(node => node.Id, StringComparer.Ordinal);
            var active = authority.Members.Where(member => nodes.TryGetValue(member.Node, out var node) &&
                !node.Removed && member.Fingerprint == node.Cert).ToArray();
            var normalized = Reconcile(local, foreign, active, nodes.Keys.ToHashSet(StringComparer.Ordinal));
            (pool, changes, unassigned) = (normalized.Pool, normalized.Changes, normalized.Unassigned);
        }
        if (previous is not null && previous.Map.Authority == authority.Revision && previous.Map.Config == config &&
            SamePool(previous.Map.Pool, pool) && previous.Map.Unassigned.SequenceEqual(unassigned) && Valid(previous, authority)) return null;
        var generation = previous?.Map.Authority == authority.Revision ? checked(previous.Map.Generation + 1) : 1;
        var map = new CoordinatorTapMap(authority.Cluster, authority.Revision, authority.Coordinator, config,
            generation, pool, changes, unassigned);
        return new(map, identity.RawData, CoordinatorMigration.Sign(SignedBytes(map), identity));
    }

    internal static CoordinatorTapReconciliation Reconcile(TapPool? local, TapPool? foreign,
        IReadOnlyCollection<CoordinatorMember> active, IReadOnlySet<string> knownNodes)
    {
        var ranked = active.OrderByDescending(member => member.Priority).ThenBy(member => member.Node, StringComparer.Ordinal)
            .Select(member => member.Node).ToArray();
        var incoming = foreign?.Octets.Where(pair => knownNodes.Contains(pair.Key)).ToDictionary(StringComparer.Ordinal) ??
            new Dictionary<string, int>(StringComparer.Ordinal);
        var current = local?.Octets ?? new Dictionary<string, int>(StringComparer.Ordinal);
        var previous = local ?? foreign;
        var nodes = ranked.Concat(current.Keys.Concat(incoming.Keys).Order(StringComparer.Ordinal)).Distinct(StringComparer.Ordinal).ToArray();
        int Desired(string node) => current.TryGetValue(node, out var octet) ? octet : incoming.GetValueOrDefault(node);

        var seen = new HashSet<int>();
        var addresses = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var node in nodes)
        {
            var octet = Desired(node);
            if (octet > 0 && seen.Add(octet)) addresses.Add(node, octet);
        }
        var free = new SortedSet<int>(Enumerable.Range(1, 254).Except(seen));
        var unassigned = new List<string>();
        var changes = new List<CoordinatorTapAddressChange>();
        foreach (var node in ranked)
        {
            var previousOctet = Desired(node);
            if (!addresses.TryGetValue(node, out var octet))
            {
                var alternate = incoming.GetValueOrDefault(node);
                octet = free.Contains(alternate) ? alternate : free.Min;
                if (octet > 0)
                {
                    free.Remove(octet);
                    addresses.Add(node, octet);
                }
                else unassigned.Add(node);
            }
            if (previousOctet > 0 && previousOctet != octet)
                changes.Add(new(node, previousOctet, octet == 0 ? null : octet));
        }

        if (previous is not null && SameAddresses(previous.Octets, addresses))
            return new(previous, [.. changes], [.. unassigned]);
        var allocator = previous is not null && addresses.ContainsKey(previous.Allocator) ? previous.Allocator :
            addresses.Keys.First();
        var replace = previous is null || previous.Revision >= long.MaxValue - 1 ||
            previous.Octets.Any(pair => addresses.GetValueOrDefault(pair.Key) != pair.Value);
        var next = new TapPool(replace ? Guid.NewGuid().ToString("N") : previous!.Id, allocator,
            replace ? 1 : previous!.Revision + 1, addresses);
        return new(next, [.. changes], [.. unassigned]);
    }

    internal static CoordinatorConfiguration? ReadyAuthority(Store db)
    {
        if (CoordinatorState.Load(db)?.Configuration is not { Mode: CoordinatorState.Ready } authority ||
            !CoordinatorState.WasActivated(db) || authority.Cluster != db.Get("cluster") || db.Get("left") == "1" ||
            db.Self() is not { Removed: false } local || CoordinatorRevocations.Contains(db, local) ||
            !authority.Members.Any(member => member.Node == local.Id && member.Fingerprint == local.Cert))
            return null;
        return db.Resolve(authority.Coordinator) is { } node && authority.Members.Any(member =>
            member.Node == node.Id && member.Fingerprint == node.Cert) ? authority : null;
    }

    static CoordinatorConfiguration? LocalAuthority(Store db, X509Certificate2 identity)
    {
        var authority = ReadyAuthority(db);
        var local = Certificate.Id(identity);
        return authority is not null && authority.Coordinator == local && db.Get("self") == local &&
            authority.Members.Any(member => member.Node == local && member.Fingerprint == Certificate.Fingerprint(identity))
            ? authority : null;
    }

    static bool Valid(SignedCoordinatorTap proof, CoordinatorConfiguration authority)
    {
        var map = proof.Map;
        if (map is null || map.Cluster != authority.Cluster || map.Authority != authority.Revision ||
            map.Coordinator != authority.Coordinator || map.Generation <= 0 ||
            !TapControl.ValidConfig(map.Config) || (map.Config.Enabled || map.Pool is not null) && !TapControl.ValidPool(map.Pool) ||
            map.Changes is not { Length: <= CoordinatorState.InitialPriority } ||
            map.Unassigned is not { Length: <= CoordinatorState.InitialPriority }) return false;
        if (!map.Config.Enabled && (map.Changes.Length != 0 || map.Unassigned.Length != 0)) return false;
        var known = authority.Members.Select(member => member.Node).ToHashSet(StringComparer.Ordinal);
        if (map.Unassigned.Any(node => !known.Contains(node) || map.Pool?.Octets.ContainsKey(node) == true) ||
            map.Unassigned.Distinct(StringComparer.Ordinal).Count() != map.Unassigned.Length ||
            map.Changes.Any(change => change is null || !known.Contains(change.Node) || change.Previous is < 1 or > 254 ||
                change.Current == change.Previous || (change.Current is { } octet ?
                    map.Pool?.Octets.GetValueOrDefault(change.Node) != octet || octet is < 1 or > 254 :
                    !map.Unassigned.Contains(change.Node, StringComparer.Ordinal))) ||
            map.Changes.Select(change => change.Node).Distinct(StringComparer.Ordinal).Count() != map.Changes.Length)
            return false;
        var signer = authority.Members.First(member => member.Node == authority.Coordinator);
        return CoordinatorMigration.Verify(SignedBytes(map), signer.Node, signer.Fingerprint, proof.Certificate, proof.Signature);
    }

    static bool SamePool(TapPool? left, TapPool? right) => left is null ? right is null :
        right is not null && left.Id == right.Id && left.Revision == right.Revision && left.Allocator == right.Allocator &&
            SameAddresses(left.Octets, right.Octets);

    static bool SameAddresses(Dictionary<string, int> left, Dictionary<string, int> right) =>
        left.Count == right.Count && left.All(pair => right.GetValueOrDefault(pair.Key) == pair.Value);

    static byte[] SignedBytes(CoordinatorTapMap map) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-tap-v1", Map = map }, App.Json);
}

sealed partial class Store
{
    internal SignedCoordinatorTap? ChangeCoordinatorTap(Func<TapConfig?, TapPool?, SignedCoordinatorTap?, SignedCoordinatorTap?> change,
        X509Certificate2? publisher = null) => WriteCoordinatorMetadata((read, write) =>
    {
        T? Get<T>(string key) => JsonSerializer.Deserialize<T>(read(key) ?? "null", App.Json);
        var result = change(Get<TapConfig>(TapConfigKey), Get<TapPool>(TapPoolKey), Get<SignedCoordinatorTap>(CoordinatorTap.Key));
        if (result is not null)
        {
            if (publisher is not null) CoordinatorTickets.RecordTap(read, write, this, publisher, result.Map);
            write(TapConfigKey, result.Map.Config);
            write(TapPoolKey, result.Map.Pool);
            write(CoordinatorTap.Key, result);
        }
        return result;
    });
}
