using System.Text.Json;

namespace Pnt;

internal static class CoordinatorRevocations
{
    const string Key = "coordinator:revocations";

    internal static SignedCoordinatorRevocation[] Load(Store db) => Read(db.Get(Key));
    internal static SignedCoordinatorRevocation[]? Published(Store db) => Load(db) is { Length: > 0 } records ? records : null;

    internal static bool Contains(Store db, Node? node) => node is not null && Contains(db, node.Id, node.Cert);

    internal static bool Contains(Store db, string node, string fingerprint) =>
        Load(db).Any(revocation => revocation.Decision.Node == node && revocation.Decision.Fingerprint == fingerprint);

    internal static SignedCoordinatorRevocation[] Apply(Store db, IEnumerable<SignedCoordinatorRevocation> incoming,
        IReadOnlyList<Node>? signedAdmissions = null)
    {
        SignedCoordinatorRevocation[] accepted = [];
        db.RecordCoordinatorRevocations(Key, previous =>
        {
            if (CoordinatorState.Load(db)?.Configuration is not { Mode: CoordinatorState.Ready, AdministratorKey: { } key } current ||
                db.Get("cluster") != current.Cluster)
                return null;
            var saved = Read(previous);
            var revoked = saved.Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
            var known = db.Nodes().ToDictionary(node => node.Id, StringComparer.Ordinal);
            foreach (var admission in signedAdmissions ?? []) known.TryAdd(admission.Id, admission);
            accepted = incoming.Where(value => value?.Decision is { Node: { Length: 16 } id } decision &&
                known.TryGetValue(id, out var node) &&
                !revoked.Contains((decision.Node, decision.Fingerprint)) &&
                CoordinatorRevocation.Verify(value, key, current.Cluster, node.Id, node.Cert) &&
                revoked.Add((decision.Node, decision.Fingerprint))).ToArray();
            if (accepted.Length == 0) return null;
            return JsonSerializer.Serialize(saved.Concat(accepted), App.Json);
        });
        return accepted;
    }

    static SignedCoordinatorRevocation[] Read(string? value) =>
        value is null ? [] : JsonSerializer.Deserialize<SignedCoordinatorRevocation[]>(value, App.Json) ??
            throw new InvalidDataException("Журнал подписанных отзывов PNT повреждён.");
}

sealed partial class Store
{
    internal bool RecordCoordinatorRevocations(string key, Func<string?, string?> write) => ChangeMeta(key, write);
}
