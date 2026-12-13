using System.Text.Json;
using Pnt.Cluster;
using Pnt.Proxy;

namespace Pnt.Core;

sealed partial class Store
{
    const string ProxyGroupsKey = "proxy_groups";
    static ProxyGroup[] ReadProxyGroups(string? value) => JsonSerializer.Deserialize<ProxyGroup[]>(value ?? "[]", App.Json) ?? [];
    internal ProxyGroup[] ProxyGroupSnapshot() => ReadProxyGroups(Get(ProxyGroupsKey));

    internal bool ChangeProxyGroups(Func<ProxyGroup[], ProxyGroup[]?> change)
    {
        var changed = false;
        if (RouteSettings(() =>
        {
            var previous = ProxyGroupSnapshot();
            if (change(previous) is not { } groups) return [];
            var old = previous.ToDictionary(group => group.Name, StringComparer.OrdinalIgnoreCase);
            var edits = groups.Where(group => old.GetValueOrDefault(group.Name) != group).Select(group =>
                CoordinatorClusterSettings.Change(CoordinatorClusterSettings.Proxy, group.Name.ToUpperInvariant(), old.GetValueOrDefault(group.Name), group)).ToArray();
            changed = edits.Length > 0;
            return edits;
        })) return changed;
        return ChangeMeta(ProxyGroupsKey, raw =>
        {
            RequireLegacyClusterSettings();
            return change(ReadProxyGroups(raw)) is { } groups ? JsonSerializer.Serialize(groups, App.Json) : null;
        });
    }

    internal bool MergeProxyGroups(ProxyGroup[]? incoming)
    {
        if (incoming is not { Length: > 0 }) return false;
        if (remote is not null) return remote.Call<bool>(nameof(MergeProxyGroups), (object)incoming);
        if (!LegacyClusterSettings) return false;
        var valid = incoming.Where(ProxyGroups.Valid).ToArray();
        if (valid.Length == 0) return false;
        return ChangeMeta(ProxyGroupsKey, raw =>
        {
            if (!LegacyClusterSettings) return null;
            var current = ReadProxyGroups(raw);
            var groups = current.ToDictionary(group => group.Name, StringComparer.OrdinalIgnoreCase);
            var changed = false;
            foreach (var group in valid)
            {
                groups.TryGetValue(group.Name, out var old);
                var merged = ProxyGroups.Merge(old, group);
                if (merged == old) continue;
                groups[group.Name] = merged;
                changed = true;
            }
            return changed ? JsonSerializer.Serialize(groups.Values, App.Json) : null;
        });
    }
}
