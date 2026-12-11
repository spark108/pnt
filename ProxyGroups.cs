using System.Text.Json;

namespace Pnt;

record ProxyGroup(string Name, string Id, long Version, string Writer, bool Removed, ProxyGroupAddress[] Addresses, ProxyGroupTarget[] Targets);
record ProxyGroupAddress(string Destination, long Version, string Writer, bool Removed);
record ProxyGroupTarget(string Node, long Version, string Writer, string[] Exits);

static class ProxyGroups
{
    internal static string Name(string value)
    {
        var name = value.Trim();
        if (name.Length is < 1 or > 64 || name.StartsWith('-') || name.Any(char.IsControl) ||
            name.Equals("create", StringComparison.OrdinalIgnoreCase) || name.Equals("remove", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Укажите имя группы прокси длиной до 64 символов.");
        return name;
    }

    internal static ProxyGroup? Find(IEnumerable<ProxyGroup> groups, string name) =>
        groups.FirstOrDefault(group => group.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    internal static ProxyRule[] Rows(IEnumerable<ProxyGroup> groups, string self) =>
        [.. groups.Where(group => !group.Removed).OrderBy(group => group.Name, StringComparer.OrdinalIgnoreCase)
            .SelectMany(group => (group.Targets.FirstOrDefault(target => target.Node == self)?.Exits ?? [])
                .Select((exit, index) => new ProxyRule("Group: " + group.Name, exit, index + 1, group.Name)))];

    internal static ProxyGroup Change(ProxyGroup? group, string name, string action, string writer,
        string[] addresses, string target, string? exit)
    {
        if (action == "group-create")
        {
            if (group is { Removed: false }) throw new ArgumentException("Группа прокси уже существует.");
            return new(name, Guid.NewGuid().ToString("N"), Next(group?.Version ?? 0), writer, false, [], []);
        }
        if (group is null || group.Removed) throw new ArgumentException("Группа прокси не найдена.");
        if (action == "group-remove")
            return group with { Removed = true, Version = Next(group.Version), Writer = writer, Addresses = [], Targets = [] };
        if (action is "group-address-list" or "group-node-list") return group;
        if (action is "group-address-add" or "group-address-remove")
        {
            var removed = action == "group-address-remove";
            var entries = group.Addresses.ToDictionary(entry => entry.Destination, StringComparer.Ordinal);
            var changed = false;
            foreach (var address in addresses)
            {
                entries.TryGetValue(address, out var old);
                if (removed && (old is null || old.Removed)) throw new ArgumentException("Адрес в группе не найден.");
                if (old?.Removed == removed) continue;
                entries[address] = new(address, Next(old?.Version ?? 0), writer, removed);
                changed = true;
            }
            return changed ? group with { Addresses = [.. entries.Values] } : group;
        }

        var previous = group.Targets.FirstOrDefault(entry => entry.Node == target);
        var exits = previous?.Exits ?? [];
        var index = Array.IndexOf(exits, exit);
        if (action == "group-node-add")
        {
            if (index >= 0) return group;
            exits = [.. exits, exit!];
        }
        else
        {
            if (index < 0) throw new ArgumentException("Узел выхода в группе не найден.");
            if (action == "group-node-remove") exits = [.. exits.Where(value => value != exit)];
            else
            {
                var adjacent = index + (action == "group-node-up" ? -1 : 1);
                if (adjacent < 0 || adjacent >= exits.Length) return group;
                exits = (string[])exits.Clone();
                (exits[index], exits[adjacent]) = (exits[adjacent], exits[index]);
            }
        }
        return group with { Targets = [.. group.Targets.Where(entry => entry != previous),
            new(target, Next(previous?.Version ?? 0), writer, exits)] };
    }

    static long Next(long version) => Math.Max(App.Now, version + 1);
    static bool Newer(long version, string writer, long oldVersion, string oldWriter) =>
        version > oldVersion || version == oldVersion && string.CompareOrdinal(writer, oldWriter) > 0;

    internal static ProxyGroup Merge(ProxyGroup? old, ProxyGroup incoming)
    {
        if (old is null) return incoming;
        var incomingWins = Newer(incoming.Version, incoming.Writer, old.Version, old.Writer);
        if (old.Id != incoming.Id || old.Removed || incoming.Removed) return incomingWins ? incoming : old;

        var addresses = old.Addresses.ToDictionary(entry => entry.Destination);
        var targets = old.Targets.ToDictionary(entry => entry.Node);
        var changed = false;
        foreach (var address in incoming.Addresses)
            if (!addresses.TryGetValue(address.Destination, out var previous) ||
                Newer(address.Version, address.Writer, previous.Version, previous.Writer))
            {
                addresses[address.Destination] = address;
                changed = true;
            }
        foreach (var target in incoming.Targets)
            if (!targets.TryGetValue(target.Node, out var previous) || Newer(target.Version, target.Writer, previous.Version, previous.Writer))
            {
                targets[target.Node] = target;
                changed = true;
            }
        return changed ? old with { Addresses = [.. addresses.Values], Targets = [.. targets.Values] } : old;
    }

    internal static bool Valid(ProxyGroup group)
    {
        static bool Stamp(long version, string writer) => version is > 0 and < long.MaxValue - 1 && NodeId(writer);
        try
        {
            return group is { Name: not null, Addresses: not null, Targets: not null } && Name(group.Name) == group.Name &&
                Guid.TryParseExact(group.Id, "N", out _) && Stamp(group.Version, group.Writer) &&
                (group.Removed ? group.Addresses.Length == 0 && group.Targets.Length == 0 :
                    group.Addresses.All(entry => entry is { Destination: { Length: > 0 and <= 256 } } &&
                        ProxyControl.Normalize(entry.Destination) == entry.Destination && Stamp(entry.Version, entry.Writer)) &&
                    group.Addresses.DistinctBy(entry => entry.Destination).Count() == group.Addresses.Length &&
                    group.Targets.All(entry => entry is { Exits: not null } && NodeId(entry.Node) && Stamp(entry.Version, entry.Writer) &&
                        entry.Exits.All(exit => NodeId(exit) && exit != entry.Node) && entry.Exits.Distinct().Count() == entry.Exits.Length) &&
                    group.Targets.DistinctBy(entry => entry.Node).Count() == group.Targets.Length);
        }
        catch (ArgumentException) { return false; }
    }

    internal static bool NodeId(string? value) => value is { Length: 16 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}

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
