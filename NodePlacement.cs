namespace Pnt;

internal sealed record NodePlacement(string Child, string? Parent, long Version)
{
    internal bool Valid(long latest) => ValidId(Child) && Version > 0 && Version <= latest &&
        (Parent is null || Parent != Child && ValidId(Parent));

    static bool ValidId(string? id) => id is { Length: 16 } && id.All(char.IsAsciiHexDigitLower);

    internal static Dictionary<string, string> Parents(IEnumerable<Node> members, IEnumerable<NodePlacement> placements)
    {
        var active = members.Where(node => !node.Removed).Select(node => node.Id).ToHashSet();
        return Parents(placements.Where(edge => active.Contains(edge.Child) && edge.Parent is { } parent && active.Contains(parent)));
    }

    internal static Dictionary<string, string> FailureDomains(IEnumerable<NodePlacement> placements)
    {
        // Keep recorded dependencies even when a parent is absent from the active member list.
        var parents = Parents(placements);
        return parents.Keys.ToDictionary(child => child, Root, StringComparer.Ordinal);

        string Root(string node)
        {
            while (parents.TryGetValue(node, out var parent)) node = parent;
            return node;
        }
    }

    static Dictionary<string, string> Parents(IEnumerable<NodePlacement> placements)
    {
        var parents = new Dictionary<string, string>(StringComparer.Ordinal);
        // Concurrent assignments can form a cycle after replication. Keep the newer edges first.
        foreach (var edge in placements.OrderByDescending(edge => edge.Version).ThenBy(edge => edge.Child, StringComparer.Ordinal))
            if (edge.Parent is { } parent && !parents.ContainsKey(edge.Child) &&
                !CreatesCycle(parents, edge.Child, parent)) parents.Add(edge.Child, parent);
        return parents;
    }

    internal static bool CreatesCycle(IReadOnlyDictionary<string, string> parents, string child, string parent)
    {
        for (string? ancestor = parent; ancestor is not null; ancestor = parents.GetValueOrDefault(ancestor))
            if (ancestor == child) return true;
        return false;
    }

    internal static IEnumerable<(Node Node, string DisplayId)> Tree(IEnumerable<Node> nodes, IEnumerable<NodePlacement> placements)
    {
        var active = nodes.Where(node => !node.Removed).ToArray();
        var parents = Parents(active, placements);
        var children = active.Where(node => parents.ContainsKey(node.Id)).ToLookup(node => parents[node.Id]);
        var branches = new Stack<(Node Node, string Prefix, bool Last)>();
        void PushChildren(string parent, string prefix)
        {
            var siblings = children[parent].ToArray();
            for (var i = siblings.Length - 1; i >= 0; i--)
                branches.Push((siblings[i], prefix, i == siblings.Length - 1));
        }

        foreach (var root in active.Where(node => !parents.ContainsKey(node.Id)))
        {
            yield return (root, root.Id);
            PushChildren(root.Id, "");
            while (branches.TryPop(out var branch))
            {
                yield return (branch.Node, branch.Prefix + (branch.Last ? "└ " : "├ ") + branch.Node.Id);
                PushChildren(branch.Node.Id, branch.Prefix + (branch.Last ? "  " : "│ "));
            }
        }
    }
}

sealed partial class Store
{
    internal NodePlacement[] NodePlacements()
    {
        if (remote is not null) return remote.Call<NodePlacement[]>(nameof(NodePlacements));
        return CoordinatorState.Load(this)?.Configuration is { Mode: CoordinatorState.Ready } authority
            ? authority.Members.Where(member => member.Parent is not null)
                .Select(member => new NodePlacement(member.Node, member.Parent, authority.Sequence)).ToArray()
            : All<NodePlacement>("node_placements").ToArray();
    }

    internal bool ChangeNodePlacement(string child, string? parent, string? expectedParent = null)
    {
        if (remote is not null) return remote.Call<bool>(nameof(ChangeNodePlacement), child, parent, expectedParent);
        return Write(connection =>
        {
            if (CoordinatorState.Load(this) is not null)
                throw new UnauthorizedAccessException("Размещение узлов изменяет только действующий координатор PNT.");
            using var batch = new SyncBatch(connection);
            var members = batch.Read<Node>("nodes");
            if (!members.Any(node => !node.Removed && node.Id == child) ||
                parent is not null && !members.Any(node => !node.Removed && node.Id == parent))
                throw new ArgumentException("Узел размещения или дочерний узел не найден.");

            var placements = batch.Read<NodePlacement>("node_placements");
            var current = placements.FirstOrDefault(edge => edge.Child == child);
            if (expectedParent is not null && current?.Parent != expectedParent)
                throw new ArgumentException("Указанный узел не является текущим родителем.");
            if (parent is not null && NodePlacement.CreatesCycle(NodePlacement.Parents(members, placements), child, parent))
                throw new ArgumentException("Связь размещения образует цикл.");
            if (current?.Parent == parent) return false;

            var changed = new NodePlacement(child, parent, Math.Max(App.Now, (current?.Version ?? 0) + 1));
            batch.PutPlacement(changed);
            batch.Commit();
            return true;
        });
    }
}
