using Pnt.Cluster;

namespace Pnt.Core;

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
