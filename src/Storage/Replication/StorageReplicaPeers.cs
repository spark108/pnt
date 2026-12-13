using Pnt.Core;

namespace Pnt.Storage;

internal sealed partial class StorageNetwork
{
    internal bool CanReclaim(StorageSyncTarget[] peers) => peers.Length != 0 && PriorityMetadataReady(peers);

    internal NodePlacement[] StoragePlacements() => members.NodePlacements();

    internal IEnumerable<StorageSyncTarget> PreferOtherHosts(IEnumerable<StorageSyncTarget> peers, string hash)
    {
        var parents = NodePlacement.Parents(members.Nodes(), members.NodePlacements());
        var localHost = Host(self);
        return peers.OrderBy(peer => Host(peer.Node) == localHost)
            .ThenByDescending(peer => StorageFileSystem.PlacementRank(hash, peer.Node), StringComparer.Ordinal);

        string Host(string id)
        {
            while (parents.TryGetValue(id, out var parent)) id = parent;
            return id;
        }
    }
}
