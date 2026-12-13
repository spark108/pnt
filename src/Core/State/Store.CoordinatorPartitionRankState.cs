using Pnt.Cluster;

namespace Pnt.Core;

sealed partial class Store
{
    internal bool ChangeCoordinatorPartitionRank(bool replica, Func<string?, string?> change) =>
        ChangeMeta(replica ? CoordinatorPartitionRankState.ReplicaKey : CoordinatorPartitionRankState.JournalKey, change);
}
