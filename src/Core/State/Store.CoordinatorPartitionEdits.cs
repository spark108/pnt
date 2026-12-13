using Pnt.Cluster;

namespace Pnt.Core;

sealed partial class Store
{
    internal bool ChangeCoordinatorPartitionEdits(bool replica, Func<string?, string?> change) =>
        ChangeMeta(replica ? CoordinatorPartitionEdits.ReplicaKey : CoordinatorPartitionEdits.AuthoredKey, change);
}
