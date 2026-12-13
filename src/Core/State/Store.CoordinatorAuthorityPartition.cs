using Pnt.Cluster;

namespace Pnt.Core;

sealed partial class Store
{
    internal bool ChangeCoordinatorPartition(Func<string?, string?> change) => ChangeMeta(CoordinatorPartitionState.Key, change);
}
