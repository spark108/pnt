using Pnt.Cluster;

namespace Pnt.Core;

sealed partial class Store
{
    internal bool ChangeCoordinatorMetadata(Func<string?, string?> change) => ChangeMeta(CoordinatorState.Key, change);
}
