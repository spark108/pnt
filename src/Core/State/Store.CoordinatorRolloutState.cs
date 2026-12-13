using Pnt.Update;

namespace Pnt.Core;

sealed partial class Store
{
    internal bool ChangeCoordinatorRollout(Func<string?, string?> change) => ChangeMeta(CoordinatorRolloutState.Key, change);
    internal bool ChangeCoordinatorRolloutRelease(Func<string?, string?> change) => ChangeMeta(CoordinatorRolloutState.ReleaseKey, change);
}
