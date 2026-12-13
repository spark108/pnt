using Pnt.Update;

namespace Pnt.Core;

sealed partial class Store
{
    internal bool ChangeCoordinatorUpdateMetadata(Func<string?, string?> change) => ChangeMeta(CoordinatorUpdateState.Key, change);
}
