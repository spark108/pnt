using Pnt.Cluster;
using Pnt.Core;

namespace Pnt.Update;

internal sealed partial class CoordinatorRolloutRuntime
{
    internal static bool CanRecoverCoordinator(Store db) =>
        ReadLocal(db) is null or { Mode: CoordinatorState.Ready or CoordinatorUpdateState.Aborted, Restricted: false };
}
