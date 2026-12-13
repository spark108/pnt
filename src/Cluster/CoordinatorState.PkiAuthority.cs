using Pnt.Core;

namespace Pnt.Cluster;

internal static partial class CoordinatorState
{
    internal static bool IsPkiAuthority(Store db, Guid revision, string node) =>
        verified.Read(db, db.Get(Key))?.History.Any(state => state.Revision == revision && state.Coordinator == node) == true;
}
