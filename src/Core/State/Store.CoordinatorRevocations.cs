namespace Pnt.Core;

sealed partial class Store
{
    internal bool RecordCoordinatorRevocations(string key, Func<string?, string?> write) => ChangeMeta(key, write);
}
