namespace Pnt.Core;

sealed partial class Store
{
    internal bool RecordCoordinatorRejoin(string key, string value) =>
        ChangeMeta(key, old => old == value ? null : value);
}
