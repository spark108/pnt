namespace Pnt.Core;

sealed partial class Store
{
    internal void WriteCoordinatorRolloutNode(string key, string json) => ChangeMeta(key, _ => json);
}
