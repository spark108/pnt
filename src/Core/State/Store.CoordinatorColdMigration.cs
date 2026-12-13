namespace Pnt.Core;

sealed partial class Store
{
    internal bool ChangeColdPlan(string key, Func<string?, string?> transform) => ChangeMeta(key, transform);
}
