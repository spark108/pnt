using System.Runtime.CompilerServices;
using Pnt.Core;

namespace Pnt.Cluster;

internal sealed class CoordinatorVerifiedMetadata<T>(Func<Store, string, T> verify) where T : class
{
    sealed record Snapshot(string Serialized, T Value);

    sealed class Entry
    {
        internal Snapshot? Current;
    }

    readonly ConditionalWeakTable<Store, Entry> entries = new();

    // Only suitable for comparing signed content. The database may hold a newer value.
    internal T? LastVerified(Store store) => entries.TryGetValue(store, out var entry) ? Volatile.Read(ref entry.Current)?.Value : null;

    internal T? Read(Store store, string? serialized)
    {
        if (serialized is null or "null") return null;
        var entry = entries.GetValue(store, static _ => new Entry());
        if (Volatile.Read(ref entry.Current) is { } current && current.Serialized == serialized)
            return current.Value;

        lock (entry)
        {
            if (entry.Current is { } saved && saved.Serialized == serialized) return saved.Value;
            // A revision identifier alone neither identifies the signed bytes nor proves their integrity.
            var value = verify(store, serialized);
            Volatile.Write(ref entry.Current, new Snapshot(serialized, value));
            return value;
        }
    }
}
