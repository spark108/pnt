using System.Text.Json;

namespace Pnt.Tap;

internal sealed record TapAddressNotice(string Type, Guid EventId, string NodeId, string? OldIp, string? NewIp,
    Guid? Authority, long? Generation, string? Epoch);

internal sealed class TapAddressWatch(string node)
{
    bool started;
    string? lastIp;

    internal TapAddressNotice? Observe(TapMapInfo map)
    {
        var available = map.Addresses.FirstOrDefault(address => address.Node == node && address.Applied)?.Address;
        if (started && (available is null || available == lastIp)) return null;
        var notice = new TapAddressNotice(started ? "address-changed" : "snapshot", Guid.NewGuid(), node,
            lastIp, available, map.Authority, map.Generation, map.Epoch);
        lastIp = available;
        started = true;
        return notice;
    }

    internal static async Task Write(Func<TapMapInfo> read, string node, TextWriter output, CancellationToken token)
    {
        var watch = new TapAddressWatch(node);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        do
        {
            token.ThrowIfCancellationRequested();
            if (watch.Observe(read()) is not { } notice) continue;
            var line = JsonSerializer.Serialize(notice, App.Json);
            await output.WriteLineAsync(line.AsMemory(), token);
            await output.FlushAsync(token);
        }
        while (await timer.WaitForNextTickAsync(token));
    }
}
