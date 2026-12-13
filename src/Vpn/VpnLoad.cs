using Pnt.Core;

namespace Pnt.Vpn;

internal sealed record VpnLoadSample(string Node, int Percent, long SampledAt);

internal static class VpnLoad
{
    internal const string CatalogCommand = "vpn-load-v1";
    const int CatalogBudgetMs = 1_500;
    const int ClockSkewMs = 5_000;

    internal static VpnLoadSample? FromSnapshot(string node, NodeMetricsResult snapshot, long now)
    {
        if (snapshot.Status != "ready" || snapshot.Series.LastOrDefault() is not { } latest ||
            !Fresh(latest.Time, now)) return null;

        var cutoff = Math.Max(now, latest.Time) - NodeMetrics.FreshnessMs;
        var cpu = snapshot.Series.Where(sample => sample.Time > cutoff && sample.Cpu is >= 0 and <= 100)
            .Average(sample => sample.Cpu);
        var ram = latest is { RamUsedBytes: >= 0, RamTotalBytes: > 0 } && latest.RamUsedBytes <= latest.RamTotalBytes
            ? latest.RamUsedBytes * 100d / latest.RamTotalBytes : null;
        var percent = cpu is { } cpuLoad && ram is { } ramLoad ? Math.Max(cpuLoad, ramLoad) : cpu ?? ram;
        return percent is { } load ? new(node, (int)Math.Round(load, MidpointRounding.AwayFromZero), latest.Time) : null;
    }

    static bool Fresh(long sampledAt, long now) => sampledAt > now - NodeMetrics.FreshnessMs && sampledAt <= now + ClockSkewMs;

    internal static async Task<VpnLoadSample[]> ReadCatalog(IEnumerable<string> exits,
        Func<string, CancellationToken, Task<VpnLoadSample?>> read, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(CatalogBudgetMs);
        var samples = await Task.WhenAll(exits.Select(Read));
        return samples.OfType<VpnLoadSample>().ToArray();

        async Task<VpnLoadSample?> Read(string node)
        {
            try
            {
                var sample = await read(node, budget.Token).WaitAsync(budget.Token);
                return sample is { Percent: >= 0 and <= 100 } && sample.Node == node && Fresh(sample.SampledAt, App.Now)
                    ? sample : null;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { return null; }
            catch (Exception error) when (error is IOException or TimeoutException) { return null; }
        }
    }
}
