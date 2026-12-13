using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using System.Threading.Channels;
using Pnt.Core;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Update;

sealed partial class ComponentCache
{
    internal const string DistributionHint = "component-catalog-hint";
    readonly Channel<CachedComponent> urgentDistribution = Channel.CreateBounded<CachedComponent>(new BoundedChannelOptions(32)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.DropOldest
    });

    static bool CanWriteSystem(StorageControl core, CancellationToken token) => core.VolumeStatus(token).Volumes.Any(volume =>
        volume.State == StorageVolumeMode.ReadWrite || volume.Default && volume.State is StorageVolumeMode.Offline or StorageVolumeMode.Draining);

    internal void EnqueuePublishedDistribution(CachedComponent component)
    {
        if (component.Publisher == self && StorageFileSystem.SystemPriorityComponent(component.Name))
            urgentDistribution.Writer.TryWrite(component);
    }

    void AcceptDistributionHint(Message request)
    {
        var component = request.StoreData?.Deserialize<CachedComponent>(App.Json);
        if (component is null || component.Publisher != request.Id || component.Publisher == self ||
            !StorageFileSystem.SystemPriorityComponent(component.Name) || !Valid(component)) return;
        urgentDistribution.Writer.TryWrite(component);
    }

    internal async Task ReplicateSystemDistribution(CancellationToken token)
    {
        try
        {
            await foreach (var component in urgentDistribution.Reader.ReadAllAsync(token))
            {
                if (storage is not { IsConfigured: true } core || db.Get("cluster") is null || db.Get("left") == "1" ||
                    db.Self()?.Removed != false) continue;
                try
                {
                    if (component.Publisher == self)
                    {
                        var hosts = NodePlacement.Parents(db.Nodes(), db.NodePlacements());
                        var candidates = db.Nodes().Where(node => !node.Removed && node.Id != self)
                            .OrderBy(node => PhysicalRoot(hosts, node.Id) == PhysicalRoot(hosts, self))
                            .ThenByDescending(node => ReplicaScore(component.Sha256, node.Id), StringComparer.Ordinal)
                            .Select(node => node.Id).Take(2);
                        foreach (var target in candidates) await Hint(target, component, token);
                    }
                    else if (CanWriteSystem(core, token) && ServedDistribution(component.Name, component.Sha256) is null)
                    {
                        using var transfer = new ComponentCache(db, certificate);
                        transfer.BindStorage(core);
                        await transfer.Find(component.Name, component.Sha256, MaxSize, token);
                    }
                }
                catch (Exception error) when (!token.IsCancellationRequested && error is IOException or UnauthorizedAccessException or
                    JsonException or AuthenticationException or SocketException or TimeoutException or OperationCanceledException)
                { Console.Error.WriteLine("pnt: Storage components: " + error.Message); }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    static string PhysicalRoot(Dictionary<string, string> hosts, string node)
    {
        while (hosts.TryGetValue(node, out var host)) node = host;
        return node;
    }

    async Task Hint(string target, CachedComponent component, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var peer = await routes.Connect(target, cancellation: budget.Token);
            var request = await RouteTransport.SendTask(peer, new Message(DistributionHint, self, Target: target,
                StoreData: JsonSerializer.SerializeToElement(component, App.Json))).WaitAsync(budget.Token);
            await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(4), budget.Token);
        }
        catch (Exception error) when (!token.IsCancellationRequested &&
            error is IOException or AuthenticationException or SocketException or TimeoutException or OperationCanceledException)
        { }
    }
}
