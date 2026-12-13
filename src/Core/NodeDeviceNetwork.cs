using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using Pnt.Cluster;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Vpn;

namespace Pnt.Core;

internal sealed record NodeDeviceResult(string Status, byte[]? Content = null);

sealed partial class Service
{
    const string NodeDeviceRequest = "node-device-read-v1";
    const string NodeDeviceReply = "node-device-result-v1";
    const string SensorsDevice = "sensors";
    const int DeviceReadTimeoutMs = 4_000;
    const int DeviceReadCacheMs = 4_500;
    const int DeviceUnsupportedMs = 30_000;
    const int MaximumDeviceReads = 32;

    readonly NodeMetrics nodeMetrics = new();
    readonly SemaphoreSlim deviceQueries = new(8);
    readonly Dictionary<(string Device, string Target), DeviceRead> deviceCache = new();
    readonly object deviceCacheGate = new();

    sealed record DeviceQuery(Guid Nonce, string Requester, string Target, string Device, long Expires);
    sealed record SignedDeviceQuery(DeviceQuery Query, byte[] Certificate, byte[] Signature);
    sealed record SignedDeviceReply(NodeDeviceResult Result, byte[] Certificate, byte[] Signature);

    sealed class DeviceRead
    {
        internal long Accessed;
        internal long Started;
        internal Task<NodeDeviceResult>? Fetch;
    }

    void RegisterNodeDevices(StorageControl storage)
    {
        storage.Devices =
        [
            new StorageDevice(SensorsDevice, true, ReadLocalSensorSnapshot,
                target => SensorSnapshot(ReadCachedNodeDevice(SensorsDevice, target)),
                async (target, token) => SensorSnapshot(await ReadNodeDevice(SensorsDevice, target, token)))
        ];
    }

    StorageDeviceSnapshot ReadLocalSensorSnapshot()
    {
        var snapshot = nodeMetrics.Read();
        return StorageDeviceSnapshot.Json(snapshot, snapshot.Series.LastOrDefault()?.Time);
    }

    static StorageDeviceSnapshot SensorSnapshot(NodeDeviceResult result)
    {
        if (ReadSensorResult(result) is { } snapshot)
            return new(result.Content!, snapshot.Series.LastOrDefault()?.Time);

        return StorageDeviceSnapshot.Json(NodeMetricsResult.Empty(result.Status == "unsupported" ? "unsupported" : "unavailable"));
    }

    static NodeMetricsResult? ReadSensorResult(NodeDeviceResult result)
    {
        if (result is { Status: "ready", Content: { } bytes })
        {
            try
            {
                if (JsonSerializer.Deserialize<NodeMetricsResult>(bytes, App.Json) is { } snapshot && NodeMetrics.ValidRemote(snapshot))
                    return snapshot;
            }
            catch (JsonException) { }
        }
        return null;
    }

    async Task<VpnLoadSample?> ReadVpnNodeLoad(string target, CancellationToken token)
    {
        var snapshot = target == id ? nodeMetrics.Read() :
            ReadSensorResult(await ReadNodeDevice(SensorsDevice, target, token));
        return snapshot is null ? null : VpnLoad.FromSnapshot(target, snapshot, App.Now);
    }

    async Task RunNodeMetrics()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(NodeMetrics.IntervalMs));
        try
        {
            do
            {
                nodeMetrics.Sample();
                lock (deviceCacheGate)
                    PruneDeviceReads(Environment.TickCount64);
            } while (await timer.WaitForNextTickAsync(stop.Token));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    internal NodeDeviceResult ReadCachedNodeDevice(string device, string target)
    {
        if (!ValidDeviceTarget(target)) return new("unknown");
        if (!ClusterDevice(device)) return new("not-found");
        var now = Environment.TickCount64;
        lock (deviceCacheGate)
            return deviceCache.TryGetValue((device, target), out var state) && CurrentDeviceRead(state, now) &&
                   state.Fetch is { IsCompletedSuccessfully: true } fetch
                ? fetch.Result : new("unavailable");
    }

    internal async Task<NodeDeviceResult> ReadNodeDevice(string device, string target, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!ValidDeviceTarget(target)) return new("unknown");
        if (!ClusterDevice(device)) return new("not-found");
        if (target == id) return await ReadRegisteredDevice(device, token);

        Task<NodeDeviceResult> fetch;
        lock (deviceCacheGate)
        {
            var now = Environment.TickCount64;
            if (!deviceCache.TryGetValue((device, target), out var state))
            {
                if (deviceCache.Count >= MaximumDeviceReads)
                {
                    PruneDeviceReads(now);
                    if (deviceCache.Count >= MaximumDeviceReads)
                    {
                        var completed = deviceCache.Where(item => item.Value.Fetch?.IsCompleted == true)
                            .OrderBy(item => item.Value.Accessed).FirstOrDefault();
                        if (completed.Value is null) return new("unavailable");
                        deviceCache.Remove(completed.Key);
                    }
                }
                deviceCache.Add((device, target), state = new());
            }
            state.Accessed = now;
            if (!CurrentDeviceRead(state, now))
            {
                state.Started = now;
                state.Fetch = Task.Run(() => FetchNodeDevice(device, target));
            }
            fetch = state.Fetch!;
        }
        return await fetch.WaitAsync(token);
    }

    void PruneDeviceReads(long now)
    {
        foreach (var key in deviceCache.Where(item => !CurrentDeviceRead(item.Value, now)).Select(item => item.Key).ToArray())
            deviceCache.Remove(key);
    }

    static bool CurrentDeviceRead(DeviceRead state, long time) => state.Fetch is { } fetch &&
        (!fetch.IsCompleted || fetch.IsCompletedSuccessfully && time - state.Started <
            (fetch.Result.Status == "unsupported" ? DeviceUnsupportedMs : DeviceReadCacheMs));

    async Task<NodeDeviceResult> FetchNodeDevice(string device, string target)
    {
        var permitted = false;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        budget.CancelAfter(DeviceReadTimeoutMs);
        try
        {
            if (DeviceMember(id) is null || DeviceMember(target) is not { } recipient) return new("unknown");
            await deviceQueries.WaitAsync(budget.Token);
            permitted = true;
            using var peer = await routing.Connect(target, cancellation: budget.Token);
            // A legacy relay's certificate identifies only the hop, so do not exchange device files through it.
            if (peer.RemoteId != target || peer.RemoteFingerprint != recipient.Cert) return new("unavailable");

            var query = new DeviceQuery(Guid.NewGuid(), id, target, device, App.Now + DeviceReadTimeoutMs + 5_000);
            var signed = new SignedDeviceQuery(query, cert.RawData, CoordinatorMigration.Sign(DeviceQueryData(query), cert));
            var sent = await RouteTransport.SendTask(peer, new Message(NodeDeviceRequest, id, Target: target,
                StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
            var answer = await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromMilliseconds(DeviceReadTimeoutMs), budget.Token);
            if (answer.Type == "error") return new("unsupported");
            if (answer.Type != NodeDeviceReply || answer.Id != target || answer.Error != null ||
                answer.StoreData?.Deserialize<SignedDeviceReply>(App.Json) is not { Result: { } result } proof ||
                !ValidDeviceResult(result) ||
                !CoordinatorMigration.Verify(DeviceReplyData(query, result), target, recipient.Cert, proof.Certificate, proof.Signature) ||
                DeviceMember(target)?.Cert != recipient.Cert || !ClusterDevice(device))
                return new("unavailable");
            return result;
        }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or AuthenticationException or
            JsonException or InvalidOperationException or CryptographicException or Microsoft.Data.Sqlite.SqliteException or TimeoutException)
        { return new("unavailable"); }
        finally { if (permitted) deviceQueries.Release(); }
    }

    async Task<Message> ReceiveNodeDevice(Message request, CancellationToken token)
    {
        try
        {
            if (request.Target == id && request.Id is { } source && DeviceMember(source) is { } member && DeviceMember(id) is not null &&
                request.StoreData?.Deserialize<SignedDeviceQuery>(App.Json) is { Query: { } query } signed &&
                query.Nonce != Guid.Empty && query.Requester == source && query.Target == id && StorageDevice.ValidName(query.Device) &&
                query.Expires > App.Now && query.Expires <= App.Now + 60_000 &&
                CoordinatorMigration.Verify(DeviceQueryData(query), source, member.Cert, signed.Certificate, signed.Signature))
            {
                using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
                budget.CancelAfter(DeviceReadTimeoutMs);
                NodeDeviceResult result;
                try { result = await ReadRegisteredDevice(query.Device, budget.Token); }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { result = new("unavailable"); }
                var proof = new SignedDeviceReply(result, cert.RawData, CoordinatorMigration.Sign(DeviceReplyData(query, result), cert));
                return new Message(NodeDeviceReply, id, RequestId: request.RequestId, StoreData: JsonSerializer.SerializeToElement(proof, App.Json));
            }
        }
        catch (Exception error) when (error is IOException or JsonException or CryptographicException or
            Microsoft.Data.Sqlite.SqliteException or UnauthorizedAccessException or InvalidOperationException) { }
        return new(NodeDeviceReply, id, Error: "Чтение устройства PNT не авторизовано.", RequestId: request.RequestId);
    }

    async Task<NodeDeviceResult> ReadRegisteredDevice(string device, CancellationToken token)
    {
        if (Storage is not { } storage) return new("not-found");
        try
        {
            var bytes = await storage.ReadLocalDevice(device, token, requireClusterReadable: true);
            return bytes.Length <= StorageDevice.MaximumBytes ? new("ready", bytes) : new("unavailable");
        }
        catch (FileNotFoundException) { return new("not-found"); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException) { return new("unavailable"); }
    }

    bool ClusterDevice(string device) => StorageDevice.ValidName(device) && Storage?.IsClusterDevice(device) == true;

    Node? DeviceMember(string node) => db.Get("left") != "1" && db.Resolve(node) is { Removed: false } member &&
        member.Id == node ? member : null;

    static bool ValidDeviceTarget(string? value) => value is { Length: 16 } && value.All(char.IsAsciiHexDigitLower);

    static bool ValidDeviceResult(NodeDeviceResult result) => result switch
    {
        { Status: "ready", Content: { Length: <= StorageDevice.MaximumBytes } } => true,
        { Status: "not-found" or "unavailable", Content: null } => true,
        _ => false
    };

    static byte[] DeviceQueryData(DeviceQuery query) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = NodeDeviceRequest, Query = query }, App.Json);

    static byte[] DeviceReplyData(DeviceQuery query, NodeDeviceResult result) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            Purpose = NodeDeviceReply,
            Query = query,
            result.Status,
            Digest = result.Content is { } content ? SHA256.HashData(content) : null
        }, App.Json);
}
