using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Pnt.Proxy;

sealed class ProxyDns : IAsyncDisposable
{
    const int HeaderSize = 12;
    const ushort A = 1;
    const ushort Aaaa = 28;
    const uint TtlSeconds = 30;
    readonly ProxyPlan plan;
    readonly IPEndPoint[] upstreams;
    readonly IReadOnlySet<IPAddress> localClients;
    readonly bool refuseUnmatched;
    readonly TcpListener tcp;
    readonly UdpClient udp;
    readonly CancellationTokenSource stop = new();
    readonly SemaphoreSlim capacity = new(64);
    readonly ConcurrentDictionary<long, Task> pending = new();
    readonly Task udpLoop;
    readonly Task tcpLoop;
    long sequence;

    internal IPEndPoint Endpoint => (IPEndPoint)tcp.LocalEndpoint;
    internal bool Running => !udpLoop.IsCompleted && !tcpLoop.IsCompleted;

    internal ProxyDns(ProxyPlan plan, IPEndPoint endpoint, IPEndPoint[] upstreams, IReadOnlySet<IPAddress> localClients,
        bool refuseUnmatched = false)
    {
        this.plan = plan;
        this.upstreams = upstreams;
        this.localClients = localClients;
        this.refuseUnmatched = refuseUnmatched;
        tcp = new TcpListener(endpoint) { ExclusiveAddressUse = true };
        udp = new UdpClient(endpoint.AddressFamily) { ExclusiveAddressUse = true };
        try
        {
            tcp.Start(64);
            udp.Client.Bind(Endpoint);
        }
        catch
        {
            tcp.Stop();
            udp.Dispose();
            throw;
        }
        udpLoop = ReceiveUdp();
        tcpLoop = AcceptTcp();
    }

    async Task ReceiveUdp()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var request = await udp.ReceiveAsync(stop.Token);
                if (localClients.Contains(request.RemoteEndPoint.Address) && capacity.Wait(0)) Track(ServeUdp(request));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    async Task AcceptTcp()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var client = await tcp.AcceptTcpClientAsync(stop.Token);
                if (client.Client.RemoteEndPoint is IPEndPoint peer && localClients.Contains(peer.Address) && capacity.Wait(0))
                    Track(ServeTcp(client));
                else client.Dispose();
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    void Track(Task request)
    {
        var id = Interlocked.Increment(ref sequence);
        pending[id] = request;
        _ = request.ContinueWith(completed =>
        {
            if (completed.IsFaulted) Console.Error.WriteLine("pnt: proxy DNS: " + completed.Exception!.GetBaseException().Message);
            capacity.Release();
            pending.TryRemove(id, out _);
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    async Task ServeUdp(UdpReceiveResult request)
    {
        try
        {
            using var timeout = RequestTimeout();
            if (await Answer(request.Buffer, viaTcp: false, timeout.Token) is { } response)
                await udp.SendAsync(response, request.RemoteEndPoint, timeout.Token);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException) { }
    }

    async Task ServeTcp(TcpClient client)
    {
        using (client)
        {
            var stream = client.GetStream();
            while (!stop.IsCancellationRequested)
            {
                using var timeout = RequestTimeout();
                try
                {
                    var query = await ReadFrame(stream, timeout.Token);
                    if (await Answer(query, viaTcp: true, timeout.Token) is not { } response) return;
                    await WriteFrame(stream, response, timeout.Token);
                }
                catch (Exception e) when (e is IOException or SocketException or OperationCanceledException) { return; }
            }
        }
    }

    CancellationTokenSource RequestTimeout()
    {
        var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        return timeout;
    }

    async Task<byte[]?> Answer(byte[] query, bool viaTcp, CancellationToken token)
    {
        if (query.Length < HeaderSize || (query[2] & 0x80) != 0) return null;
        if (!TryQuestion(query, out var end, out var name, out var type))
            return Reply(query, HeaderSize, 1, []);
        if (name is not null)
        {
            try
            {
                if (plan.TryResolve(name, type is A or Aaaa, out var addresses))
                    return Reply(query, end, 0, addresses.Where(address =>
                        (address.AddressFamily == AddressFamily.InterNetwork ? A : Aaaa) == type).ToArray());
            }
            catch (IOException) { return Reply(query, end, 2, []); }
        }
        foreach (var upstream in upstreams)
        {
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
            attempt.CancelAfter(TimeSpan.FromSeconds(2));
            try
            {
                byte[] response;
                if (viaTcp)
                {
                    using var client = new TcpClient(upstream.AddressFamily);
                    await client.ConnectAsync(upstream, attempt.Token);
                    var stream = client.GetStream();
                    await WriteFrame(stream, query, attempt.Token);
                    response = await ReadFrame(stream, attempt.Token);
                }
                else
                {
                    using var client = new UdpClient(upstream.AddressFamily);
                    client.Connect(upstream);
                    await client.SendAsync(query.AsMemory(), attempt.Token);
                    response = (await client.ReceiveAsync(attempt.Token)).Buffer;
                }
                if (response.Length >= HeaderSize && (response[2] & 0x80) != 0 &&
                    query.AsSpan(0, 2).SequenceEqual(response.AsSpan(0, 2))) return response;
            }
            catch (Exception e) when (!token.IsCancellationRequested && e is (IOException or SocketException or OperationCanceledException)) { }
        }
        return Reply(query, end, refuseUnmatched && upstreams.Length == 0 ? 5 : 2, []);
    }

    static bool TryQuestion(byte[] query, out int end, out string? name, out ushort type)
    {
        end = HeaderSize;
        name = null;
        type = 0;
        if ((query[2] & 0x78) != 0 || BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(4)) != 1) return false;
        var labels = new List<string>();
        var hostname = true;
        while (end < query.Length)
        {
            var length = query[end++];
            if (length == 0)
            {
                if (end + 4 > query.Length) return false;
                type = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(end));
                if (hostname && labels.Count > 0 && BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(end + 2)) == 1)
                    name = string.Join('.', labels).ToLowerInvariant();
                end += 4;
                return true;
            }
            if (length > 63 || end + length >= query.Length || end + length - HeaderSize >= 255) return false;
            var label = Encoding.ASCII.GetString(query, end, length);
            if (label[0] == '-' || label[^1] == '-' || label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))
                hostname = false;
            labels.Add(label);
            end += length;
        }
        return false;
    }

    static byte[] Reply(byte[] query, int end, int code, IPAddress[] answers)
    {
        const int recordHeader = 12;
        var reply = new byte[end + answers.Sum(address => recordHeader + (address.AddressFamily == AddressFamily.InterNetwork ? 4 : 16))];
        query.AsSpan(0, end).CopyTo(reply);
        reply[2] = (byte)(0x80 | (query[2] & 0x01));
        reply[3] = (byte)(0x80 | code);
        reply.AsSpan(4, 8).Clear();
        reply[5] = (byte)(end == HeaderSize ? 0 : 1);
        reply[7] = (byte)answers.Length;
        foreach (var address in answers)
        {
            var data = address.GetAddressBytes();
            var record = reply.AsSpan(end, recordHeader + data.Length);
            BinaryPrimitives.WriteUInt16BigEndian(record, 0xc00c);
            BinaryPrimitives.WriteUInt16BigEndian(record[2..], data.Length == 4 ? A : Aaaa);
            BinaryPrimitives.WriteUInt16BigEndian(record[4..], 1);
            BinaryPrimitives.WriteUInt32BigEndian(record[6..], TtlSeconds);
            BinaryPrimitives.WriteUInt16BigEndian(record[10..], (ushort)data.Length);
            data.CopyTo(record[recordHeader..]);
            end += record.Length;
        }
        return reply;
    }

    static async Task<byte[]> ReadFrame(Stream stream, CancellationToken token)
    {
        var length = new byte[2];
        await stream.ReadExactlyAsync(length, token);
        var packet = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
        await stream.ReadExactlyAsync(packet, token);
        return packet;
    }

    static async Task WriteFrame(Stream stream, byte[] packet, CancellationToken token)
    {
        var length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)packet.Length);
        await stream.WriteAsync(length, token);
        await stream.WriteAsync(packet, token);
    }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        try { await Task.WhenAll(udpLoop, tcpLoop); }
        finally
        {
            try { await Task.WhenAll(pending.Values); }
            finally
            {
                udp.Dispose();
                tcp.Stop();
                stop.Dispose();
            }
        }
    }
}
