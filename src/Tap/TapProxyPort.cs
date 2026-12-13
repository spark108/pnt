using System.Net;
using System.Net.NetworkInformation;

namespace Pnt.Tap;

sealed class TapProxyPort(TapAdapter adapter, IPAddress address)
{
    internal const int Mtu = 1280;
    internal const string GatewayMacText = "06-50-4E-54-50-58";
    internal static readonly byte[] GatewayMac = Convert.FromHexString(GatewayMacText.Replace("-", ""));
    Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? receive;
    volatile bool active = true;
    internal bool Active => active;
    internal IPAddress Address => address;
    internal string Name => adapter.InterfaceName ?? throw new IOException("У адаптера TAP нет системного имени.");
    internal Guid? Id => adapter.InterfaceId;
    internal byte[] Mac => adapter.Mac;
    internal bool IsInterface(NetworkInterface item) => Id is { } id
        ? Guid.TryParse(item.Id, out var guid) && id == guid : item.Name == adapter.InterfaceName;

    internal void Attach(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> receiver)
    {
        if (!active || Interlocked.CompareExchange(ref receive, receiver, null) is not null)
            throw new IOException("Адаптер PNT TAP недоступен для прокси.");
    }

    internal void Detach(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> receiver) =>
        Interlocked.CompareExchange(ref receive, null, receiver);

    internal void Stop() => active = false;

    internal async ValueTask<bool> Offer(ReadOnlyMemory<byte> frame, CancellationToken token)
    {
        if (frame.Length < 14 || !frame.Span[..6].SequenceEqual(GatewayMac) || Volatile.Read(ref receive) is not { } handler) return false;
        var type = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(frame.Span[12..]);
        if (type is 0x0800 or 0x86dd) await handler(frame[14..], token);
        return true;
    }

    internal ValueTask Inject(ReadOnlyMemory<byte> packet, CancellationToken token)
    {
        if (!active || packet.IsEmpty) return ValueTask.CompletedTask;
        var frame = new byte[14 + packet.Length];
        Mac.CopyTo(frame, 0);
        GatewayMac.CopyTo(frame, 6);
        if (packet.Span[0] >> 4 == 6) { frame[12] = 0x86; frame[13] = 0xdd; }
        else frame[12] = 8;
        packet.CopyTo(frame.AsMemory(14));
        return adapter.Write(frame, token);
    }
}
