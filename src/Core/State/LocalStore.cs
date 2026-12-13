using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Cluster;
using Pnt.Ftps;
using Pnt.Proxy;
using Pnt.Tap;
using Pnt.Transport;
using Pnt.Update;
using Pnt.Vpn;
using Pnt.Web;

namespace Pnt.Core;

sealed class LocalStore(X509Certificate2 certificate, int port) : IDisposable
{
    internal const string RequestType = "local-store";
    const string ResultType = "local-store-result";
    readonly object gate = new();
    Peer? peer;

    internal T Call<T>(string operation, params object?[] arguments)
    {
        lock (gate) return Exchange<T>(operation, arguments).GetAwaiter().GetResult();
    }

    internal bool TryCall<T>(string operation, CancellationToken cancellation, out T result, params object?[] arguments)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!Monitor.TryEnter(gate))
        {
            result = default!;
            return false;
        }
        try
        {
            cancellation.ThrowIfCancellationRequested();
            result = Exchange<T>(operation, arguments, cancellation).GetAwaiter().GetResult();
            return true;
        }
        finally { Monitor.Exit(gate); }
    }

    internal void Call(string operation, params object?[] arguments) => Call<object?>(operation, arguments);

    async Task<T> Exchange<T>(string operation, object?[] arguments, CancellationToken cancellation = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        Message response;
        try
        {
            peer ??= await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(certificate), certificate, timeout.Token, port);
            await Peer.Send(peer.Stream, new Message(RequestType, Command: operation,
                StoreData: JsonSerializer.SerializeToElement(arguments, App.Json)), timeout.Token);
            response = await Peer.Read(peer.Stream, timeout.Token) ?? throw new IOException("Служба закрыла соединение.");
            if (response.Type != ResultType) throw new IOException("Служба PNT не поддерживает локальный доступ к данным.");
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException or OperationCanceledException)
        {
            peer?.Dispose();
            peer = null;
            cancellation.ThrowIfCancellationRequested();
            throw new IOException("Нет доступа к локальному хранилищу. Проверьте, что служба PNT запущена и обновлена. " + e.Message);
        }
        if (response.Error is { } error) throw new IOException(error);
        return response.StoreData is { } result ? result.Deserialize<T>(App.Json)! : default!;
    }

    internal static async Task Serve(Store store, Stream stream, Message request, CancellationToken token)
    {
        try
        {
            while (request.Type == RequestType && !token.IsCancellationRequested)
            {
                Message response;
                try
                {
                    if (request.StoreData is not { ValueKind: JsonValueKind.Array } args)
                        throw new ArgumentException("Ожидаются параметры операции хранилища.");
                    var result = store.Dispatch(request.Command, args);
                    response = new Message(ResultType, StoreData: JsonSerializer.SerializeToElement(result, App.Json));
                }
                catch (Exception e) { response = new Message(ResultType, Error: e.GetBaseException().Message); }
                await Peer.Send(stream, response, token);
                var next = await Peer.Read(stream, token);
                if (next is null) return;
                request = next;
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    public void Dispose()
    {
        lock (gate)
        {
            peer?.Dispose();
            peer = null;
        }
    }
}

sealed partial class Store
{
    internal static FileStream AcquireOwnership(string directory)
    {
        try { return new FileStream(Path.Combine(directory, "core.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException e) { throw new IOException("Хранилище уже открыто другим процессом ядра PNT.", e); }
    }

    internal static Store Connect(X509Certificate2 certificate, int port = 442) => new(new LocalStore(certificate, port));

    internal object? Dispatch(string? operation, JsonElement args)
    {
        T Arg<T>(int index) => args[index].Deserialize<T>(App.Json)!;
        switch (operation)
        {
            case nameof(Get): return Get(Arg<string>(0));
            case nameof(Set):
                var key = Arg<string>(0);
                if (key == CoordinatorEnrollment.BootstrapKey)
                    throw new UnauthorizedAccessException("Закрепление сертификата координатора требует локальных прав администратора PNT.");
                if (key == ProxyControl.StateKey && CoordinatorState.Load(this) is not null)
                    throw new UnauthorizedAccessException("Настройку прокси меняет операция управления узлом PNT.");
                Set(key, Arg<string>(1));
                break;
            case nameof(ReplaceRoutes):
                return args.GetArrayLength() > 3
                    ? TryReplaceRoutes(Arg<string>(0), Arg<string?>(1), Arg<List<CachedRoute>>(2), Arg<long>(3))
                    : ReplaceRoutes(Arg<string>(0), Arg<string?>(1), Arg<List<CachedRoute>>(2));
            case nameof(ReplaceCesium): return ReplaceCesium(Arg<string?>(0), Arg<CesiumConfig>(1));
            case nameof(MergeProxyGroups): return MergeProxyGroups(Arg<ProxyGroup[]>(0));
            case nameof(PutLink): PutLink(Arg<PingReport>(0)); break;
            case nameof(Links): return Links();
            case nameof(PutTraffic): PutTraffic(Arg<LinkTrafficReport>(0)); break;
            case nameof(Traffic): return Traffic();
            case nameof(PutUpdate): PutUpdate(Arg<UpdateNotice>(0)); break;
            case nameof(AnnounceUpdate): return AnnounceUpdate(Arg<string>(0), args.GetArrayLength() > 1 ? Arg<UpdateWave?>(1) : null);
            case nameof(PutFtp): PutFtp(Arg<FtpConfig>(0)); break;
            case nameof(FtpUploads): return FtpUploads();
            case nameof(RemoveFtpUpload): RemoveFtpUpload(Arg<string>(0)); break;
            case nameof(PutCesium): PutCesium(Arg<CesiumConfig>(0)); break;
            case nameof(PutWeb): PutWeb(Arg<WebConfig>(0)); break;
            case nameof(Node):
                if (CoordinatorState.Load(this) is not null)
                    throw new UnauthorizedAccessException("Состояние подписанного узла меняется через операции управления PNT.");
                Put(Arg<Node>(0));
                break;
            case nameof(Rule): Put(Arg<Rule>(0)); break;
            case nameof(Nodes): return Nodes();
            case nameof(NodePlacements): return NodePlacements();
            case nameof(ReadCoordinatorTicketPage): return ReadCoordinatorTicketPage(Arg<string?>(0));
            case nameof(ChangeNodePlacement): return ChangeNodePlacement(Arg<string>(0), Arg<string?>(1), Arg<string?>(2));
            case nameof(VpnServers): return VpnServers();
            case nameof(VpnClients): return VpnClients();
            case nameof(VpnDeviceSnapshot): return VpnDeviceSnapshot();
            case nameof(HasDeviceEpoch): return HasDeviceEpoch(Arg<string>(0), Arg<string?>(1));
            case nameof(DeviceAccess): return DeviceAccess(Arg<string>(0), Arg<string?>(1), Arg<string>(2), Arg<bool>(3));
            case nameof(VpnServer): PutVpn(Arg<VpnServer>(0)); break;
            case nameof(VpnClient): PutVpn(Arg<VpnClient>(0)); break;
            case nameof(Rules): return Rules();
            case nameof(Invites): return Invites();
            case nameof(JoinRequests): return JoinRequests();
            case nameof(PutJoin):
                var join = Arg<JoinRequest>(0);
                if (join.EnrollmentNonce is not null || CoordinatorState.Load(this) is not null)
                    throw new UnauthorizedAccessException("Заявки подписанного приёма обслуживает ядро PNT.");
                PutJoin(join);
                break;
            case nameof(Self): return Self();
            case nameof(Resolve): return Resolve(Arg<string>(0));
            case nameof(Invite): Invite(Arg<Invite>(0)); break;
            case nameof(Consume): return Consume(Arg<Invite>(0));
            case nameof(Revoke): Revoke(Arg<string>(0)); break;
            case nameof(SetPing): SetPing(Arg<string>(0), Arg<double>(1), Arg<bool>(2), Arg<string[]?>(3)); break;
            case nameof(PutPing): PutPing(Arg<PingReport>(0)); break;
            case nameof(Pings): return Pings();
            case nameof(PingFrom): return PingFrom(Arg<string>(0), Arg<string>(1));
            case nameof(Ping): return Ping(Arg<string>(0));
            case nameof(MergeVpnState): MergeVpnState(Arg<Message>(0)); break;
            case nameof(ChangeTapConfig): ChangeTapConfig(Arg<string>(0), Arg<bool>(1), Arg<string?>(2)); break;
            case nameof(AllocateTapOctets): AllocateTapOctets(Arg<string>(0)); break;
            case nameof(MergeTap): MergeTap(Arg<Message>(0)); break;
            case nameof(PutTapStatus): PutTapStatus(Arg<TapStatus>(0)); break;
            case nameof(TapStatuses): return TapStatuses();
            case nameof(PutVpnNotification): PutVpnNotification(Arg<VpnNotification>(0)); break;
            case nameof(VpnNotifications):
                return VpnNotifications(Arg<long>(0), Arg<string?>(1), Arg<int>(2))
                    .Select(row => new VpnNotificationRow(row.Sequence, row.Value)).ToArray();
            case nameof(ChangeVpnSplit): return ChangeVpnSplit(Arg<string>(0), Arg<string>(1), Arg<string[]>(2));
            default: throw new ArgumentException("Неизвестная операция локального хранилища.");
        }
        return null;
    }
}

record VpnNotificationRow(long Sequence, VpnNotification Value);
