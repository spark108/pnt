using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Proxy;
using Pnt.Transport;

namespace Pnt.Web;

internal sealed class WebProxyTarget(Store db, X509Certificate2 certificate, ProxyService proxy,
    Func<CoordinatorNodeOperation, CancellationToken, Task<JsonElement?>>? submit = null, RouteTransport? transport = null)
{
    readonly string self = Certificate.Id(certificate);
    readonly RouteTransport routing = transport ?? new(db, certificate);

    internal Node Resolve(string? target)
    {
        if (target is null)
            return db.Self() ?? throw new IOException("Локальный узел PNT недоступен.");
        if (!ProxyGroups.NodeId(target) || db.Resolve(target) is not { Removed: false } node || node.Id != target)
            throw new ArgumentException("Узел PNT не найден.");
        return node;
    }

    internal async Task<ProxyStatus> Status(string? target, CancellationToken token)
    {
        var node = Resolve(target);
        return node.Id == self
            ? await proxy.Command(new(ProxyControl.Local, Command: "status"), token)
            : await ReadRemote(node.Id, token);
    }

    internal async Task<ProxyStatus> Change(string? target, string action, string? destination, string? exit, CancellationToken token)
    {
        var node = Resolve(target);
        if (!ProxyControl.ChangesSettings(action))
            throw new ArgumentException("Неверная команда прокси.");
        if (action is "enable" or "disable")
        {
            if (destination is not null || exit is not null) throw new ArgumentException("Укажите только состояние прокси.");
        }
        else
        {
            destination = destination?.Trim();
            if (string.IsNullOrEmpty(destination) || !ProxyGroups.NodeId(exit) || exit == node.Id ||
                action == "add" && db.Resolve(exit!)?.Id != exit)
                throw new ArgumentException("Укажите назначение и другой узел PNT в качестве выхода.");
            destination = action == "add"
                ? string.Join(',', ProxyControl.NormalizeList(destination))
                : ProxyControl.Normalize(destination);
        }
        if (node.Id == self)
            return await proxy.Command(new(ProxyControl.Local, Name: destination, Via: exit, Command: action), token, ignoreExisting: false);

        if (submit is null || CoordinatorState.Load(db) is null)
            throw new IOException("Изменение прокси другого узла требует действующего координатора PNT.");
        var change = new ProxySettingsChange(action, destination, exit, IgnoreExisting: false);
        var result = await submit(new(node.Id, ProxyControl.SettingsOperation, JsonSerializer.SerializeToElement(change, App.Json)), token);
        if (result is null) throw new IOException("Координатор не вернул результат изменения прокси.");
        try { return await ReadRemote(node.Id, token); }
        catch (IOException error)
        {
            throw new IOException("Настройки прокси сохранены, но текущие правила узла получить не удалось. Обновите страницу.", error);
        }
    }

    async Task<ProxyStatus> ReadRemote(string target, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(25));
        try
        {
            using var peer = await routing.Connect(target, cancellation: budget.Token);
            var request = await ProxyControl.Send(peer, new(ProxyControl.Remote, self, Target: target, Command: "list"), certificate, budget.Token);
            var reply = await Peer.Read(peer.Stream, budget.Token);
            if (reply is null || reply.RequestId != request.RequestId)
                throw new IOException("Узел PNT не подтвердил запрос состояния прокси.");
            if (reply.Error is { } error) throw new IOException(error);
            if (reply.Type != "proxy-result" || reply.StoreData?.Deserialize<ProxyStatus>(App.Json) is not { Rules: not null } status)
                throw new IOException("Узел PNT вернул неверное состояние прокси.");
            return status;
        }
        catch (OperationCanceledException error) when (!token.IsCancellationRequested)
        {
            throw new IOException("Истекло время ожидания состояния прокси узла.", error);
        }
        catch (Exception error) when (error is SocketException or AuthenticationException or JsonException)
        {
            throw new IOException("Связь с прокси выбранного узла PNT недоступна.", error);
        }
    }
}
