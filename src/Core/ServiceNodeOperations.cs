using System.Text.Json;
using System.Net.Sockets;
using System.Security.Authentication;
using Pnt.Cluster;
using Pnt.Platform;
using Pnt.Proxy;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Vpn;
using Pnt.Web;

namespace Pnt.Core;

sealed partial class Service
{
    const string DepartureStateRequest = "coordinator-departure-state";

    async Task<JsonElement?> ApplyNodeOperation(CoordinatorNodeOperation operation, CancellationToken token)
    {
        if (operation.Target != id)
            throw new UnauthorizedAccessException("Операция предназначена другому узлу PNT.");
        if (operation.Kind == WebStorage.ReadOperation)
        {
            var request = operation.Payload?.Deserialize<WebStorageRead>(App.Json) ??
                throw new ArgumentException("Не указаны параметры чтения PNT Storage.");
            if (WebStorage.IsClusterRead(request) && WebStorage.ClusterTarget(db, id) != id)
                throw new UnauthorizedAccessException("Сведения об областях предоставляет координатор PNT.");
            return Storage?.ReadWebStorage(request, token) ?? throw new IOException("PNT Storage недоступно на узле.");
        }
        if (Migration?.ReadOnly == true || Rollout?.ReadOnly == true)
            throw new IOException("Управление узлом приостановлено на время обновления PNT.");

        switch (operation.Kind)
        {
            case NodeManagement.TapRestartOperation when operation.Payload is null && operation.Actor == id:
                await tap.Restart(token);
                return null;
            case ProxyControl.SettingsOperation:
                return await proxy.ApplyCoordinatedSettings(operation.Payload, token);
            case VpnControl.RuntimeOperation:
                return await VpnControl.ApplyCoordinatedRuntime(db, cert, operation.Payload, token, Rollout);
            case VpnControl.InstallOperation:
                return await VpnControl.ApplyCoordinatedInstall(db, operation.Payload, token, Rollout);
            case WebPanel.NodeLocationOperation:
                return WebPanel.ApplyNodeLocation(db, operation);
            case WebStorage.Operation:
                if (WebStorage.IsClusterMutation(operation.Payload) && WebStorage.ClusterTarget(db, id) != id)
                    throw new UnauthorizedAccessException("Настройки областей меняет координатор PNT.");
                return await (Storage ?? throw new IOException("PNT Storage недоступно на узле."))
                    .ApplyWebStorage(operation.Payload, storageNetwork, token);
            case NodeManagement.PruneOperation when operation.Payload is { ValueKind: JsonValueKind.String } node:
                if (Migration?.Current?.Configuration is not { Mode: CoordinatorState.Ready } current ||
                    current.Coordinator != id || !Migration.SystemWrites)
                    throw new UnauthorizedAccessException("Подписанный состав меняет действующий координатор PNT.");
                var removed = current.Members.FirstOrDefault(member => member.Node == node.GetString()) ??
                    throw new ArgumentException("Узел отсутствует в подписанном составе PNT.");
                var revocation = CoordinatorRevocations.Load(db).FirstOrDefault(value =>
                    value.Decision.Node == removed.Node && value.Decision.Fingerprint == removed.Fingerprint) ??
                    throw new UnauthorizedAccessException("Перед исключением узла примените подписанный административный отзыв.");
                CoordinatorState.RemoveRevokedMember(db, cert, current.Revision, revocation);
                Migration.Refresh();
                WakeGroupSync();
                return null;
            case NodeManagement.MaintenanceOperation when operation.Actor == id:
            case NodeManagement.NameOperation or NodeManagement.RebootOperation or NodeManagement.LeaveOperation:
                return await NodeManagement.ApplyOperation(db, operation, HostReboot.Schedule);
            default:
                throw new ArgumentException("Неподдерживаемая операция управления узлом PNT.");
        }
    }

    Task ReceiveNodeOperationReport(SignedCoordinatorNodeOperationReport proof, CancellationToken token)
    {
        if (proof.Report is { Kind: NodeManagement.LeaveOperation, Error: null })
        {
            token.ThrowIfCancellationRequested();
            CoordinatorState.CommitDeparture(db, cert, proof);
            Migration?.Refresh();
            WakeGroupSync();
        }
        return Task.CompletedTask;
    }

    async Task<SignedCoordinatorConfiguration?> FetchDeparture(string coordinator, Guid operation, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(4));
        var nodes = db.Nodes().Where(node => !node.Removed && node.Id != id)
            .OrderByDescending(node => node.Id == coordinator).ThenBy(node => node.BehindNat);
        var lookups = nodes.Take(8).Select(ReadFrom).ToList();
        while (lookups.Count != 0)
        {
            var first = await Task.WhenAny(lookups);
            lookups.Remove(first);
            if (await first is { } result)
            {
                await budget.CancelAsync();
                await Task.WhenAll(lookups);
                return result;
            }
        }
        return null;

        async Task<SignedCoordinatorConfiguration?> ReadFrom(Node member)
        {
            try
            {
                using var peer = await Peer.ConnectRaw(member.Ip, member.Cert, cert, budget.Token);
                await Peer.Send(peer.Stream, new Message(DepartureStateRequest, Id: id, Target: member.Id,
                    Name: operation.ToString("N")), budget.Token);
                var reply = await Peer.Read(peer.Stream, budget.Token);
                return reply is { Type: DepartureStateRequest, Coordinator: { } state } && reply.Id == member.Id &&
                    CoordinatorState.HasAuthorityRevision(state, db.Get("cluster")!, state.Configuration.Revision) &&
                    CoordinatorState.HasDeparture(state, id, operation) ? state : null;
            }
            catch (Exception failure) when (failure is IOException or OperationCanceledException or SocketException or AuthenticationException)
            { return null; }
        }
    }

    static async Task RunNodeReports(CoordinatorNodeOperations operations, CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
        try
        {
            do
            {
                try { await operations.FlushPending(token); }
                catch (Exception error) when (!token.IsCancellationRequested)
                { Console.Error.WriteLine("pnt: отчёты об операциях: " + error.GetBaseException().Message); }
            }
            while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }
}
