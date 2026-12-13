using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Cluster;

internal sealed record CoordinatorTapChange(bool Enabled, string? Subnet);
internal sealed record CoordinatorTapIntent(Guid Request, string Requester, string Cluster, Guid Authority,
    string Coordinator, string? Previous, CoordinatorTapChange Change, long Expires);
internal sealed record SignedCoordinatorTapIntent(CoordinatorTapIntent Intent, byte[] Certificate, byte[] Signature);
internal sealed record SignedCoordinatorTapReceipt(CoordinatorTapIntent Intent, SignedCoordinatorTap State, byte[] Certificate, byte[] Signature);

internal static class CoordinatorTapRequest
{
    internal const string Local = "local-coordinator-tap";
    internal const string Remote = "coordinator-tap-config";
    const string Reply = "coordinator-tap-config-result";

    internal static async Task Request(X509Certificate2 identity, bool enabled, string? subnet, CancellationToken token = default)
    {
        var request = new Message(Local, Secret: StorageControl.ReadLocalAuthority(App.Dir),
            StoreData: JsonSerializer.SerializeToElement(new CoordinatorTapChange(enabled, subnet), App.Json));
        await CoordinatorMigration.Request(identity, request, TimeSpan.FromSeconds(45), token);
    }

    // Service.Handle has already checked the loopback node identity and the local administrator token.
    internal static async Task<Message> Forward(Store db, X509Certificate2 identity, Message request, RouteTransport routing,
        CancellationToken token)
    {
        var self = Certificate.Id(identity);
        var authority = CoordinatorTap.ReadyAuthority(db) ?? throw new IOException("Действующий координатор PNT не подтверждён.");
        var change = request.StoreData?.Deserialize<CoordinatorTapChange>(App.Json) ??
            throw new ArgumentException("Ожидается команда изменения TAP.");
        var previous = db.TapConfig()?.Id;
        if (authority.Coordinator == self)
        {
            var applied = CoordinatorTap.Configure(db, identity, authority.Revision, previous, change.Enabled, change.Subnet);
            return Result(self, applied);
        }

        var coordinator = authority.Members.First(member => member.Node == authority.Coordinator);
        var intent = new CoordinatorTapIntent(Guid.NewGuid(), self, authority.Cluster, authority.Revision, coordinator.Node,
            previous, change, App.Now + 60_000);
        var proof = new SignedCoordinatorTapIntent(intent, identity.RawData, CoordinatorMigration.Sign(IntentBytes(intent), identity));
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(35));
        using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
        var sent = await RouteTransport.SendTask(peer, new Message(Remote, Id: self, Target: coordinator.Node,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json)));
        var reply = await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromSeconds(10), budget.Token);
        if (reply.Type != Reply || reply.Id != coordinator.Node || reply.Error is not null ||
            reply.StoreData?.Deserialize<SignedCoordinatorTapReceipt>(App.Json) is not { State.Map: { Config: { } config } map } signed ||
            signed.Intent != intent || map.Authority != intent.Authority || config.Enabled != change.Enabled ||
            change.Subnet is not null && config.Subnet != change.Subnet ||
            !CoordinatorMigration.Verify(ReceiptBytes(intent, signed.State), coordinator.Node, coordinator.Fingerprint,
                signed.Certificate, signed.Signature))
            throw new IOException(reply.Error ?? "Координатор не подтвердил изменение TAP.");
        if (!CoordinatorTap.Accept(db, signed.State) && !(CoordinatorTap.Published(db) is { } current &&
            current.Map.Authority == map.Authority && current.Map.Generation == map.Generation && current.Map.Config == map.Config))
            throw new IOException("Подтверждённая карта TAP больше не соответствует локальной ревизии.");
        return Result(self, signed.State);
    }

    internal static Message Receive(Store db, X509Certificate2 identity, Message request)
    {
        var self = Certificate.Id(identity);
        try
        {
            var authority = CoordinatorTap.ReadyAuthority(db);
            var now = App.Now;
            if (authority is null || authority.Coordinator != self || request.Target != self ||
                request.StoreData?.Deserialize<SignedCoordinatorTapIntent>(App.Json) is not { Intent: { Change: not null } intent } signed ||
                intent.Request == Guid.Empty || intent.Requester != request.Id || intent.Cluster != authority.Cluster ||
                intent.Authority != authority.Revision || intent.Coordinator != self || intent.Expires <= now || intent.Expires > now + 120_000 ||
                authority.Members.FirstOrDefault(member => member.Node == intent.Requester) is not { } member ||
                !db.Nodes().Any(node => !node.Removed && node.Id == member.Node && node.Cert == member.Fingerprint) ||
                !CoordinatorMigration.Verify(IntentBytes(intent), member.Node, member.Fingerprint, signed.Certificate, signed.Signature))
                throw new UnauthorizedAccessException("Команда TAP не подписана участником для действующего координатора.");
            var configured = CoordinatorTap.Configure(db, identity, intent.Authority, intent.Previous,
                intent.Change.Enabled, intent.Change.Subnet);
            var receipt = new SignedCoordinatorTapReceipt(intent, configured, identity.RawData,
                CoordinatorMigration.Sign(ReceiptBytes(intent, configured), identity));
            return new Message(Reply, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(receipt, App.Json));
        }
        catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or
            UnauthorizedAccessException or JsonException or OverflowException)
        {
            return new Message(Reply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message);
        }
    }

    static Message Result(string node, SignedCoordinatorTap state) =>
        new(Local, Id: node, StoreData: JsonSerializer.SerializeToElement(state, App.Json));

    internal static byte[] IntentBytes(CoordinatorTapIntent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-tap-command-v1", Intent = intent }, App.Json);

    static byte[] ReceiptBytes(CoordinatorTapIntent intent, SignedCoordinatorTap state) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-tap-receipt-v1", Intent = intent, State = state }, App.Json);
}
