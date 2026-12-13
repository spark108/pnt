using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record SignedCoordinatorSettingsIntent(CoordinatorSettingsIntent Intent, byte[] Certificate, byte[] Signature);

internal static class CoordinatorSettingsRouting
{
    internal const string Request = "coordinator-settings-request";
    const string Reply = "coordinator-settings-result";

    internal static async Task<bool> Submit(Store db, X509Certificate2 identity, CoordinatorMigration migration, StorageControl? storage,
        RouteTransport routing, CoordinatorSettingEdit[] edits, CancellationToken token)
    {
        if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || !CoordinatorClusterSettings.ValidEdits(edits))
            throw new IOException("Настройки требуют действующей подписанной конфигурации PNT.");
        var sender = Certificate.Id(identity);
        var intent = new CoordinatorSettingsIntent(Guid.NewGuid(), current.Revision, sender, current.Cluster, current.Coordinator, edits);
        if (sender == current.Coordinator)
        {
            CoordinatorState.ChangeSettings(db, identity, intent);
            migration.Refresh();
            return true;
        }

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(22));
        var proof = new SignedCoordinatorSettingsIntent(intent, identity.RawData, CoordinatorMigration.Sign(Bytes(intent), identity));
        using var peer = await routing.Connect(current.Coordinator, cancellation: budget.Token);
        var message = await RouteTransport.SendTask(peer, new Message(Request, Id: sender, Target: current.Coordinator,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, message.RequestId, TimeSpan.FromSeconds(10), budget.Token);
        if (reply.Type != Reply || reply.Id != current.Coordinator || reply.Error is not null || reply.Coordinator is not { } approved)
            throw new IOException(reply.Error ?? "Координатор не подтвердил настройки PNT.");
        migration.Accept(approved, storage);
        return migration.Current is { } actual && CoordinatorClusterSettings.Changes(actual).Any(change => change.Request == intent.Request &&
            change.Sender == sender && CoordinatorClusterSettings.Digest(change.Edits) == CoordinatorClusterSettings.Digest(edits));
    }

    internal static Message Receive(Store db, X509Certificate2 identity, CoordinatorMigration migration, Message request)
    {
        var self = Certificate.Id(identity);
        try
        {
            if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || !migration.SystemWrites ||
                current.Coordinator != self || request.Target != self || request.StoreData?.Deserialize<SignedCoordinatorSettingsIntent>(App.Json) is not
                    { Intent: { } intent } proof || intent.Request == Guid.Empty || intent.Coordinator != self || intent.Cluster != current.Cluster ||
                intent.Sender != request.Id || !CoordinatorClusterSettings.ValidEdits(intent.Edits) ||
                current.Members.FirstOrDefault(member => member.Node == intent.Sender) is not { } sender ||
                db.Resolve(sender.Node)?.Cert != sender.Fingerprint ||
                !CoordinatorMigration.Verify(Bytes(intent), sender.Node, sender.Fingerprint, proof.Certificate, proof.Signature))
                throw new UnauthorizedAccessException("Заявка настроек не подтверждена действующим участником PNT.");
            var state = CoordinatorState.ChangeSettings(db, identity, intent);
            migration.Refresh();
            return new Message(Reply, Id: self, RequestId: request.RequestId, Coordinator: state);
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or JsonException)
        { return new Message(Reply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    internal static void Initialize(Store db, X509Certificate2 identity, CoordinatorMigration migration)
    {
        if (!migration.SystemWrites || migration.Current?.Configuration is not { Mode: CoordinatorState.Ready, SettingsHash: null } state ||
            CoordinatorUpdateState.BlocksClusterChanges(db) || !CoordinatorRolloutRuntime.CanRecoverCoordinator(db)) return;
        CoordinatorState.ChangeSettings(db, identity, new(Guid.NewGuid(), state.Revision, state.Coordinator, state.Cluster, state.Coordinator, []));
        migration.Refresh();
    }

    internal static byte[] Bytes(CoordinatorSettingsIntent intent) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-settings-request-v1", Intent = intent }, App.Json);
}
