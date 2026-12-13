using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Pnt.Core;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorRelayPreparation(string Cluster, Guid Revision, string Coordinator, string Target,
    Guid Operation, bool Enabled, string? Scope);
internal sealed record SignedCoordinatorRelayPreparation(CoordinatorRelayPreparation Preparation, byte[] Certificate, byte[] Signature, long Expires,
    CoordinatorPartitionProof? Partition = null);
internal sealed record CoordinatorRelayReadiness(CoordinatorRelayPreparation Preparation, bool Ready, string? Error);
internal sealed record SignedCoordinatorRelayReadiness(CoordinatorRelayReadiness Readiness, byte[] Certificate, byte[] Signature);

internal sealed partial class CoordinatorTopology
{
    internal const string RelayReadinessRequest = "coordinator-relay-prepare";
    const string RelayReadinessReply = "coordinator-relay-prepared";
    const string LocalRelayKey = "coordinator:local-relay-preference";
    const int MaximumPendingRelayPreparations = 256;

    sealed record AcceptedRelayPreparation(Guid Operation, long Expires);
    sealed record LocalRelayState(CoordinatorRelayPreparation Preference, AcceptedRelayPreparation[] Accepted);

    internal static CoordinatorRelayPreparation? LocalRelayPreference(Store db) => ReadLocalRelay(db.Get(LocalRelayKey))?.Preference;

    internal SignedCoordinatorRelayReadiness LocalRelayReadiness(CoordinatorConfiguration state, string coordinator,
        string? scope, CoordinatorRelayEdit edit, Guid operation)
    {
        if (edit.Node != self) throw new UnauthorizedAccessException("Локально можно подготовить только собственное состояние реле PNT.");
        var preparation = new CoordinatorRelayPreparation(state.Cluster, state.Revision, coordinator, self, operation, edit.Enabled, scope);
        DemandRelayPreparation(state, preparation, null, received: false);
        return PrepareLocalRelay(state, preparation, null, expires: null);
    }

    internal async Task<SignedCoordinatorRelayReadiness> RequestRelayReadiness(CoordinatorConfiguration state,
        CoordinatorRelayEdit edit, Guid operation, RouteTransport routing, CancellationToken token, string? scope = null)
    {
        token.ThrowIfCancellationRequested();
        var preparation = new CoordinatorRelayPreparation(state.Cluster, state.Revision, self, edit.Node, operation, edit.Enabled, scope);
        var partition = scope is null ? null : (CoordinatorPartitionState.Load(db) ??
            throw new UnauthorizedAccessException("Связная часть для команды подготовки реле PNT больше не подтверждена."));
        DemandRelayPreparation(state, preparation, partition, received: false);
        if (!RelayPreparationAllowed()) throw new IOException("Подготовка реле недоступна во время обновления PNT.");
        var expires = App.Now + 45_000;
        var signed = new SignedCoordinatorRelayPreparation(preparation, identity.RawData,
            CoordinatorMigration.Sign(RelayPreparationBytes(preparation, expires), identity), expires, partition);
        if (edit.Node == self) return AcceptRelayPreparation(state, signed);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(25));
        using var peer = await routing.Connect(edit.Node, cancellation: budget.Token);
        var request = await RouteTransport.SendTask(peer, new Message(RelayReadinessRequest, Id: self, Target: edit.Node,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), budget.Token);
        if (reply.Type != RelayReadinessReply || reply.Id != edit.Node || reply.Error is not null ||
            reply.StoreData?.Deserialize<SignedCoordinatorRelayReadiness>(App.Json) is not { } receipt)
            throw new IOException(reply.Error ?? "Узел не подтвердил готовность реле PNT.");
        VerifyRelayReadiness(receipt, state, self, scope, edit, operation);
        return receipt;
    }

    internal Message ReceiveRelayPreparation(Message request, CoordinatorMigration migration)
    {
        try
        {
            if (migration.Current?.Configuration is not { } state ||
                request.StoreData?.Deserialize<SignedCoordinatorRelayPreparation>(App.Json) is not { Preparation: { } preparation } proof ||
                request.Target != self || request.Id != preparation.Coordinator)
                throw new UnauthorizedAccessException("Команда подготовки реле не относится к этому участнику PNT.");
            var receipt = AcceptRelayPreparation(state, proof);
            return new Message(RelayReadinessReply, Id: self, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(receipt, App.Json));
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or
            JsonException or SqliteException or CryptographicException)
        {
            return new Message(RelayReadinessReply, Id: self, RequestId: request.RequestId, Error: error.GetBaseException().Message);
        }
    }

    SignedCoordinatorRelayReadiness AcceptRelayPreparation(CoordinatorConfiguration state, SignedCoordinatorRelayPreparation proof)
    {
        var preparation = proof.Preparation;
        if (preparation.Target != self || !RelayPreparationLive(proof.Expires))
            throw new UnauthorizedAccessException("Команда подготовки реле не относится к этому участнику PNT.");
        var signer = DemandRelayPreparation(state, preparation, proof.Partition, received: true);
        if (!CoordinatorMigration.Verify(RelayPreparationBytes(preparation, proof.Expires), signer.Node, signer.Fingerprint,
            proof.Certificate, proof.Signature))
            throw new UnauthorizedAccessException("Команда подготовки реле не подписана координатором PNT.");
        return PrepareLocalRelay(state, preparation, proof.Partition, proof.Expires);
    }

    internal static CoordinatorRelayReadiness VerifyRelayReadiness(SignedCoordinatorRelayReadiness? receipt,
        CoordinatorConfiguration state, string coordinator, string? scope, CoordinatorRelayEdit edit, Guid operation)
    {
        var expected = new CoordinatorRelayPreparation(state.Cluster, state.Revision, coordinator, edit.Node, operation, edit.Enabled, scope);
        if (state.Mode != CoordinatorState.Ready || !state.Members.Any(member => member.Node == coordinator) ||
            (scope is null ? coordinator != state.Coordinator : scope.Length != 64 || !scope.All(char.IsAsciiHexDigitLower)) ||
            receipt is not { Readiness: { } readiness } || readiness.Preparation != expected || operation == Guid.Empty ||
            state.Members.FirstOrDefault(member => member.Node == edit.Node) is not { } target ||
            (readiness.Ready ? readiness.Error is not null : string.IsNullOrWhiteSpace(readiness.Error) || readiness.Error.Length > 512) ||
            !CoordinatorMigration.Verify(RelayReadinessBytes(readiness), target.Node, target.Fingerprint, receipt.Certificate, receipt.Signature))
            throw new UnauthorizedAccessException("Готовность реле не подтверждена подписью целевого узла PNT.");
        return readiness;
    }

    SignedCoordinatorRelayReadiness PrepareLocalRelay(CoordinatorConfiguration state, CoordinatorRelayPreparation preparation,
        CoordinatorPartitionProof? partition, long? expires)
    {
        string? failure = null;
        try
        {
            db.WriteCoordinatorMetadata((read, write) =>
            {
                DemandRelayPreparation(state, preparation, partition, received: expires.HasValue);
                if (!RelayPreparationAllowed()) throw new IOException("Узел обновляется и не готов изменить локальное состояние реле PNT.");
                if (expires is { } limit && !RelayPreparationLive(limit))
                    throw new IOException("Истекло время действия команды подготовки реле PNT.");
                var saved = ReadLocalRelay(read(LocalRelayKey));
                var now = App.Now;
                var accepted = saved is { } local && local.Preference.Revision == preparation.Revision
                    ? local.Accepted.Where(item => item.Expires > now).ToArray() : [];
                if (expires is { } remoteExpiry)
                {
                    if (accepted.FirstOrDefault(item => item.Operation == preparation.Operation) is { } previous)
                    {
                        if (saved?.Preference == preparation && previous.Expires == remoteExpiry) return false;
                        throw new IOException("Команда подготовки реле уже обрабатывалась в текущей ревизии PNT.");
                    }
                    if (accepted.Length >= MaximumPendingRelayPreparations)
                        throw new IOException("Узел обрабатывает слишком много команд подготовки реле PNT.");
                    accepted = [.. accepted, new AcceptedRelayPreparation(preparation.Operation, remoteExpiry)];
                }
                else if (saved?.Preference == preparation) return false;
                write(LocalRelayKey, new LocalRelayState(preparation, accepted));
                return true;
            });
        }
        catch (Exception error) when (error is SqliteException or JsonException)
        {
            failure = "Не удалось сохранить локальную настройку реле PNT.";
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            var detail = error.GetBaseException().Message;
            failure = string.IsNullOrWhiteSpace(detail) ? "Узел не смог подготовить локальное состояние реле PNT." :
                detail[..Math.Min(detail.Length, 512)];
        }
        var readiness = new CoordinatorRelayReadiness(preparation, failure is null, failure);
        return new SignedCoordinatorRelayReadiness(readiness, identity.RawData,
            CoordinatorMigration.Sign(RelayReadinessBytes(readiness), identity));
    }

    CoordinatorMember DemandRelayPreparation(CoordinatorConfiguration state, CoordinatorRelayPreparation preparation,
        CoordinatorPartitionProof? partition, bool received)
    {
        if (CoordinatorState.Load(db)?.Configuration is not { Mode: CoordinatorState.Ready } active ||
            active.Revision != state.Revision || active.Cluster != state.Cluster || active.Coordinator != state.Coordinator ||
            preparation.Operation == Guid.Empty || preparation.Cluster != active.Cluster || preparation.Revision != active.Revision ||
            !CoordinatorState.WasActivated(db) || db.Get("cluster") != active.Cluster || db.Get("left") == "1" ||
            db.Self() is not { Removed: false } own || own.Id != self || own.Cert != Certificate.Fingerprint(identity) ||
            !active.Members.Any(member => member.Node == self && member.Fingerprint == own.Cert) ||
            active.Members.FirstOrDefault(member => member.Node == preparation.Coordinator) is not { } signer ||
            db.Resolve(signer.Node)?.Cert != signer.Fingerprint ||
            active.Members.FirstOrDefault(member => member.Node == preparation.Target) is not { } target ||
            db.Resolve(target.Node)?.Cert != target.Fingerprint)
            throw new UnauthorizedAccessException("Подготовка реле требует действующего подписанного состава PNT.");
        if (preparation.Scope is null)
        {
            if (partition is not null || signer.Node != active.Coordinator)
                throw new UnauthorizedAccessException("Команду подготовки реле выдаёт действующий координатор PNT.");
            return signer;
        }

        if (preparation.Scope is not { Length: 64 } scope || !scope.All(char.IsAsciiHexDigitLower) ||
            active.Members[0].RelayEnabled is null ||
            CoordinatorPartitionState.Load(db) is not { Observation: { } local } localProof ||
            !CoordinatorPartitionState.Verify(db, localProof) || local.Observer != self || local.Revision != active.Revision ||
            local.Candidate != signer.Node || !local.Reachable.Contains(target.Node, StringComparer.Ordinal))
            throw new UnauthorizedAccessException("Команда подготовки реле относится к другой связной части PNT.");
        // Different observers sign different proofs of the same reachable component.
        if (received && (partition is not { Observation: { } candidate } || candidate.Observer != signer.Node ||
            !CoordinatorPartitionState.Verify(db, partition) ||
            !CoordinatorPartitionEdits.SameView(local, candidate) || CoordinatorPartitionEdits.ScopeDigest(partition) != scope) ||
            !received && signer.Node == self && (CoordinatorPartitionEdits.ScopeDigest(localProof) != scope ||
                partition is not null && CoordinatorPartitionEdits.ScopeDigest(partition) != scope))
            throw new UnauthorizedAccessException("Временный координатор не подтвердил связную часть для подготовки реле PNT.");
        return signer;
    }

    bool RelayPreparationAllowed() => CoordinatorRolloutRuntime.CanRecoverCoordinator(db) &&
        !CoordinatorUpdateState.BlocksClusterChanges(db);

    static bool RelayPreparationLive(long expires)
    {
        var now = App.Now;
        return expires > now && expires <= now + 60_000;
    }

    static LocalRelayState? ReadLocalRelay(string? value) => JsonSerializer.Deserialize<LocalRelayState>(value ?? "null", App.Json);

    static byte[] RelayPreparationBytes(CoordinatorRelayPreparation preparation, long expires) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-relay-preparation-v1", Preparation = preparation, Expires = expires }, App.Json);

    static byte[] RelayReadinessBytes(CoordinatorRelayReadiness readiness) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-relay-readiness-v1", Readiness = readiness }, App.Json);
}
