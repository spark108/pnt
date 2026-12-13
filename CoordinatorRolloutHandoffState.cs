using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;

namespace Pnt;

internal sealed record CoordinatorRolloutAuthority(Guid Operation, Guid OperationRevision, string CheckpointDigest)
{
    internal bool Valid() => Operation != Guid.Empty && OperationRevision != Guid.Empty &&
        CheckpointDigest is { Length: 64 } && CheckpointDigest.All(char.IsAsciiHexDigitLower);
}
internal sealed record CoordinatorRolloutHandoffIntent(string Cluster, Guid Operation, Guid PriorAuthority, Guid ProposedAuthority,
    string From, string To);
internal sealed record CoordinatorRolloutCheckpoint(CoordinatorRolloutHandoffIntent Intent, CoordinatorUpdateOperation Request,
    CoordinatorRolloutPlan Plan, string Release,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorUpdateHistory? History = null);
internal sealed record SignedCoordinatorRolloutCheckpoint(CoordinatorRolloutCheckpoint Checkpoint, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorRolloutActivation(SignedCoordinatorRolloutCheckpoint Checkpoint, SignedCoordinatorConfiguration Authority);
internal sealed record CoordinatorRolloutCommitNotice(SignedCoordinatorConfiguration Authority, string CheckpointDigest);
internal sealed record CoordinatorRolloutHandoffReceipt(Guid ProposedAuthority, Guid Operation, string CheckpointDigest, string Node,
    string Phase, string Challenge);
internal sealed record SignedCoordinatorRolloutHandoffReceipt(CoordinatorRolloutHandoffReceipt Receipt, byte[] Certificate, byte[] Signature);
internal sealed class CoordinatorRolloutHandoffMissingStageException() : IOException("На преемнике отсутствует контрольная точка обновления PNT.");

internal static class CoordinatorRolloutHandoffState
{
    const string PendingKey = "coordinator:rollout-handoff-pending";
    const string ActivationKey = "coordinator:rollout-handoff-activation";
    const string StagePrefix = "coordinator:rollout-handoff-stage:";
    const string AcceptedPrefix = "coordinator:rollout-handoff-accepted:";
    internal const string Staged = "staged";
    internal const string Activated = "activated";
    sealed record ReleasePin(Guid Operation, Guid Revision, string Release);
    sealed record AcceptedActivation(string AuthorityDigest, string CheckpointDigest);

    internal static CoordinatorRolloutHandoffIntent? Pending(Store db)
    {
        var pending = Deserialize<CoordinatorRolloutHandoffIntent>(db.Get(PendingKey));
        return pending is not null && CoordinatorState.Load(db)?.Configuration is { Mode: CoordinatorState.Ready } authority &&
            CoordinatorUpdateState.Load(db) is { } request && IsPending(pending, authority, request) ? pending : null;
    }

    internal static bool Pauses(Store db, Guid operation) => Pending(db)?.Operation == operation;

    internal static void ClearPendingForAbort(Func<string, string?> read, Action<string, object?> write, Guid operation)
    {
        if (Deserialize<CoordinatorRolloutHandoffIntent>(read(PendingKey))?.Operation == operation) write(PendingKey, null);
    }

    internal static CoordinatorRolloutActivation? PendingActivation(Store db) =>
        Deserialize<CoordinatorRolloutActivation>(db.Get(ActivationKey));

    internal static CoordinatorRolloutHandoffIntent Request(Store db, X509Certificate2 identity, Guid expectedAuthority, string target) =>
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var authority = CoordinatorState.HandoffState(db, identity, read(CoordinatorState.Key)).Configuration;
            var own = Certificate.Id(identity);
            if (authority.Coordinator != own || authority.Revision != expectedAuthority ||
                authority.Coordinator == target || authority.Members.FirstOrDefault(member => member.Node == target && member.Parent is null) is not { } successor ||
                CoordinatorRevocations.Contains(db, target, successor.Fingerprint))
                throw new UnauthorizedAccessException("Укажите доступного независимого участника текущего состава PNT.");
            if (read(ActivationKey) is not null)
                throw new IOException("Преемник ещё не подтвердил предыдущую передачу обновления PNT.");
            if (Deserialize<CoordinatorUpdateOperation>(read(CoordinatorUpdateState.Key)) is not { Phase: CoordinatorUpdateState.Requested, PrepareOnly: false } request ||
                Deserialize<CoordinatorRolloutPlan>(read(CoordinatorRolloutState.Key)) is not { Phase: CoordinatorRolloutState.Installing } plan ||
                plan.Id != request.Id || (plan.AuthorityRevision ?? plan.Revision) != expectedAuthority)
                throw new InvalidOperationException("Для передачи нет действующего плана установки PNT.");
            if (Deserialize<CoordinatorRolloutHandoffIntent>(read(PendingKey)) is { } pending && IsPending(pending, authority, request))
            {
                if (pending.To == target) return pending;
                throw new InvalidOperationException("Передача действующего обновления PNT уже ожидает другого преемника.");
            }
            var intent = new CoordinatorRolloutHandoffIntent(authority.Cluster, request.Id, expectedAuthority, Guid.NewGuid(), own, target);
            write(PendingKey, intent);
            return intent;
        });

    internal static bool Cancel(Store db, X509Certificate2 identity, Guid proposedAuthority) => db.WriteCoordinatorMetadata((read, write) =>
    {
        if (Deserialize<CoordinatorRolloutHandoffIntent>(read(PendingKey)) is not { } pending ||
            pending.ProposedAuthority != proposedAuthority) return false;
        var authority = CoordinatorState.HandoffState(db, identity, read(CoordinatorState.Key)).Configuration;
        if (authority.Revision != pending.PriorAuthority || authority.Coordinator != Certificate.Id(identity)) return false;
        write(PendingKey, null);
        return true;
    });

    internal static SignedCoordinatorRolloutCheckpoint? Checkpoint(Store db, X509Certificate2 identity, CoordinatorRolloutHandoffIntent intent,
        bool includeHistory = false) =>
        db.WriteCoordinatorMetadata<SignedCoordinatorRolloutCheckpoint?>((read, _) =>
        {
            var authority = CoordinatorState.HandoffState(db, identity, read(CoordinatorState.Key)).Configuration;
            RequireSource(read, authority, identity, intent);
            var checkpoint = CurrentCheckpoint(read, authority, intent, includeHistory);
            if (checkpoint is null) return null;
            return new(checkpoint, identity.RawData, CoordinatorMigration.Sign(CheckpointBytes(checkpoint), identity));
        });

    internal static void SaveStage(Store db, X509Certificate2 identity, SignedCoordinatorRolloutCheckpoint incoming)
    {
        if (incoming is not { Checkpoint.Intent: { } intent })
            throw new UnauthorizedAccessException("В контрольной точке отсутствует назначение преемника PNT.");
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var authority = CoordinatorState.HandoffState(db, identity, read(CoordinatorState.Key));
            var key = StageKey(intent.ProposedAuthority);
            var previous = Deserialize<SignedCoordinatorRolloutCheckpoint>(read(key));
            if (intent.To != Certificate.Id(identity) ||
                !ValidCheckpoint(db, incoming, authority.Configuration, authority.Configuration.Revision == intent.PriorAuthority))
                throw new UnauthorizedAccessException("Контрольная точка не подписана прежним координатором PNT для этого узла.");
            var digest = Digest(incoming);
            if (previous is not null)
            {
                if (Digest(previous) != digest) throw new IOException("Для передачи уже сохранена другая контрольная точка PNT.");
                if (authority.Configuration.Revision == intent.PriorAuthority ||
                    IsActivation(authority, incoming, digest) && authority.Configuration.Coordinator == intent.To) return true;
                throw new IOException("Ревизия полномочий для этой передачи PNT изменилась.");
            }
            if (authority.Configuration.Revision != intent.PriorAuthority)
                throw new IOException("Контрольная точка PNT относится к прежним полномочиям.");
            write(key, incoming);
            return true;
        });
    }

    internal static CoordinatorRolloutActivation Commit(Store db, X509Certificate2 identity, SignedCoordinatorRolloutCheckpoint checkpoint,
        SignedCoordinatorRolloutHandoffReceipt staged) => db.WriteCoordinatorMetadata((read, write) =>
    {
        var serialized = read(CoordinatorState.Key);
        var previous = CoordinatorState.HandoffState(db, identity, serialized);
        if (checkpoint is not { Checkpoint.Intent: { } intent })
            throw new UnauthorizedAccessException("В контрольной точке отсутствует назначение преемника PNT.");
        var digest = Digest(checkpoint);
        if (intent.From != Certificate.Id(identity) || !ValidCheckpoint(db, checkpoint, previous.Configuration,
            previous.Configuration.Revision == intent.PriorAuthority) ||
            !ValidReceipt(staged, intent, digest, previous.Configuration, Staged))
            throw new UnauthorizedAccessException("Преемник не подтвердил сохранение контрольной точки PNT.");
        if (Deserialize<CoordinatorRolloutActivation>(read(ActivationKey)) is { } committed &&
            previous.Configuration.Revision == intent.ProposedAuthority && Digest(committed.Checkpoint) == digest)
            return committed;
        RequireSource(read, previous.Configuration, identity, intent);
        if (CurrentCheckpoint(read, previous.Configuration, intent, checkpoint.Checkpoint.History is not null) is not { } current ||
            Digest(current) != digest)
            throw new IOException("План обновления изменился после подготовки контрольной точки PNT.");
        var marker = new CoordinatorRolloutAuthority(intent.Operation, current.Plan.Revision, digest);
        var next = CoordinatorState.SignRolloutHandoff(previous, identity, intent.To, intent.ProposedAuthority, marker);
        var activation = new CoordinatorRolloutActivation(checkpoint, next);
        write(CoordinatorState.Key, CoordinatorState.EncodeRolloutHandoff(db, serialized, next));
        write(ActivationKey, activation);
        write(PendingKey, null);
        write(CoordinatorUpdateState.Key, null);
        write(CoordinatorRolloutState.Key, null);
        write(CoordinatorRolloutState.ReleaseKey, null);
        return activation;
    });

    internal static SignedCoordinatorConfiguration Activate(Store db, X509Certificate2 identity, CoordinatorRolloutCommitNotice notice) =>
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var own = Certificate.Id(identity);
            var serialized = read(CoordinatorState.Key);
            var previous = CoordinatorState.HandoffState(db, identity, serialized);
            if (notice is not { Authority: { Configuration: { } config, Authority.Rollout: { } marker } next } ||
                config.Coordinator != own || !marker.Valid() || marker.CheckpointDigest != notice.CheckpointDigest)
                throw new UnauthorizedAccessException("Подписанная активация назначает другого координатора PNT.");
            var revision = config.Revision;
            var stageKey = StageKey(revision);
            var acceptedKey = AcceptedPrefix + revision.ToString("N");
            var accepted = new AcceptedActivation(DigestAuthority(next), notice.CheckpointDigest);
            if (Deserialize<AcceptedActivation>(read(acceptedKey)) is { } historical)
            {
                if (historical == accepted) return next;
                throw new UnauthorizedAccessException("Активация не совпадает с ранее принятой передачей обновления PNT.");
            }
            var encoded = CoordinatorState.EncodeRolloutHandoff(db, serialized, next);
            if (Deserialize<SignedCoordinatorRolloutCheckpoint>(read(stageKey)) is not { } staged)
                throw new CoordinatorRolloutHandoffMissingStageException();
            if (!IsActivation(next, staged, notice.CheckpointDigest) || Digest(staged) != notice.CheckpointDigest)
                throw new UnauthorizedAccessException("Подписанная активация не соответствует сохранённой контрольной точке PNT.");

            var checkpoint = staged.Checkpoint;
            var intent = checkpoint.Intent;
            if (!ValidCheckpoint(db, staged, previous.Configuration, true) || intent.To != own)
                throw new UnauthorizedAccessException("Контрольная точка PNT относится к другой действующей ревизии.");
            if (Deserialize<CoordinatorUpdateOperation>(read(CoordinatorUpdateState.Key)) is { } existing &&
                existing.Id != intent.Operation && existing.Created >= checkpoint.Request.Created ||
                Deserialize<CoordinatorRolloutPlan>(read(CoordinatorRolloutState.Key)) is { } plan &&
                plan.Id == intent.Operation && plan.Version > checkpoint.Plan.Version)
                throw new IOException("Активация PNT не может заменить более новое состояние обновления.");

            var resumed = CoordinatorRolloutState.RebindAuthority(checkpoint.Plan, revision, intent.From);
            write(CoordinatorState.Key, encoded);
            write(CoordinatorUpdateState.Key, checkpoint.Request);
            write(CoordinatorRolloutState.Key, resumed);
            write(CoordinatorRolloutState.ReleaseKey, new ReleasePin(intent.Operation, checkpoint.Plan.Revision, checkpoint.Release));
            if (checkpoint.History is { } history) CoordinatorRolloutRuntime.ImportHistory(read, write, history);
            write(acceptedKey, accepted);
            write(stageKey, null);
            return next;
        });

    internal static bool Acknowledge(Store db, Guid authorityRevision) => db.WriteCoordinatorMetadata((read, write) =>
    {
        if (Deserialize<CoordinatorRolloutActivation>(read(ActivationKey))?.Authority.Configuration.Revision != authorityRevision)
            return false;
        write(ActivationKey, null);
        return true;
    });

    internal static string Digest(SignedCoordinatorRolloutCheckpoint checkpoint) => Digest(checkpoint.Checkpoint);

    internal static byte[] ReceiptBytes(CoordinatorRolloutHandoffReceipt receipt) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-rollout-handoff-receipt-v1", Receipt = receipt }, App.Json);

    static string Digest(CoordinatorRolloutCheckpoint checkpoint) => Convert.ToHexStringLower(SHA256.HashData(CheckpointBytes(checkpoint)));

    static string DigestAuthority(SignedCoordinatorConfiguration authority) =>
        Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(authority, App.Json)));

    static byte[] CheckpointBytes(CoordinatorRolloutCheckpoint checkpoint) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-rollout-handoff-checkpoint-v1", Checkpoint = checkpoint }, App.Json);

    static string StageKey(Guid revision) => StagePrefix + revision.ToString("N");

    static T? Deserialize<T>(string? value) where T : class => value is null ? null : JsonSerializer.Deserialize<T>(value, App.Json);

    static bool IsPending(CoordinatorRolloutHandoffIntent intent, CoordinatorConfiguration authority, CoordinatorUpdateOperation request) =>
        intent.Cluster == authority.Cluster && intent.PriorAuthority == authority.Revision &&
        intent.From == authority.Coordinator && intent.Operation == request.Id;

    static void RequireSource(Func<string, string?> read, CoordinatorConfiguration authority, X509Certificate2 identity,
        CoordinatorRolloutHandoffIntent intent)
    {
        if (authority.Coordinator != Certificate.Id(identity) || intent.From != authority.Coordinator ||
            intent.Cluster != authority.Cluster || intent.PriorAuthority != authority.Revision ||
            Deserialize<CoordinatorRolloutHandoffIntent>(read(PendingKey)) != intent)
            throw new UnauthorizedAccessException("Передача обновления PNT отменена или относится к другой ревизии.");
    }

    static CoordinatorRolloutCheckpoint? CurrentCheckpoint(Func<string, string?> read, CoordinatorConfiguration authority,
        CoordinatorRolloutHandoffIntent intent, bool includeHistory)
    {
        var request = Deserialize<CoordinatorUpdateOperation>(read(CoordinatorUpdateState.Key));
        var plan = Deserialize<CoordinatorRolloutPlan>(read(CoordinatorRolloutState.Key));
        var pin = Deserialize<ReleasePin>(read(CoordinatorRolloutState.ReleaseKey));
        if (plan is { Phase: CoordinatorRolloutState.Installing, Members: { } members } &&
            members.Any(member => member.Status == CoordinatorRolloutState.Running))
            return null;
        if (request is null || plan is null || pin is null || pin.Operation != intent.Operation || pin.Revision != plan.Revision)
            throw new IOException("Нельзя сохранить контрольную точку незавершённой или несовместимой установки PNT.");
        var checkpoint = new CoordinatorRolloutCheckpoint(intent, request, plan, pin.Release,
            includeHistory ? CoordinatorRolloutRuntime.HandoffHistory(read) : null);
        if (!ValidData(checkpoint, authority))
            throw new IOException("Нельзя сохранить контрольную точку незавершённой или несовместимой установки PNT.");
        return checkpoint;
    }

    static bool ValidData(CoordinatorRolloutCheckpoint checkpoint, CoordinatorConfiguration authority)
    {
        if (checkpoint is not { Intent: { } intent, Request: { } request, Plan: { Phase: CoordinatorRolloutState.Installing } plan } ||
            intent.Cluster != authority.Cluster || intent.Operation == Guid.Empty || intent.PriorAuthority == Guid.Empty ||
            intent.ProposedAuthority == Guid.Empty || intent.ProposedAuthority == intent.PriorAuthority ||
            intent.From == intent.To || request.Id != intent.Operation || plan.Id != intent.Operation ||
            request.Created <= 0 || plan.Revision != request.Revision || plan.Revision == Guid.Empty ||
            (plan.AuthorityRevision ?? plan.Revision) != intent.PriorAuthority || plan.Version is <= 0 or long.MaxValue ||
            plan.Release != checkpoint.Release || !UpdateRollout.Revision(checkpoint.Release) ||
            !authority.Members.Any(member => member.Node == intent.From) ||
            !authority.Members.Any(member => member.Node == intent.To && member.Parent is null) ||
            !authority.Members.Any(member => member.Node == request.RequestedBy) ||
            plan.Members is not { Length: > 0 } || plan.Members.Length != authority.Members.Length ||
            !CoordinatorRolloutState.CanHandoff(plan) ||
            checkpoint.History is { } history && !CoordinatorRolloutRuntime.ValidHandoffHistory(history))
            return false;
        return plan.Members.Select(member => member.Node).ToHashSet(StringComparer.Ordinal)
            .SetEquals(authority.Members.Select(member => member.Node));
    }

    static bool ValidCheckpoint(Store db, SignedCoordinatorRolloutCheckpoint checkpoint, CoordinatorConfiguration authority, bool current)
    {
        if (!ValidData(checkpoint.Checkpoint, authority)) return false;
        var intent = checkpoint.Checkpoint.Intent;
        if (current && (intent.From != authority.Coordinator || intent.PriorAuthority != authority.Revision)) return false;
        if (!current && (intent.To != authority.Coordinator || intent.ProposedAuthority != authority.Revision)) return false;
        var issuer = authority.Members.First(member => member.Node == intent.From);
        return !CoordinatorRevocations.Contains(db, issuer.Node, issuer.Fingerprint) &&
            CoordinatorMigration.Verify(CheckpointBytes(checkpoint.Checkpoint), issuer.Node, issuer.Fingerprint, checkpoint.Certificate, checkpoint.Signature);
    }

    static bool ValidReceipt(SignedCoordinatorRolloutHandoffReceipt proof, CoordinatorRolloutHandoffIntent intent, string digest,
        CoordinatorConfiguration authority, string phase)
    {
        if (proof is not { Receipt: { } receipt } || receipt.Phase != phase || receipt.ProposedAuthority != intent.ProposedAuthority ||
            receipt.Operation != intent.Operation || receipt.CheckpointDigest != digest || receipt.Node != intent.To ||
            receipt.Challenge is not { Length: 32 } || !receipt.Challenge.All(char.IsAsciiHexDigitLower)) return false;
        var target = authority.Members.First(member => member.Node == intent.To);
        return CoordinatorMigration.Verify(ReceiptBytes(receipt), target.Node, target.Fingerprint, proof.Certificate, proof.Signature);
    }

    static bool IsActivation(SignedCoordinatorConfiguration state, SignedCoordinatorRolloutCheckpoint staged, string digest)
    {
        var checkpoint = staged.Checkpoint;
        var intent = checkpoint.Intent;
        return state.Configuration.Revision == intent.ProposedAuthority && state.Configuration.Previous == intent.PriorAuthority &&
            state.Configuration.Coordinator == intent.To && state.Configuration.Cluster == intent.Cluster &&
            state.Authority?.Rollout == new CoordinatorRolloutAuthority(intent.Operation, checkpoint.Plan.Revision, digest);
    }
}

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration HandoffState(Store db, X509Certificate2 identity, string? serialized)
    {
        if (Read(serialized) is not { Activated: true } state || state.State.Configuration.Mode != Ready)
            throw new InvalidOperationException("Полномочия координатора PNT не подтверждены.");
        var (_, own, _) = RequireLocalMember(db, state.State.Configuration);
        if (own.Id != Certificate.Id(identity) || own.Cert != Certificate.Fingerprint(identity) || CoordinatorRevocations.Contains(db, own))
            throw new UnauthorizedAccessException("Локальная идентичность PNT не совпадает с подписанной таблицей.");
        return state.State;
    }

    internal static SignedCoordinatorConfiguration SignRolloutHandoff(SignedCoordinatorConfiguration previous,
        X509Certificate2 identity, string target, Guid revision, CoordinatorRolloutAuthority marker)
    {
        if (previous.Configuration.Sequence >= 2 + MaximumAuthoritySteps ||
            BuildAuthorityStep(previous.Configuration, target, revision, null, null, marker) is not { } next)
            throw new IOException("Смена координатора обновления PNT не соответствует цепочке полномочий.");
        return Sign(next, identity, rollout: marker) with { Authority = AdvanceProof(previous, null, rollout: marker) };
    }

    internal static object EncodeRolloutHandoff(Store db, string? serialized, SignedCoordinatorConfiguration next)
    {
        if (Read(serialized) is not { Activated: true } local || next.Authority?.Rollout is null ||
            next.Configuration.Previous != local.State.Configuration.Revision ||
            !Verify(next, out var history) || !ExtendsPinnedAuthority(local.State.Configuration, history) ||
            HasRevokedAuthority(db, local.State.Configuration, history) ||
            !MatchesLocal(db, next.Configuration, false))
            throw new UnauthorizedAccessException("Подписанная смена координатора обновления PNT не принята.");
        return local with { State = next };
    }
}

sealed partial class Store
{
    internal T WriteCoordinatorMetadata<T>(Func<Func<string, string?>, Action<string, object?>, T> apply) => Write(connection =>
    {
        using var tx = connection.BeginTransaction(deferred: false);
        string? ReadValue(string key)
        {
            using var command = connection.CreateCommand();
            command.Transaction = tx;
            command.CommandText = "SELECT v FROM meta WHERE k=$k";
            command.Parameters.AddWithValue("$k", key);
            return command.ExecuteScalar() as string;
        }
        void WriteValue(string key, object? value)
        {
            using var command = connection.CreateCommand();
            command.Transaction = tx;
            command.CommandText = value is null ? "DELETE FROM meta WHERE k=$k" :
                "INSERT INTO meta(k,v) VALUES($k,$v) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
            command.Parameters.AddWithValue("$k", key);
            if (value is not null) command.Parameters.AddWithValue("$v", JsonSerializer.Serialize(value, App.Json));
            command.ExecuteNonQuery();
        }
        var result = apply(ReadValue, WriteValue);
        tx.Commit();
        return result;
    });
}
