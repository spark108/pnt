using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Cluster;
using Pnt.Core;

namespace Pnt.Update;

internal sealed record CoordinatorUpdateOperation(Guid Id, string RequestedBy, Guid Revision, long Created, string Phase,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool PrepareOnly = false);

internal static class CoordinatorUpdateState
{
    internal const string Requested = "requested";
    internal const string Prepared = "prepared";
    internal const string UpToDate = "up-to-date";
    internal const string Aborting = "aborting";
    internal const string Aborted = "aborted";
    internal const string Key = "coordinator:update";

    internal static CoordinatorUpdateOperation? Load(Store db)
    {
        if (Read(db.Get(Key)) is not { } request) return null;
        var revision = request is { PrepareOnly: true, Phase: Requested }
            ? CoordinatorState.Load(db)?.Configuration.Revision : null;
        return Effective(request, CoordinatorRolloutState.Load(db), revision);
    }

    internal static bool Terminal(string phase) => phase is Prepared or UpToDate or Aborted or
        CoordinatorRolloutState.Ready or CoordinatorRolloutState.AuditAdministrator;

    internal static bool BlocksClusterChanges(Store db) => Load(db) is { Phase: var phase } operation &&
        operation is not { PrepareOnly: true, Phase: Requested } &&
        (!Terminal(phase) || phase == CoordinatorRolloutState.AuditAdministrator);

    static CoordinatorUpdateOperation Effective(CoordinatorUpdateOperation request, CoordinatorRolloutPlan? plan, Guid? revision)
    {
        if (plan?.Id == request.Id)
            return request with { Phase = plan.Phase == Aborted ? Aborted : request.Phase == Aborting ? Aborting : plan.Phase };
        // A kit-only request never enters audit. Once its configuration is superseded, it must not occupy the queue.
        return request is { PrepareOnly: true, Phase: Requested } && request.Revision != revision
            ? request with { Phase = Aborted } : request;
    }

    internal static CoordinatorUpdateOperation Accept(Store db, string local, Guid revision, Guid request, string requester,
        bool prepareOnly = false, Guid? expectedOperation = null)
    {
        if (request == Guid.Empty || revision == Guid.Empty) throw new ArgumentException("Некорректный идентификатор запроса обновления PNT.");
        CoordinatorUpdateOperation? result = null;
        db.ChangeCoordinatorUpdateMetadata(old =>
        {
            var authority = Authority(db, local, revision);
            var configuration = authority.Configuration;
            var member = db.Nodes().FirstOrDefault(node => node.Id == requester);
            if (member is not { Removed: false } || !Authorized(member, configuration) || CoordinatorRevocations.Contains(db, member))
                throw new UnauthorizedAccessException("Источник заявки отсутствует в подтверждённом составе PNT.");

            var previous = Read(old);
            var rollout = CoordinatorRolloutState.Load(db);
            if (!HandoffImported(authority, previous, rollout))
                throw new InvalidOperationException("Координатор PNT ещё не принял сохранённый план обновления.");
            if (previous is not null)
            {
                var current = Effective(previous, rollout, configuration.Revision);
                if (previous.Id == request)
                {
                    if (previous.RequestedBy != requester || previous.PrepareOnly != prepareOnly)
                        throw new UnauthorizedAccessException("Идентификатор заявки на обновление закреплён за другим узлом.");
                    result = current;
                    return null;
                }
                if (!Terminal(current.Phase) || current.Phase == CoordinatorRolloutState.AuditAdministrator)
                {
                    result = current;
                    return null;
                }
            }
            if (expectedOperation is { } expected && expected != (previous?.Id ?? Guid.Empty))
                throw new InvalidOperationException("Состояние обновления изменилось. Проверьте статус и повторите команду.");
            var revoked = CoordinatorRevocations.Load(db).Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
            if (configuration.Members.Any(node => revoked.Contains((node.Node, node.Fingerprint))))
                throw new IOException("Перед обновлением исключите отозванные узлы из подписанного состава PNT.");
            var generation = Math.Max(previous?.Created ?? 0, CoordinatorRolloutRuntime.LastLocalGeneration(db));
            var created = Math.Max(App.Now, checked(generation + 1));
            result = new CoordinatorUpdateOperation(request, requester, revision, created, Requested, prepareOnly);
            return JsonSerializer.Serialize(result, App.Json);
        });
        return result!;
    }

    internal static bool Abort(Store db, string local, Guid revision, Guid? expectedOperation = null) =>
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var authority = Authority(db, local, revision);
            var request = Read(read(Key));
            if (expectedOperation is { } expected && expected != (request?.Id ?? Guid.Empty))
                throw new InvalidOperationException("Состояние обновления изменилось. Проверьте статус и повторите команду.");
            if (request is null) return false;
            var plan = CoordinatorRolloutState.Load(db);
            if (!HandoffImported(authority, request, plan))
                throw new InvalidOperationException("Координатор PNT ещё не принял сохранённый план обновления.");
            var current = Effective(request, plan, revision);
            if (Terminal(current.Phase) || current.Phase == Aborting) return false;
            if (plan?.Id == request.Id)
            {
                if (plan.Phase is not (CoordinatorRolloutState.Preparing or CoordinatorRolloutState.Installing) ||
                    plan.Members.Any(member => member.Grant is not null || member.FailedAttempts != 0 ||
                        member.Status != CoordinatorRolloutState.Pending))
                    throw new InvalidOperationException("Установка PNT уже началась. Отмена обновления недоступна.");
                CoordinatorRolloutHandoffState.ClearPendingForAbort(read, write, plan.Id);
                write(Key, request with { Phase = Aborting });
                return true;
            }
            if (request.Revision != revision) throw new InvalidOperationException("Заявка относится к прежним полномочиям координатора.");
            write(Key, request with { Phase = Aborted });
            return true;
        });

    internal static bool FinishPreparation(Store db, string local, CoordinatorUpdateOperation operation, string release, bool upToDate) =>
        db.WriteCoordinatorMetadata((read, write) =>
        {
            Authority(db, local, operation.Revision);
            if (Read(read(Key)) != operation || operation.Phase != Requested ||
                CoordinatorRolloutState.PinnedRelease(db, operation.Id) != release) return false;
            if (!upToDate && !operation.PrepareOnly)
                throw new InvalidOperationException("Заявка на установку PNT требует плана обновления.");
            if (!upToDate) CoordinatorRolloutRuntime.RecordPreparation(read, write, operation.Id, release);
            write(Key, operation with { Phase = upToDate ? UpToDate : Prepared });
            return true;
        });

    internal static bool WithdrawUnprepared(Store db, string local, Guid revision, Guid operation) =>
        db.ChangeCoordinatorUpdateMetadata(old =>
        {
            if (Read(old) is not { } request || request.Id != operation || request.Revision != revision ||
                CoordinatorState.Load(db)?.Configuration is not { } authority || authority.Revision != revision || authority.Coordinator != local ||
                CoordinatorRolloutState.Load(db)?.Id == operation) return null;
            return "null";
        });

    internal static bool HandoffImported(SignedCoordinatorConfiguration authority, CoordinatorUpdateOperation? request,
        CoordinatorRolloutPlan? plan)
    {
        if (authority.Authority?.Rollout is not { } marker) return true;
        if (request?.Revision == authority.Configuration.Revision && request.Id != marker.Operation) return true;
        return request?.Id == marker.Operation && request.Revision == marker.OperationRevision &&
            plan?.Id == marker.Operation && plan.Revision == marker.OperationRevision &&
            CoordinatorRolloutState.BoundToAuthority(plan, authority);
    }

    static bool Authorized(Node node, CoordinatorConfiguration configuration) =>
        configuration.Members.Any(member => member.Node == node.Id && member.Fingerprint == node.Cert);

    static SignedCoordinatorConfiguration Authority(Store db, string local, Guid revision)
    {
        var authority = CoordinatorState.Load(db);
        if (authority?.Configuration is not { Mode: CoordinatorState.Ready } configuration || !CoordinatorState.WasActivated(db) ||
            configuration.Revision != revision || configuration.Cluster != db.Get("cluster"))
            throw new InvalidOperationException("Координатор PNT ещё не готов или ревизия его конфигурации изменилась.");
        if (configuration.Coordinator != local || db.Get("left") == "1" || db.Self() is not { Removed: false } self ||
            self.Id != local || !Authorized(self, configuration))
            throw new UnauthorizedAccessException("Заявку на обновление меняет только действующий координатор PNT.");
        return authority;
    }

    static CoordinatorUpdateOperation? Read(string? value) =>
        value is null or "null" ? null : JsonSerializer.Deserialize<CoordinatorUpdateOperation>(value, App.Json) ??
            throw new InvalidDataException("Сохранённая заявка на обновление PNT повреждена.");
}
