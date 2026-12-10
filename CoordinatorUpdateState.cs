using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorUpdateOperation(Guid Id, string RequestedBy, Guid Revision, long Created, string Phase);

internal static class CoordinatorUpdateState
{
    internal const string Requested = "requested";
    internal const string Key = "coordinator:update";

    internal static CoordinatorUpdateOperation? Load(Store db)
    {
        if (Read(db.Get(Key)) is not { } request) return null;
        return CoordinatorRolloutState.Load(db) is { } plan && plan.Id == request.Id
            ? request with { Phase = plan.Phase } : request;
    }

    internal static CoordinatorUpdateOperation Accept(Store db, string local, Guid revision, Guid request, string requester)
    {
        if (request == Guid.Empty || revision == Guid.Empty) throw new ArgumentException("Некорректный идентификатор запроса обновления PNT.");
        CoordinatorUpdateOperation? result = null;
        db.ChangeCoordinatorUpdateMetadata(old =>
        {
            var authority = CoordinatorState.Load(db);
            if (authority?.Configuration is not { Mode: CoordinatorState.Ready } configuration || !CoordinatorState.WasActivated(db) ||
                configuration.Revision != revision || configuration.Cluster != db.Get("cluster"))
                throw new InvalidOperationException("Координатор PNT ещё не готов или ревизия его конфигурации изменилась.");
            if (configuration.Coordinator != local || db.Get("left") == "1" ||
                db.Self() is not { Removed: false } self || self.Id != local || !Authorized(self, configuration))
                throw new UnauthorizedAccessException("Принять заявку на обновление может только действующий координатор PNT.");
            var member = db.Nodes().FirstOrDefault(node => node.Id == requester);
            if (member is not { Removed: false } || !Authorized(member, configuration) || CoordinatorRevocations.Contains(db, member))
                throw new UnauthorizedAccessException("Источник заявки отсутствует в подтверждённом составе PNT.");

            var previous = Read(old);
            var rollout = CoordinatorRolloutState.Load(db);
            if (!HandoffImported(authority, previous, rollout))
                throw new InvalidOperationException("Координатор PNT ещё не принял сохранённый план обновления.");
            if (previous is not null)
            {
                var current = rollout?.Id == previous.Id ? previous with { Phase = rollout.Phase } : previous;
                if (previous.Id == request)
                {
                    if (previous.RequestedBy != requester)
                        throw new UnauthorizedAccessException("Идентификатор заявки на обновление закреплён за другим узлом.");
                    result = current;
                    return null;
                }
                if (current.Phase != CoordinatorRolloutState.Ready)
                {
                    result = current;
                    return null;
                }
            }
            var revoked = CoordinatorRevocations.Load(db).Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
            if (configuration.Members.Any(node => revoked.Contains((node.Node, node.Fingerprint))))
                throw new IOException("Перед обновлением исключите отозванные узлы из подписанного состава PNT.");
            var generation = Math.Max(previous?.Created ?? 0, CoordinatorRolloutRuntime.LastLocalGeneration(db));
            var created = Math.Max(App.Now, checked(generation + 1));
            result = new CoordinatorUpdateOperation(request, requester, revision, created, Requested);
            return JsonSerializer.Serialize(result, App.Json);
        });
        return result!;
    }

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

    static CoordinatorUpdateOperation? Read(string? value) =>
        value is null or "null" ? null : JsonSerializer.Deserialize<CoordinatorUpdateOperation>(value, App.Json) ??
            throw new InvalidDataException("Сохранённая заявка на обновление PNT повреждена.");
}

sealed partial class Store
{
    internal bool ChangeCoordinatorUpdateMetadata(Func<string?, string?> change) => ChangeMeta(CoordinatorUpdateState.Key, change);
}
