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
            var configuration = CoordinatorState.Load(db)?.Configuration;
            if (configuration is not { Mode: CoordinatorState.Ready } || !CoordinatorState.WasActivated(db) ||
                configuration.Revision != revision || configuration.Cluster != db.Get("cluster"))
                throw new InvalidOperationException("Координатор PNT ещё не готов или ревизия его конфигурации изменилась.");
            if (configuration.Coordinator != local || db.Get("left") == "1" ||
                db.Self() is not { Removed: false } self || self.Id != local || !Authorized(self, configuration))
                throw new UnauthorizedAccessException("Принять заявку на обновление может только действующий координатор PNT.");
            var member = db.Nodes().FirstOrDefault(node => node.Id == requester);
            if (member is not { Removed: false } || !Authorized(member, configuration))
                throw new UnauthorizedAccessException("Источник заявки отсутствует в подтверждённом составе PNT.");

            var previous = Read(old);
            if (previous is not null)
            {
                var rollout = CoordinatorRolloutState.Load(db);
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
            var created = Math.Max(App.Now, previous?.Created + 1 ?? 0);
            result = new CoordinatorUpdateOperation(request, requester, revision, created, Requested);
            return JsonSerializer.Serialize(result, App.Json);
        });
        return result!;
    }

    static bool Authorized(Node node, CoordinatorConfiguration configuration) =>
        configuration.Members.Any(member => member.Node == node.Id && member.Fingerprint == node.Cert);

    static CoordinatorUpdateOperation? Read(string? value) =>
        value is null ? null : JsonSerializer.Deserialize<CoordinatorUpdateOperation>(value, App.Json) ??
            throw new InvalidDataException("Сохранённая заявка на обновление PNT повреждена.");
}

sealed partial class Store
{
    internal bool ChangeCoordinatorUpdateMetadata(Func<string?, string?> change) => ChangeMeta(CoordinatorUpdateState.Key, change);
}
