using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorRolloutProgress(Guid Operation, string Detail);
internal sealed record CoordinatorRolloutTicket(Guid Operation, string Release, CoordinatorRolloutMember[] Conflicts);

internal sealed partial class CoordinatorRolloutRuntime
{
    const string ProgressKey = "coordinator:rollout-progress";
    const string TicketKey = "coordinator:rollout-ticket";

    internal static CoordinatorRolloutProgress? Progress(Store db) =>
        db.Get(ProgressKey) is { } value ? JsonSerializer.Deserialize<CoordinatorRolloutProgress>(value, App.Json) : null;

    internal static CoordinatorRolloutTicket? Ticket(Store db) =>
        db.Get(TicketKey) is { } value ? JsonSerializer.Deserialize<CoordinatorRolloutTicket>(value, App.Json) : null;

    internal async Task Resolve(string target, CoordinatorMigration migration, StorageControl storage,
        ComponentCache components, RouteTransport routing, CancellationToken token)
    {
        if (migration.Current is not { Configuration: { Mode: CoordinatorState.Ready } state } authority ||
            state.Coordinator != self || !migration.SystemWrites)
            throw new UnauthorizedAccessException("Тикет подтверждает только действующий координатор.");
        var node = db.Resolve(target) ?? throw new IOException("Узел не найден.");
        var plan = CoordinatorRolloutState.Load(db);
        var operation = CoordinatorUpdateState.Load(db);
        if (plan is not { Phase: CoordinatorRolloutState.AuditAdministrator } || operation?.Id != plan.Id ||
            operation.Revision != plan.Revision || !CoordinatorRolloutState.BoundToAuthority(plan, authority) ||
            plan.Members.FirstOrDefault(member => member.Node == node.Id) is not { Status: CoordinatorRolloutState.Skipped } member)
            throw new IOException("Для узла нет открытого конфликта обновления.");
        var check = Command(operation, state, node.Id, "recovered", plan.Release, member.Target, member.Sha256);
        var reply = await Observe(check, state, storage, components, routing, token);
        if (reply is not { Phase: "recovered", Audit: true } || reply.Installed != plan.Release)
            throw new IOException("Узел ещё не подтвердил целевую ревизию и ограничения аудита." + FirstError([reply]));
        var next = CoordinatorRolloutState.ResolveSkip(plan, node.Id);
        if (!CoordinatorRolloutState.Save(db, self, plan, next)) throw new IOException("План обновления уже изменился.");
        Report(plan.Id, $"Узел {node.Id} подтвердил восстановление.");
    }

    internal async Task Run(CoordinatorMigration migration, StorageControl storage, ComponentCache components,
        RouteTransport routing, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                CoordinatorUpdateOperation? operation = null;
                var delay = TimeSpan.FromSeconds(5);
                try
                {
                    if (migration.Current is { Configuration: { Mode: CoordinatorState.Ready } state } authority &&
                        state.Coordinator == self && migration.SystemWrites &&
                        CoordinatorUpdateState.Load(db) is { } pending &&
                        pending.Phase is not (CoordinatorRolloutState.Ready or CoordinatorRolloutState.AuditAdministrator) &&
                        CanRun(pending, authority, CoordinatorRolloutState.Load(db)))
                    {
                        operation = pending;
                        await Work(pending, state, storage, components, routing, token);
                    }
                }
                catch (Exception error) when (!token.IsCancellationRequested)
                {
                    delay = TimeSpan.FromSeconds(30);
                    if (operation is not null) Report(operation.Id, error.GetBaseException().Message);
                    else Console.Error.WriteLine("pnt: update state: " + error.GetBaseException().Message);
                }
                await Task.Delay(delay, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal static bool CanRun(CoordinatorUpdateOperation operation, SignedCoordinatorConfiguration authority,
        CoordinatorRolloutPlan? plan) => plan?.Id == operation.Id
        ? plan.Revision == operation.Revision && CoordinatorRolloutState.BoundToAuthority(plan, authority)
        : operation.Revision == authority.Configuration.Revision;

    async Task Work(CoordinatorUpdateOperation operation, CoordinatorConfiguration state, StorageControl storage,
        ComponentCache components, RouteTransport routing, CancellationToken token)
    {
        var plan = CoordinatorRolloutState.Load(db);
        if (plan?.Id != operation.Id)
        {
            await PrepareRelease(operation, state, storage, components, routing, token);
            return;
        }
        Task<CoordinatorRolloutObservation> Ask(CoordinatorRolloutMember member, string verb,
            bool administrator = false, bool restricted = false) =>
            Observe(Command(operation, state, member.Node, verb, plan.Release, member.Target, member.Sha256,
                member.Grant, administrator, restricted, member.FailedAttempts + 1), state, storage, components, routing, token);
        if (plan.Phase == CoordinatorRolloutState.Preparing)
            await PrepareNodes(plan, member => Ask(member, "prepare"), token);
        else if (plan.Phase == CoordinatorRolloutState.Installing)
            await InstallNext(plan, state.Coordinator, member => Ask(member, "install"), member => Ask(member, "check"), token);
        else if (plan.Phase == CoordinatorRolloutState.Completing)
            await Complete(plan, Ask, token);
    }

    async Task PrepareNodes(CoordinatorRolloutPlan plan, Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> prepare,
        CancellationToken token)
    {
        var waiting = plan.Members.Where(member => !member.AuditReady || !member.Staged).ToArray();
        var results = await Batch(waiting, async member => (member.Node, Reply: await prepare(member)), token);
        foreach (var (node, reply) in results)
        {
            var next = CoordinatorRolloutState.MarkPrepared(plan, node, reply.Audit, reply.Prepared && reply.Phase == "prepared");
            if (next == plan) continue;
            if (!CoordinatorRolloutState.Save(db, self, plan, next)) return;
            plan = next;
        }
        var outstanding = plan.Members.Where(member => !member.Staged).Select(member => member.Node);
        Report(plan.Id, plan.Phase == CoordinatorRolloutState.Installing
            ? "Все узлы подтвердили аудит и подготовку."
            : "Ожидается подготовка узлов " + string.Join(", ", outstanding.Take(12)) + FirstError(results.Select(result => result.Reply)));
    }

    async Task InstallNext(CoordinatorRolloutPlan plan, string coordinator, Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> install,
        Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> check, CancellationToken token)
    {
        var running = plan.Members.SingleOrDefault(member => member.Status == CoordinatorRolloutState.Running);
        if (running is null)
        {
            if (CoordinatorRolloutHandoffState.Pauses(db, plan.Id)) return;
            var members = plan.Members.Where(member => member.Status != CoordinatorRolloutState.Skipped).ToArray();
            var observations = await Batch(members, check, token);
            if (observations.Any(observation => observation is not { Phase: "prepared", Audit: true, Prepared: true }))
            {
                Report(plan.Id, "Следующий перезапуск ждёт свежих подтверждений участников." + FirstError(observations));
                return;
            }
            var next = CoordinatorRolloutState.GrantNext(plan, coordinator);
            if (!CoordinatorRolloutState.Save(db, self, plan, next)) return;
            plan = next;
            running = plan.Members.Single(member => member.Status == CoordinatorRolloutState.Running);
        }
        var status = await install(running);
        var confirmed = status.Audit && status.Prepared;
        if (status.Phase == "succeeded" && confirmed && status.Installed == plan.Release)
            CoordinatorRolloutState.Save(db, self, plan, CoordinatorRolloutState.RecordSuccess(plan, running.Node, running.Grant!.Value));
        else if (status.Phase == "failed" && confirmed && UpdateRollout.Revision(status.Previous) && status.Installed == status.Previous)
            CoordinatorRolloutState.Save(db, self, plan, CoordinatorRolloutState.RecordFailure(plan, running.Node, running.Grant!.Value,
                status.Error ?? "Узел подтвердил откат к предыдущей ревизии."));
        Report(plan.Id, $"Узел {running.Node}, попытка {running.FailedAttempts + 1}. {status.Phase}" + FirstError([status]));
    }

    async Task Complete(CoordinatorRolloutPlan plan,
        Func<CoordinatorRolloutMember, string, bool, bool, Task<CoordinatorRolloutObservation>> ask, CancellationToken token)
    {
        var conflicts = plan.Members.Where(member => member.Status == CoordinatorRolloutState.Skipped).ToArray();
        if (conflicts.Length != 0)
        {
            var ticket = new CoordinatorRolloutTicket(plan.Id, plan.Release, conflicts);
            db.WriteCoordinatorRolloutNode(TicketKey, JsonSerializer.Serialize(ticket, App.Json));
        }
        var mode = conflicts.Length == 0 ? CoordinatorState.Ready : AuditAdministrator;
        var confirmations = await Batch(plan.Members.Where(member => member.Node != self).ToArray(), member =>
            ask(member, "finish", conflicts.Length != 0, member.Status == CoordinatorRolloutState.Skipped), token);
        if (confirmations.Any(reply => reply.Phase != mode))
        {
            Report(plan.Id, "Ожидаются подтверждения завершения обновления." + FirstError(confirmations));
            return;
        }
        var own = plan.Members.Single(member => member.Node == self);
        if ((await ask(own, "finish", conflicts.Length != 0, own.Status == CoordinatorRolloutState.Skipped)).Phase != mode) return;
        if (!CoordinatorRolloutState.Save(db, self, plan, CoordinatorRolloutState.Complete(plan))) return;
        if (conflicts.Length == 0) db.WriteCoordinatorRolloutNode(TicketKey, "null");
        Report(plan.Id, conflicts.Length == 0 ? "Обновление подтверждено всеми участниками." :
            "Обновлены доступные участники, создан тикет о конфликтных узлах.");
    }

    static CoordinatorRolloutCommand Command(CoordinatorUpdateOperation operation, CoordinatorConfiguration state, string node,
        string verb, string? release = null, string? target = null, string? digest = null, Guid? grant = null,
        bool administrator = false, bool restricted = false, int attemptNumber = 0) =>
        new(Guid.NewGuid(), state.Cluster, operation.Revision, state.Coordinator, node, operation.Id, operation.Created, verb,
            release, target, digest, grant, administrator, restricted, attemptNumber,
            operation.Revision == state.Revision ? null : state.Revision);

    async Task<CoordinatorRolloutObservation> Observe(CoordinatorRolloutCommand command, CoordinatorConfiguration state,
        StorageControl storage, ComponentCache components, RouteTransport routing, CancellationToken token)
    {
        try
        {
            var member = state.Members.Single(item => item.Node == command.Node);
            return await Send(command, member, storage, components, routing, token);
        }
        catch (Exception error) when (!token.IsCancellationRequested)
        {
            return new("unconfirmed", null, Error: error.GetBaseException().Message);
        }
    }

    async Task PrepareRelease(CoordinatorUpdateOperation operation, CoordinatorConfiguration state, StorageControl storage,
        ComponentCache components, RouteTransport routing, CancellationToken token)
    {
        var revoked = CoordinatorRevocations.Load(db).Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
        if (state.Members.Any(member => revoked.Contains((member.Node, member.Fingerprint))))
        {
            if (CoordinatorUpdateState.WithdrawUnprepared(db, self, state.Revision, operation.Id))
                Report(operation.Id, "Заявка снята до подготовки узлов. В подписанном составе остались отозванные участники.");
            return;
        }
        var candidate = CoordinatorRolloutState.PinnedRelease(db, operation.Id) ?? await CoordinatorRelease.ResolveHead(token);
        var revision = CoordinatorRolloutState.PinRelease(db, self, operation.Revision, operation.Id, candidate);
        Report(operation.Id, $"Определение платформ участников для выпуска {revision}.");
        var found = await Batch(state.Members, async member =>
            (Member: member, Reply: await Observe(Command(operation, state, member.Node, "platform"), state, storage,
                components, routing, token)), token);
        var missing = found.Where(value => value.Reply is not { Phase: "available", Target: { } target } ||
            !CoordinatorRelease.IsTarget(target)).ToArray();
        if (missing.Length != 0)
        {
            Report(operation.Id, "Платформа не подтверждена у узлов " + string.Join(", ", missing.Select(value => value.Member.Node).Take(12)) +
                FirstError(missing.Select(value => value.Reply)));
            return;
        }

        var artifacts = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var target in found.Select(result => result.Reply.Target!).Distinct(StringComparer.Ordinal))
        {
            Report(operation.Id, $"Подготовка комплекта {target} для {revision}.");
            var artifact = await CoordinatorRelease.Prepare(components, revision, target, token, (release, requested, ct) =>
                BuildOnPeer(operation, state, found.Where(item => item.Member.Node != self && item.Reply.Target == requested)
                    .Select(item => item.Member), release, requested, storage, components, routing, ct));
            artifacts.Add(target, artifact.Digest);
        }
        var members = found.Select(value =>
            new CoordinatorRolloutMember(value.Member.Node, value.Reply.Target!, artifacts[value.Reply.Target!])).ToArray();
        CoordinatorRolloutState.Begin(db, self, operation.Revision, operation.Id, revision, members);
        Report(operation.Id, $"Комплекты выпуска {revision} проверены. Подготовка узлов в режиме audit-update.");
    }

    async Task<(string Path, string Digest)?> BuildOnPeer(CoordinatorUpdateOperation operation, CoordinatorConfiguration state,
        IEnumerable<CoordinatorMember> candidates, string release, string target, StorageControl storage, ComponentCache components,
        RouteTransport routing, CancellationToken token)
    {
        foreach (var member in candidates)
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromMinutes(45));
            try
            {
                while (!budget.IsCancellationRequested)
                {
                    var command = Command(operation, state, member.Node, "build", release, target);
                    var reply = await Observe(command, state, storage, components, routing, budget.Token);
                    if (reply.Phase == "built" && reply.Digest is { } digest &&
                        await components.GetNamed(PackageKey(release, target), budget.Token) is { } path)
                        return (path, digest);
                    if (reply.Phase is not ("building" or "built")) break;
                    await Task.Delay(TimeSpan.FromSeconds(10), budget.Token);
                }
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        }
        return null;
    }

    static async Task<TOutput[]> Batch<TInput, TOutput>(TInput[] values, Func<TInput, Task<TOutput>> work, CancellationToken token)
    {
        using var parallel = new SemaphoreSlim(8);
        return await Task.WhenAll(values.Select(async value =>
        {
            await parallel.WaitAsync(token);
            try { return await work(value); }
            finally { parallel.Release(); }
        }));
    }

    static string FirstError(IEnumerable<CoordinatorRolloutObservation> values) =>
        values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value.Error))?.Error is { } error ? ". " + error : "";

    void Report(Guid operation, string detail)
    {
        if (detail.Length > 600) detail = detail[..600];
        var entry = new CoordinatorRolloutProgress(operation, detail);
        if (Progress(db) == entry) return;
        db.WriteCoordinatorRolloutNode(ProgressKey, JsonSerializer.Serialize(entry, App.Json));
        Console.WriteLine("pnt: обновление " + operation.ToString("N") + ": " + detail);
    }
}
