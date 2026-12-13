using System.Text.Json;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Update;

internal sealed record CoordinatorRolloutProgress(Guid Operation, string Detail);
internal sealed record CoordinatorRolloutTicket(Guid Operation, string Release, CoordinatorRolloutMember[] Conflicts);
internal sealed record CoordinatorRolloutPackageProgress(string Platform, string State, string? Sha256, string? Error);
internal sealed record CoordinatorRolloutParticipantProgress(string Node, string? Platform, string? Installed, string? Error);
internal sealed record CoordinatorRolloutArtifactProgress(Guid Operation, string Release, CoordinatorRolloutPackageProgress[] Packages,
    CoordinatorRolloutParticipantProgress[] Participants);
internal sealed record CoordinatorUpdateMilestone(Guid Operation, string Release, long At);
internal sealed record CoordinatorUpdateIssue(Guid Operation, long At, string Stage, string Message);
internal sealed record CoordinatorUpdateHistory(CoordinatorUpdateMilestone? LastPrepared, CoordinatorUpdateMilestone? LastUpdated,
    CoordinatorUpdateIssue[] Errors);

internal sealed partial class CoordinatorRolloutRuntime
{
    const string ProgressKey = "coordinator:rollout-progress";
    const string TicketKey = "coordinator:rollout-ticket";
    const string ArtifactsKey = "coordinator:rollout-artifacts";
    const string HistoryKey = "coordinator:rollout-history";
    const string SpaceGrantKey = "coordinator:rollout-space-grant";
    sealed record PreparationSpaceGrant(Guid Operation, string Node, long Until);

    internal static CoordinatorRolloutProgress? Progress(Store db) =>
        db.Get(ProgressKey) is { } value ? JsonSerializer.Deserialize<CoordinatorRolloutProgress>(value, App.Json) : null;

    internal static CoordinatorRolloutTicket? Ticket(Store db) =>
        db.Get(TicketKey) is { } value ? JsonSerializer.Deserialize<CoordinatorRolloutTicket>(value, App.Json) : null;
    internal static CoordinatorRolloutArtifactProgress? Artifacts(Store db) =>
        db.Get(ArtifactsKey) is { } value ? JsonSerializer.Deserialize<CoordinatorRolloutArtifactProgress>(value, App.Json) : null;

    internal static CoordinatorUpdateHistory History(Store db) => ReadHistory(db.Get(HistoryKey));

    static CoordinatorUpdateHistory ReadHistory(string? value) => value is null ? new(null, null, []) :
        JsonSerializer.Deserialize<CoordinatorUpdateHistory>(value, App.Json) ?? new(null, null, []);

    internal static void RecordPreparation(Func<string, string?> read, Action<string, object?> write, Guid operation, string release) =>
        write(HistoryKey, ReadHistory(read(HistoryKey)) with { LastPrepared = new(operation, release, App.Now) });

    internal static void RecordSuccessfulUpdate(Func<string, string?> read, Action<string, object?> write, Guid operation, string release) =>
        write(HistoryKey, ReadHistory(read(HistoryKey)) with { LastUpdated = new(operation, release, App.Now) });

    internal static CoordinatorUpdateHistory? HandoffHistory(Func<string, string?> read)
    {
        var history = ReadHistory(read(HistoryKey));
        return history.LastPrepared is null && history.LastUpdated is null && history.Errors.Length == 0 ? null : history;
    }

    internal static bool ValidHandoffHistory(CoordinatorUpdateHistory history) =>
        ValidMilestone(history.LastPrepared) && ValidMilestone(history.LastUpdated) && history.Errors is { Length: <= 24 } &&
        history.Errors.All(error => error is not null && error.Operation != Guid.Empty && ValidTimestamp(error.At) &&
            error.Stage is { Length: > 0 and <= 600 } && error.Message is { Length: > 0 and <= 600 });

    static bool ValidMilestone(CoordinatorUpdateMilestone? value) => value is null ||
        value.Operation != Guid.Empty && UpdateRollout.Revision(value.Release) && ValidTimestamp(value.At);

    static bool ValidTimestamp(long time) => time is > 0 and <= 253_402_300_799_999;

    internal static void ImportHistory(Func<string, string?> read, Action<string, object?> write, CoordinatorUpdateHistory incoming)
    {
        var previous = ReadHistory(read(HistoryKey));
        static CoordinatorUpdateMilestone? Latest(CoordinatorUpdateMilestone? first, CoordinatorUpdateMilestone? second) =>
            first is not null && (second is null || first.At > second.At) ? first : second;
        var errors = incoming.Errors.Concat(previous.Errors).OrderByDescending(error => error.At)
            .DistinctBy(error => (error.Operation, error.Stage, error.Message)).Take(24).ToArray();
        write(HistoryKey, new CoordinatorUpdateHistory(Latest(previous.LastPrepared, incoming.LastPrepared),
            Latest(previous.LastUpdated, incoming.LastUpdated), errors));
    }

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
                        !CoordinatorUpdateState.Terminal(pending.Phase) &&
                        CanRun(pending, authority, CoordinatorRolloutState.Load(db)))
                    {
                        operation = pending;
                        if (pending.Phase is CoordinatorUpdateState.Requested or CoordinatorRolloutState.Preparing)
                            await WorkUntilCanceled(pending.Id, (passToken, preparationLifetime) =>
                                Work(pending, state, storage, components, routing, passToken, preparationLifetime), token);
                        else await Work(pending, state, storage, components, routing, token, token);
                    }
                }
                catch (Exception error) when (!token.IsCancellationRequested)
                {
                    delay = TimeSpan.FromSeconds(30);
                    if (operation is not null)
                    {
                        var message = error.GetBaseException().Message;
                        RecordIssue(operation.Id, operation.Phase, message);
                        Report(operation.Id, message);
                    }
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

    internal async Task WorkUntilCanceled(Guid operation, Func<CancellationToken, CancellationToken, Task> work,
        CancellationToken serviceLifetime)
    {
        using var working = CancellationTokenSource.CreateLinkedTokenSource(serviceLifetime);
        var monitor = WatchAbort(operation, working);
        try { await work(working.Token, serviceLifetime); }
        catch (OperationCanceledException) when (working.IsCancellationRequested && !serviceLifetime.IsCancellationRequested) { }
        finally
        {
            working.Cancel();
            await monitor;
        }
    }

    async Task WatchAbort(Guid operation, CancellationTokenSource working)
    {
        try
        {
            while (!working.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), working.Token);
                if (CoordinatorUpdateState.Load(db) is { } current && current.Id == operation &&
                    current.Phase is not (CoordinatorUpdateState.Aborting or CoordinatorUpdateState.Aborted)) continue;
                working.Cancel();
            }
        }
        catch (OperationCanceledException) when (working.IsCancellationRequested) { }
    }

    async Task Work(CoordinatorUpdateOperation operation, CoordinatorConfiguration state, StorageControl storage,
        ComponentCache components, RouteTransport routing, CancellationToken token, CancellationToken preparationLifetime)
    {
        var plan = CoordinatorRolloutState.Load(db);
        if (plan?.Id != operation.Id)
        {
            await PrepareRelease(operation, state, storage, components, routing, token);
            return;
        }
        Task<CoordinatorRolloutObservation> Ask(CoordinatorRolloutMember member, string verb,
            bool administrator = false, bool restricted = false, long spaceUntil = 0) =>
            Observe(Command(operation, state, member.Node, verb, plan.Release, member.Target, member.Sha256,
                member.Grant, administrator, restricted, member.FailedAttempts + 1,
                packageBytes: verb is "prepare" or "prepare-space" ? member.PackageBytes : 0, spaceUntil: spaceUntil),
                state, storage, components, routing, token, preparationLifetime);
        if (operation.Phase == CoordinatorUpdateState.Aborting)
            await AbortPlan(plan, member => Ask(member, "cancel"), token);
        else if (plan.Phase == CoordinatorRolloutState.Preparing)
            await PrepareNodes(plan, member => Ask(member, "prepare"),
                (member, until) => Ask(member, "prepare-space", spaceUntil: until), token);
        else if (plan.Phase == CoordinatorRolloutState.Installing)
            await InstallNext(plan, state.Coordinator, Install, member => Ask(member, "check"), token);
        else if (plan.Phase == CoordinatorRolloutState.Completing)
            await Complete(plan, (member, verb, administrator, restricted) => Ask(member, verb, administrator, restricted), token);

        async Task<CoordinatorRolloutObservation> Install(CoordinatorRolloutMember member)
        {
            var result = await Ask(member, "install");
            return result.Phase == SpaceRequired ? await Ask(member, "install-space", spaceUntil: App.Now + 120_000) : result;
        }
    }

    async Task AbortPlan(CoordinatorRolloutPlan plan, Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> cancel,
        CancellationToken token)
    {
        var results = await Batch(plan.Members, async member => (member.Node, Reply: await cancel(member)), token);
        ObserveParticipants(plan.Id, results, "отмена подготовки");
        var waiting = results.Where(result => result.Reply is not { Phase: CoordinatorUpdateState.Aborted, Audit: false }).ToArray();
        if (waiting.Length != 0)
        {
            Report(plan.Id, "Ожидается снятие ограничений на узлах " + string.Join(", ", waiting.Select(result => result.Node).Take(12)) +
                FirstError(waiting.Select(result => result.Reply)));
            return;
        }
        if (CoordinatorRolloutState.FinishAbort(db, self, plan))
            Report(plan.Id, "Обновление отменено. Все участники подтвердили снятие ограничений.");
    }

    async Task PrepareNodes(CoordinatorRolloutPlan plan, Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> prepare,
        Func<CoordinatorRolloutMember, long, Task<CoordinatorRolloutObservation>> reclaim, CancellationToken token)
    {
        var waiting = plan.Members.Where(member => !member.AuditReady || !member.Staged).ToArray();
        var results = await Batch(waiting, async member => (member.Node, Reply: await prepare(member)), token);
        ObserveParticipants(plan.Id, results, "подготовка узлов");
        // Wait for signed replies before freeing anything. One node at a time preserves the
        // availability of peers that prove or accept durable copies during cluster audit.
        var index = ReclaimCandidate(results.Select(item => item.Reply).ToArray());
        if (index >= 0)
        {
            token.ThrowIfCancellationRequested();
            if (ReadSpaceGrant(db.Get(SpaceGrantKey)) is { } existing && existing.Operation == plan.Id && existing.Until > App.Now &&
                Array.FindIndex(results, result => result.Node == existing.Node && result.Reply.Phase == SpaceRequired) is var preferred &&
                preferred >= 0) index = preferred;
            var member = waiting[index];
            var preparedNodes = results.Where(result => result.Reply is { Phase: "prepared", Prepared: true, Audit: true })
                .Select(result => result.Node).ToHashSet(StringComparer.Ordinal);
            var until = ReservePreparationSpace(plan, member.Node, preparedNodes);
            if (until != 0)
            {
                Report(plan.Id, $"Координатор запросил освобождение места на узле {member.Node}.");
                var reply = await reclaim(member, until);
                ObserveParticipants(plan.Id, [(member.Node, reply)], "освобождение места");
                results[index] = (member.Node, reply);
            }
        }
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
            : results.FirstOrDefault(result => result.Reply.Phase == Reclaiming) is { Node: { } moving }
            ? $"Узел {moving} освобождает место для обновления."
            : "Ожидается подготовка узлов " + string.Join(", ", outstanding.Take(12)) + FirstError(results.Select(result => result.Reply)));
    }

    internal static int ReclaimCandidate(CoordinatorRolloutObservation[] observations) =>
        observations.All(reply => reply.Audit && reply.Phase is "prepared" or SpaceRequired)
            ? Array.FindIndex(observations, reply => reply.Phase == SpaceRequired) : -1;

    long ReservePreparationSpace(CoordinatorRolloutPlan plan, string node, HashSet<string> preparedNodes) =>
        db.WriteCoordinatorMetadata((read, write) =>
        {
            if (CoordinatorUpdateState.Load(db) is not { Phase: CoordinatorRolloutState.Preparing } operation || operation.Id != plan.Id ||
                CoordinatorRolloutState.Load(db)?.Version != plan.Version || !plan.Members.Any(member => member.Node == node && !member.Staged))
                return 0L;
            var now = App.Now;
            if (ReadSpaceGrant(read(SpaceGrantKey)) is { } grant && grant.Operation == plan.Id && grant.Until > now && grant.Node != node &&
                !preparedNodes.Contains(grant.Node) && !plan.Members.Any(member => member.Node == grant.Node && member.Staged))
                return 0L;
            var until = now + 120_000;
            write(SpaceGrantKey, new PreparationSpaceGrant(plan.Id, node, until));
            return until;
        });

    static PreparationSpaceGrant? ReadSpaceGrant(string? value) => value is null ? null :
        JsonSerializer.Deserialize<PreparationSpaceGrant>(value, App.Json);

    async Task InstallNext(CoordinatorRolloutPlan plan, string coordinator, Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> install,
        Func<CoordinatorRolloutMember, Task<CoordinatorRolloutObservation>> check, CancellationToken token)
    {
        var running = plan.Members.SingleOrDefault(member => member.Status == CoordinatorRolloutState.Running);
        if (running is null)
        {
            if (CoordinatorRolloutHandoffState.Pauses(db, plan.Id)) return;
            var members = plan.Members.Where(member => member.Status != CoordinatorRolloutState.Skipped).ToArray();
            var observations = await Batch(members, async member => (member.Node, Reply: await check(member)), token);
            ObserveParticipants(plan.Id, observations, "подтверждение перед установкой");
            if (observations.Any(observation => observation.Reply is not { Phase: "prepared", Audit: true, Prepared: true }))
            {
                Report(plan.Id, "Следующий перезапуск ждёт свежих подтверждений участников." + FirstError(observations.Select(item => item.Reply)));
                return;
            }
            var next = CoordinatorRolloutState.GrantNext(plan, coordinator);
            if (!CoordinatorRolloutState.Save(db, self, plan, next)) return;
            plan = next;
            running = plan.Members.Single(member => member.Status == CoordinatorRolloutState.Running);
        }
        var status = await install(running);
        ObserveParticipants(plan.Id, [(running.Node, status)], "установка");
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
        var confirmations = await Batch(plan.Members.Where(member => member.Node != self).ToArray(), async member =>
            (member.Node, Reply: await ask(member, "finish", conflicts.Length != 0, member.Status == CoordinatorRolloutState.Skipped)), token);
        ObserveParticipants(plan.Id, confirmations, "завершение");
        if (confirmations.Any(confirmation => confirmation.Reply.Phase != mode))
        {
            Report(plan.Id, "Ожидаются подтверждения завершения обновления." + FirstError(confirmations.Select(item => item.Reply)));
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
        bool administrator = false, bool restricted = false, int attemptNumber = 0, long packageBytes = 0, long spaceUntil = 0) =>
        new(Guid.NewGuid(), state.Cluster, operation.Revision, state.Coordinator, node, operation.Id, operation.Created, verb,
            release, target, digest, grant, administrator, restricted, attemptNumber,
            operation.Revision == state.Revision ? null : state.Revision, packageBytes, spaceUntil);

    async Task<CoordinatorRolloutObservation> Observe(CoordinatorRolloutCommand command, CoordinatorConfiguration state,
        StorageControl storage, ComponentCache components, RouteTransport routing, CancellationToken token,
        CancellationToken? preparationLifetime = null)
    {
        try
        {
            var member = state.Members.Single(item => item.Node == command.Node);
            return await Send(command, member, storage, components, routing, token, preparationLifetime ?? token);
        }
        catch (Exception error) when (!token.IsCancellationRequested)
        {
            return new("unconfirmed", null, Error: error.GetBaseException().Message);
        }
    }

    async Task PrepareRelease(CoordinatorUpdateOperation operation, CoordinatorConfiguration state, StorageControl storage,
        ComponentCache components, RouteTransport routing, CancellationToken token)
    {
        UpdateTempFiles.Clean(token);
        var revoked = CoordinatorRevocations.Load(db).Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
        if (state.Members.Any(member => revoked.Contains((member.Node, member.Fingerprint))))
        {
            if (CoordinatorUpdateState.WithdrawUnprepared(db, self, state.Revision, operation.Id))
                Report(operation.Id, "Заявка снята до подготовки узлов. В подписанном составе остались отозванные участники.");
            return;
        }
        var candidate = CoordinatorRolloutState.PinnedRelease(db, operation.Id) ?? await CoordinatorRelease.ResolveHead(token);
        token.ThrowIfCancellationRequested();
        var revision = CoordinatorRolloutState.PinRelease(db, self, operation.Revision, operation.Id, candidate);
        Report(operation.Id, $"Определение платформ участников для выпуска {revision}.");
        var found = await Batch(state.Members, async member =>
            (Member: member, Reply: await Observe(Command(operation, state, member.Node, "platform"), state, storage,
                components, routing, token)), token);
        token.ThrowIfCancellationRequested();
        var previousPackages = Artifacts(db) is { } previous && previous.Operation == operation.Id ? previous.Packages : [];
        var targets = found.Select(result => result.Reply.Target).OfType<string>().Where(CoordinatorRelease.IsTarget)
            .Distinct(StringComparer.Ordinal).ToArray();
        var packages = targets.Select(target => previousPackages.FirstOrDefault(package => package.Platform == target) ??
            new CoordinatorRolloutPackageProgress(target, "pending", null, null)).ToArray();
        StoreArtifacts(new(operation.Id, revision, packages, []));
        ObserveParticipants(operation.Id, found.Select(item => (item.Member.Node, item.Reply)).ToArray(), "определение платформ");
        var missing = found.Where(value => value.Reply is not { Phase: "available", Target: { } target } ||
            !CoordinatorRelease.IsTarget(target)).ToArray();
        if (missing.Length != 0)
        {
            Report(operation.Id, "Платформа не подтверждена у узлов " + string.Join(", ", missing.Select(value => value.Member.Node).Take(12)) +
                FirstError(missing.Select(value => value.Reply)));
            return;
        }
        if (!operation.PrepareOnly && found.All(item => item.Reply.Installed == revision))
        {
            if (CoordinatorUpdateState.FinishPreparation(db, self, operation, revision, upToDate: true))
                Report(operation.Id, $"Все узлы уже используют выпуск {revision}.");
            return;
        }

        var artifacts = new Dictionary<string, (string Digest, long Bytes)>(StringComparer.Ordinal);
        foreach (var target in targets)
        {
            Report(operation.Id, $"Подготовка комплекта {target} для {revision}.");
            try
            {
                using var transfer = components.CreateTransfer();
                var artifact = await CoordinatorRelease.Prepare(transfer, revision, target, token, (release, requested, ct) =>
                    BuildOnPeer(operation, state, found.Where(item => item.Member.Node != self && item.Reply.Target == requested)
                        .Select(item => item.Member), release, requested, storage, transfer, routing, ct),
                    (stage, error) =>
                    {
                        ReportPackage(operation.Id, new(target, stage, null, error));
                        if (error is not null) RecordIssue(operation.Id, $"{target} / {stage}", error);
                    });
                token.ThrowIfCancellationRequested();
                artifacts.Add(target, (artifact.Digest, new FileInfo(artifact.Path).Length));
                ReportPackage(operation.Id, new(target, "stored", artifact.Digest, null));
            }
            catch (Exception error) when (!token.IsCancellationRequested)
            {
                var message = error.GetBaseException().Message;
                ReportPackage(operation.Id, new(target, "error", null, message));
                RecordIssue(operation.Id, target, message);
                throw;
            }
        }
        if (operation.PrepareOnly)
        {
            if (CoordinatorUpdateState.FinishPreparation(db, self, operation, revision, upToDate: false))
                Report(operation.Id, $"Комплекты выпуска {revision} проверены и сохранены в PNT Storage.");
            return;
        }
        var members = found.Select(value =>
        {
            var target = value.Reply.Target!;
            var artifact = artifacts[target];
            return new CoordinatorRolloutMember(value.Member.Node, target, artifact.Digest, PackageBytes: artifact.Bytes);
        }).ToArray();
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
                    if (reply.Error is { Length: > 0 } error) RecordIssue(operation.Id, $"{target} / сборка на {member.Node}", error);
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

    void ReportPackage(Guid operation, CoordinatorRolloutPackageProgress next)
    {
        if (Artifacts(db) is not { } progress || progress.Operation != operation) return;
        if (next.Error is { } error) next = next with { Error = Limit(error) };
        StoreArtifacts(progress with { Packages = progress.Packages.Select(package => package.Platform == next.Platform ? next : package).ToArray() });
    }

    void ObserveParticipants(Guid operation, (string Node, CoordinatorRolloutObservation Reply)[] results, string stage)
    {
        var progress = Artifacts(db);
        var participants = progress?.Operation == operation ? progress.Participants.ToDictionary(item => item.Node, StringComparer.Ordinal) : null;
        foreach (var (node, reply) in results)
        {
            var error = reply.Error is { Length: > 0 } message ? Limit(message) : null;
            if (error is not null) RecordIssue(operation, $"{stage} / {node}", error);
            if (participants is null) continue;
            participants.TryGetValue(node, out var previous);
            participants[node] = new(node, reply.Target ?? previous?.Platform, reply.Installed ?? previous?.Installed, error);
        }
        if (participants is not null) StoreArtifacts(progress! with { Participants = participants.Values.ToArray() });
    }

    static string Limit(string detail) => detail.Length > 600 ? detail[..600] : detail;

    void StoreArtifacts(CoordinatorRolloutArtifactProgress progress)
    {
        var serialized = JsonSerializer.Serialize(progress, App.Json);
        if (serialized != db.Get(ArtifactsKey)) db.WriteCoordinatorRolloutNode(ArtifactsKey, serialized);
    }

    void RecordIssue(Guid operation, string stage, string message)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        message = Limit(message);
        bool Known(CoordinatorUpdateHistory history) => history.Errors.Any(error => error.Operation == operation &&
            error.Stage == stage && error.Message == message);
        if (Known(History(db))) return;
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var history = ReadHistory(read(HistoryKey));
            if (Known(history)) return false;
            write(HistoryKey, history with { Errors = [new(operation, App.Now, stage, message), .. history.Errors.Take(23)] });
            return true;
        });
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
