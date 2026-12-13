using System.Text.Json;
using System.Text.Json.Serialization;

namespace Pnt;

internal sealed record CoordinatorRolloutMember(string Node, string Target, string Sha256, bool AuditReady = false,
    bool Staged = false, int FailedAttempts = 0, Guid? Grant = null, string Status = CoordinatorRolloutState.Pending,
    string? Error = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] long PackageBytes = 0);

internal sealed record CoordinatorRolloutPlan(Guid Id, Guid Revision, string Release, long Version, string Phase,
    CoordinatorRolloutMember[] Members,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? AuthorityRevision = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PreviousCoordinator = null)
{
    [JsonIgnore]
    internal Guid EffectiveAuthorityRevision => AuthorityRevision ?? Revision;
}

internal static class CoordinatorRolloutState
{
    internal const string Key = "coordinator:rollout";
    internal const string ReleaseKey = "coordinator:rollout-release";
    internal const string Preparing = "preparing";
    internal const string Installing = "installing";
    internal const string Completing = "completing";
    internal const string Ready = "ready";
    internal const string AuditAdministrator = "audit-administrator";
    internal const string Pending = "pending";
    internal const string Running = "running";
    internal const string Updated = "updated";
    internal const string Skipped = "skipped";
    internal const int MaxAttempts = 3;
    const int ErrorLimit = 1024;
    sealed record PinnedTarget(Guid Operation, Guid Revision, string Release);

    internal static CoordinatorRolloutPlan? Load(Store db) => Read(db.Get(Key));

    internal static string? PinnedRelease(Store db, Guid operation) =>
        ReadTarget(db.Get(ReleaseKey)) is { } target && target.Operation == operation ? target.Release : null;

    internal static string SerializePinnedRelease(Guid operation, Guid revision, string release) =>
        JsonSerializer.Serialize(new PinnedTarget(operation, revision, release), App.Json);

    internal static bool BoundToAuthority(CoordinatorRolloutPlan plan, SignedCoordinatorConfiguration proof) =>
        proof.Configuration is { Mode: CoordinatorState.Ready } authority && plan.EffectiveAuthorityRevision == authority.Revision &&
        (plan.EffectiveAuthorityRevision == plan.Revision ||
            proof.Authority?.Rollout is { } marker && marker.Operation == plan.Id && marker.OperationRevision == plan.Revision);

    internal static bool CanHandoff(CoordinatorRolloutPlan plan) =>
        plan.Phase == Installing && plan.Members.Length != 0 &&
        plan.Members.All(member => member is { AuditReady: true, Staged: true } && member.Status is Pending or Updated or Skipped) &&
        plan.Members.Any(member => member.Status == Pending);

    internal static CoordinatorRolloutPlan RebindAuthority(CoordinatorRolloutPlan plan, Guid newAuthorityRevision, string previousCoordinator)
    {
        if (!CanHandoff(plan) || newAuthorityRevision == Guid.Empty || newAuthorityRevision == plan.EffectiveAuthorityRevision ||
            newAuthorityRevision == plan.Revision || !plan.Members.Any(member => member.Node == previousCoordinator))
            throw new InvalidOperationException("Действующий план PNT можно передать только между подтверждёнными перезапусками.");
        return plan with { AuthorityRevision = newAuthorityRevision, PreviousCoordinator = previousCoordinator,
            Version = checked(plan.Version + 1) };
    }

    internal static string PinRelease(Store db, string local, Guid revision, Guid operation, string? candidate)
    {
        string? release = null;
        db.ChangeCoordinatorRolloutRelease(old =>
        {
            Authority(db, local, revision);
            RequireRequest(db, operation, revision);
            if (ReadTarget(old) is { } pinned && pinned.Operation == operation)
            {
                if (pinned.Revision != revision) throw new InvalidOperationException("Ревизия заявки на обновление PNT изменилась.");
                release = pinned.Release;
                return null;
            }
            RequireAvailable(Load(db), operation);
            if (!UpdateRollout.Revision(candidate)) throw new ArgumentException("Укажите полный SHA выпуска PNT.");
            release = candidate!.ToLowerInvariant();
            return SerializePinnedRelease(operation, revision, release);
        });
        return release!;
    }

    internal static CoordinatorRolloutPlan Begin(Store db, string local, Guid revision, Guid id, string release,
        CoordinatorRolloutMember[] members) => db.WriteCoordinatorMetadata((read, write) =>
        {
            var configuration = Authority(db, local, revision).Configuration;
            if (RequireRequest(db, id, revision).PrepareOnly)
                throw new InvalidOperationException("Подготовка комплектов не разрешает запуск установки PNT.");
            RequireRelease(db, id, revision, release);
            var current = Read(read(Key));
            RequireAvailable(current, id);
            var ordered = FreezeRoster(configuration, db.Nodes(), CoordinatorRevocations.Load(db), members);
            if (current?.Id == id)
            {
                if (current.Revision != revision || current.Release != release || !SameRoster(current.Members, ordered))
                    throw new InvalidOperationException("Для этой заявки PNT уже сохранён другой план обновления.");
                return current;
            }
            var result = new CoordinatorRolloutPlan(id, revision, release, 1, Preparing, ordered);
            write(Key, result);
            CoordinatorRolloutRuntime.RecordPreparation(read, write, id, release);
            return result;
        });

    internal static bool Save(Store db, string local, CoordinatorRolloutPlan expected, CoordinatorRolloutPlan next)
    {
        if (Same(expected, next)) return false;
        return db.WriteCoordinatorMetadata((read, write) =>
        {
            var authority = Authority(db, local, expected.EffectiveAuthorityRevision);
            if (!BoundToAuthority(expected, authority))
                throw new UnauthorizedAccessException("Действующие полномочия не относятся к этому плану обновления PNT.");
            if (Read(read(Key)) is not { } current || !Same(current, expected)) return false;
            if (RequireRequest(db, expected.Id, expected.Revision, allowAborting: true).Phase == CoordinatorUpdateState.Aborting)
                return false;
            if (!ValidTransition(current, next, authority.Configuration.Coordinator))
                throw new InvalidOperationException("Некорректное изменение плана обновления PNT.");
            if (current.Phase == Installing && current.Members.All(member => member.Status != Running) &&
                next.Members.Any(member => member.Status == Running) && CoordinatorRolloutHandoffState.Pauses(db, current.Id))
                return false;
            write(Key, next);
            if (next.Phase == Ready && current.Phase == Completing)
                CoordinatorRolloutRuntime.RecordSuccessfulUpdate(read, write, next.Id, next.Release);
            return true;
        });
    }

    internal static bool FinishAbort(Store db, string local, CoordinatorRolloutPlan expected) => db.WriteCoordinatorMetadata((read, write) =>
    {
        var authority = Authority(db, local, expected.EffectiveAuthorityRevision);
        if (!BoundToAuthority(expected, authority)) throw new UnauthorizedAccessException("Полномочия координатора обновления изменились.");
        if (Read(read(Key)) is not { } current || !Same(current, expected) ||
            RequireRequest(db, expected.Id, expected.Revision, allowAborting: true).Phase != CoordinatorUpdateState.Aborting)
            return false;
        write(Key, current with
        {
            Phase = CoordinatorUpdateState.Aborted,
            Version = checked(current.Version + 1),
            Members = current.Members.Select(member => member with { AuditReady = false, Staged = false }).ToArray()
        });
        return true;
    });

    internal static CoordinatorRolloutPlan MarkPrepared(CoordinatorRolloutPlan plan, string node, bool auditReady, bool staged)
    {
        if (plan.Phase != Preparing) return plan;
        var index = Array.FindIndex(plan.Members, member => member.Node == node);
        if (index < 0) return plan;
        var before = plan.Members[index];
        var audited = before.AuditReady || auditReady;
        var prepared = before.Staged || staged && audited;
        var after = before with { AuditReady = audited, Staged = prepared };
        if (before == after) return plan;
        return ChangeMember(plan, index, after, members => members.All(member => member.AuditReady && member.Staged)
            ? Installing : Preparing);
    }

    internal static CoordinatorRolloutPlan GrantNext(CoordinatorRolloutPlan plan, string? coordinator = null) =>
        GrantNext(plan, Guid.NewGuid(), coordinator);

    internal static CoordinatorRolloutPlan RecordSuccess(CoordinatorRolloutPlan plan, string node, Guid grant)
    {
        var index = ActiveGrant(plan, node, grant);
        return index < 0 ? plan : StoreTerminal(plan, index, plan.Members[index] with { Status = Updated, Error = null });
    }

    internal static CoordinatorRolloutPlan RecordFailure(CoordinatorRolloutPlan plan, string node, Guid grant, string reason)
    {
        var index = ActiveGrant(plan, node, grant);
        if (index < 0) return plan;
        var previous = plan.Members[index];
        var attempts = previous.FailedAttempts + 1;
        var message = string.IsNullOrWhiteSpace(reason) ? "Узел подтвердил отказ установки." : reason.Trim();
        if (message.Length > ErrorLimit) message = message[..ErrorLimit].TrimEnd();
        var failed = previous with { FailedAttempts = attempts, Error = message };
        return attempts >= MaxAttempts
            ? StoreTerminal(plan, index, failed with { Status = Skipped })
            : ChangeMember(plan, index, failed with { Status = Pending, Grant = null }, _ => Installing);
    }

    internal static CoordinatorRolloutPlan Complete(CoordinatorRolloutPlan plan) =>
        plan.Phase == Completing && plan.Members.All(Terminal)
            ? plan with { Version = plan.Version + 1, Phase = plan.Members.Any(member => member.Status == Skipped) ? AuditAdministrator : Ready }
            : plan;

    internal static CoordinatorRolloutPlan ResolveSkip(CoordinatorRolloutPlan plan, string node)
    {
        if (plan.Phase != AuditAdministrator) return plan;
        var index = Array.FindIndex(plan.Members, member => member.Node == node && member.Status == Skipped);
        return index < 0 ? plan : ChangeMember(plan, index, plan.Members[index] with { Status = Updated, Error = null },
            members => members.Any(member => member.Status == Skipped) ? AuditAdministrator : Completing);
    }

    static CoordinatorRolloutPlan GrantNext(CoordinatorRolloutPlan plan, Guid grant, string? coordinator)
    {
        if (plan.Phase != Installing || plan.Members.Any(member => member.Status == Running) ||
            plan.AuthorityRevision is not null && coordinator is null ||
            grant == Guid.Empty || plan.Members.Any(member => member.Grant == grant)) return plan;
        int Index(string? node) => Array.FindIndex(plan.Members, member => member.Status == Pending && member.Node == node);
        var index = plan.PreviousCoordinator is { } previous && previous != coordinator ? Index(previous) : -1;
        if (index < 0) index = Array.FindIndex(plan.Members, member => member.Status == Pending && member.Node != coordinator);
        if (index < 0) index = Index(coordinator);
        return index < 0 ? plan : ChangeMember(plan, index, plan.Members[index] with { Status = Running, Grant = grant }, _ => Installing);
    }

    static int ActiveGrant(CoordinatorRolloutPlan plan, string node, Guid grant) => plan.Phase == Installing
        ? Array.FindIndex(plan.Members, member => member.Node == node && member.Status == Running && member.Grant == grant)
        : -1;

    static bool Terminal(CoordinatorRolloutMember member) => member.Status is Updated or Skipped;

    static CoordinatorRolloutPlan StoreTerminal(CoordinatorRolloutPlan plan, int index, CoordinatorRolloutMember member) =>
        ChangeMember(plan, index, member, members => members.All(Terminal) ? Completing : Installing);

    static CoordinatorRolloutPlan ChangeMember(CoordinatorRolloutPlan plan, int index, CoordinatorRolloutMember after,
        Func<CoordinatorRolloutMember[], string> phase)
    {
        var members = plan.Members.ToArray();
        members[index] = after;
        return plan with { Members = members, Phase = phase(members), Version = plan.Version + 1 };
    }

    static bool ValidTransition(CoordinatorRolloutPlan before, CoordinatorRolloutPlan after, string coordinator)
    {
        if (before.Id != after.Id || before.Revision != after.Revision || before.Release != after.Release ||
            before.Version + 1 != after.Version || !SameRoster(before.Members, after.Members)) return false;
        var changes = after.Members.Where((member, index) => member != before.Members[index]).Take(2).ToArray();
        if (changes.Length == 0) return Same(Complete(before), after);
        if (changes.Length != 1) return false;
        var changed = changes[0];
        if (before.Phase == Preparing)
            return Same(MarkPrepared(before, changed.Node, changed.AuditReady, changed.Staged), after);
        if (before.Phase == AuditAdministrator)
            return Same(ResolveSkip(before, changed.Node), after);
        var prior = before.Members.First(member => member.Node == changed.Node);
        if (prior.Status == Pending && changed.Status == Running && changed.Grant is { } grant)
            return Same(GrantNext(before, grant, coordinator), after);
        if (prior.Status != Running || prior.Grant is not { } active) return false;
        return changed.Status == Updated
            ? Same(RecordSuccess(before, changed.Node, active), after)
            : Same(RecordFailure(before, changed.Node, active, changed.Error ?? ""), after);
    }

    static bool Same(CoordinatorRolloutPlan left, CoordinatorRolloutPlan right) =>
        left with { Members = right.Members } == right && left.Members.SequenceEqual(right.Members);

    static bool SameRoster(CoordinatorRolloutMember[] left, CoordinatorRolloutMember[] right) =>
        left.Length == right.Length && left.Zip(right).All(pair => pair.First.Node == pair.Second.Node &&
            pair.First.Target == pair.Second.Target && pair.First.Sha256 == pair.Second.Sha256 &&
            pair.First.PackageBytes == pair.Second.PackageBytes);

    static SignedCoordinatorConfiguration Authority(Store db, string local, Guid revision)
    {
        var proof = CoordinatorState.Load(db);
        if (proof?.Configuration is not { Mode: CoordinatorState.Ready } state ||
            state.Revision != revision || state.Cluster != db.Get("cluster") || !CoordinatorState.WasActivated(db))
            throw new InvalidOperationException("Координатор PNT ещё не готов или ревизия его конфигурации изменилась.");
        if (state.Coordinator != local || db.Get("left") == "1" || db.Self() is not { Removed: false } self ||
            self.Id != local || !state.Members.Any(member => member.Node == local && member.Fingerprint == self.Cert))
            throw new UnauthorizedAccessException("План обновления изменяет только действующий координатор PNT.");
        return proof;
    }

    static CoordinatorUpdateOperation RequireRequest(Store db, Guid id, Guid revision, bool allowAborting = false)
    {
        if (id == Guid.Empty || CoordinatorUpdateState.Load(db) is not { } request || request.Id != id || request.Revision != revision ||
            request.Phase is CoordinatorUpdateState.Aborted or CoordinatorUpdateState.Prepared or CoordinatorUpdateState.UpToDate ||
            request.Phase == CoordinatorUpdateState.Aborting && !allowAborting)
            throw new InvalidOperationException("Заявка на обновление PNT не найдена или устарела.");
        return request;
    }

    static void RequireRelease(Store db, Guid operation, Guid revision, string release)
    {
        if (ReadTarget(db.Get(ReleaseKey)) is not { } target || target.Operation != operation ||
            target.Revision != revision || target.Release != release)
            throw new InvalidOperationException("Ревизия выпуска не закреплена за этой заявкой PNT.");
    }

    static void RequireAvailable(CoordinatorRolloutPlan? current, Guid operation)
    {
        if (current is not null && current.Id != operation && current.Phase is not (Ready or CoordinatorUpdateState.Aborted))
            throw new InvalidOperationException("Предыдущее обновление PNT ещё не завершено.");
    }

    static CoordinatorRolloutMember[] FreezeRoster(CoordinatorConfiguration configuration, List<Node> nodes,
        SignedCoordinatorRevocation[] revocations, CoordinatorRolloutMember[] members)
    {
        if (members.Length != configuration.Members.Length)
            throw new ArgumentException("План обновления должен включать всех участников PNT.");
        var targets = new Dictionary<string, CoordinatorRolloutMember>(StringComparer.Ordinal);
        var packages = new Dictionary<string, (string Sha256, long Bytes)>(StringComparer.Ordinal);
        foreach (var member in members)
        {
            if (member is null || member.Node is not { Length: 16 } || !member.Node.All(char.IsAsciiHexDigitLower) ||
                member.Target is null || member.Sha256 is not { Length: 64 } || !member.Sha256.All(char.IsAsciiHexDigit) ||
                member.PackageBytes is < 0 or > ComponentCache.MaxSize)
                throw new ArgumentException("Некорректные сведения о комплекте обновления PNT.");
            var sha256 = member.Sha256.ToLowerInvariant();
            var artifact = (sha256, member.PackageBytes);
            if (!targets.TryAdd(member.Node, new(member.Node, member.Target, sha256, PackageBytes: member.PackageBytes)) ||
                !packages.TryAdd(member.Target, artifact) && packages[member.Target] != artifact)
                throw new ArgumentException("В плане PNT повторяется узел или не совпадают комплекты одной платформы.");
        }
        var revoked = revocations.Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
        var active = nodes.Where(node => !node.Removed && !revoked.Contains((node.Id, node.Cert))).ToDictionary(node => node.Id, StringComparer.Ordinal);
        if (active.Count != configuration.Members.Length || configuration.Members.Any(member =>
            !active.TryGetValue(member.Node, out var node) || node.Cert != member.Fingerprint ||
            !targets.TryGetValue(member.Node, out var target) || !MatchesPlatform(node.Platform, target.Target)))
            throw new InvalidOperationException("Участники или платформы не совпадают с подтверждённой конфигурацией PNT.");

        // The coordinator stays available until the other hosts have finished, even if it is their parent.
        return configuration.Members.OrderBy(member => member.Node == configuration.Coordinator)
            .ThenByDescending(member => member.Priority).Select(member => targets[member.Node]).ToArray();
    }

    static bool MatchesPlatform(string platform, string target) => platform switch
    {
        "linux" => ReleaseKit.LinuxTargets.Contains(target),
        "windows" => target is "win-x64" or "win-arm64",
        _ => false
    };

    static CoordinatorRolloutPlan? Read(string? value) =>
        value is null ? null : JsonSerializer.Deserialize<CoordinatorRolloutPlan>(value, App.Json) ??
            throw new InvalidDataException("Сохранённый план обновления PNT повреждён.");

    static PinnedTarget? ReadTarget(string? value) =>
        value is null ? null : JsonSerializer.Deserialize<PinnedTarget>(value, App.Json) ??
            throw new InvalidDataException("Сохранённая ревизия выпуска PNT повреждена.");
}

sealed partial class Store
{
    internal bool ChangeCoordinatorRollout(Func<string?, string?> change) => ChangeMeta(CoordinatorRolloutState.Key, change);
    internal bool ChangeCoordinatorRolloutRelease(Func<string?, string?> change) => ChangeMeta(CoordinatorRolloutState.ReleaseKey, change);
}
