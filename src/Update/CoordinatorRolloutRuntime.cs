using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Vpn;

namespace Pnt.Update;

internal sealed record CoordinatorRolloutCommand(Guid Nonce, string Cluster, Guid Revision, string Coordinator, string Node,
    Guid Operation, long Generation, string Verb, string? Release = null, string? Target = null, string? Digest = null,
    Guid? Attempt = null, bool Administrator = false, bool Restricted = false, int AttemptNumber = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? AuthorityRevision = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] long PackageBytes = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] long SpaceUntil = 0)
{
    [JsonIgnore]
    internal Guid EffectiveAuthorityRevision => AuthorityRevision ?? Revision;
}

internal sealed record CoordinatorRolloutObservation(string Phase, string? Installed, string? Target = null, bool Audit = false,
    bool Prepared = false, string? Previous = null, string? Error = null, string? Digest = null);

internal sealed record SignedCoordinatorRolloutCommand(CoordinatorRolloutCommand Command, byte[] Certificate, byte[] Signature);

internal sealed record SignedCoordinatorRolloutObservation(CoordinatorRolloutCommand Command, CoordinatorRolloutObservation Observation,
    byte[] Certificate, byte[] Signature);

internal sealed record LocalCoordinatorRollout(Guid Operation, long Generation, Guid Revision,
    string Release, string Target, string Digest, string? Previous, string Mode, bool Restricted, bool Prepared);

internal sealed partial class CoordinatorRolloutRuntime(Store db, X509Certificate2 identity)
{
    internal const string Request = "coordinator-rollout";
    internal const string ResolveRequest = "local-coordinator-rollout-resolve";
    const string Result = "coordinator-rollout-result";
    internal const string AuditUpdate = "audit-update";
    internal const string AuditAdministrator = "audit-administrator";
    internal const string SpaceRequired = "space-required";
    internal const string Reclaiming = "reclaiming";
    internal const string UpdatingVpn = "PNT-сеть в режиме обновления. Дождитесь завершения и повторите попытку позже.";
    const string LocalKey = "coordinator:local-rollout";
    readonly string self = Certificate.Id(identity);
    LocalCoordinatorRollout? local = ReadLocal(db);
    readonly ConcurrentDictionary<Guid, PendingPreparation> preparations = new();
    readonly ConcurrentDictionary<(Guid Operation, string Target), Lazy<Task<string>>> builds = new();
    readonly object vpnGate = new();
    CancellationTokenSource vpn = NewVpnGate(ReadLocal(db)?.Restricted == true);
    Guid? cancelingPreparation;

    sealed class PendingPreparation : IDisposable
    {
        readonly CancellationTokenSource lifetime;
        readonly Lazy<Task> work;

        internal PendingPreparation(CoordinatorUpdateWorker worker, CoordinatorUpdatePackageSpec spec, long packageBytes,
            CoordinatorUpdateReclamation? reclaim, CancellationToken token)
        {
            lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
            var preparationToken = lifetime.Token;
            ReclaimsStorage = reclaim is not null;
            work = new(() => worker.Prepare(spec, packageBytes, reclaim, preparationToken));
        }

        internal bool ReclaimsStorage { get; }
        internal Task Work => work.Value;
        internal void Cancel()
        {
            lock (work) { if (!disposed) lifetime.Cancel(); }
        }

        bool disposed;
        public void Dispose()
        {
            lock (work)
            {
                if (disposed) return;
                disposed = true;
                lifetime.Dispose();
            }
        }
    }

    internal bool ReadOnly => Volatile.Read(ref local)?.Restricted == true;
    internal CancellationToken VpnToken { get { lock (vpnGate) return vpn.Token; } }
    internal static string? LocalMode(Store db) => ReadLocal(db)?.Mode switch
    {
        CoordinatorUpdateState.Aborted => CoordinatorState.Ready,
        var mode => mode
    };
    internal static bool LocalVpnRestricted(Store db) => ReadLocal(db)?.Restricted == true;
    internal static long LastLocalGeneration(Store db) => ReadLocal(db)?.Generation ?? 0;

    internal static bool IsPreparedForHandoff(Store db, CoordinatorRolloutPlan plan, string node) =>
        db.Self()?.Id == node && plan.Members.FirstOrDefault(member => member.Node == node) is { } member &&
        IsPreparedForHandoff(db, plan.Id, plan.Revision, plan.Release, member.Target, member.Sha256);

    internal static bool IsPreparedForHandoff(Store db, Guid operation, Guid revision, string release, string target, string digest) =>
        MatchesHandoffLease(ReadLocal(db), new CoordinatorUpdatePackageSpec(operation, revision, release, target, digest));

    internal static async Task VerifyHandoffFiles(Store db, ComponentCache components, CoordinatorUpdatePackageSpec spec,
        string status, Guid? grant, int failedAttempts, CancellationToken token)
    {
        var lease = ReadLocal(db);
        if (lease is not { Previous: { } previous } || !MatchesHandoffLease(lease, spec) || !UpdateRollout.Revision(previous))
            throw new IOException("Узел не подтвердил локальную подготовку и ограничения передаваемого плана обновления.");
        await new CoordinatorUpdateWorker(App.Dir, components)
            .VerifyHandoffFiles(spec, status, grant, failedAttempts, previous, token);
        if (ReadLocal(db) != lease)
            throw new IOException("Локальное состояние обновления изменилось во время проверки передачи.");
    }

    static bool MatchesHandoffLease(LocalCoordinatorRollout? lease, CoordinatorUpdatePackageSpec spec) =>
        lease is { Mode: AuditUpdate, Restricted: true, Prepared: true } && lease.Operation == spec.Operation &&
        lease.Revision == spec.Revision && lease.Release == spec.Release && lease.Target == spec.Target && lease.Digest == spec.Sha256;

    static CancellationTokenSource NewVpnGate(bool blocked)
    {
        var source = new CancellationTokenSource();
        if (blocked) source.Cancel();
        return source;
    }

    static LocalCoordinatorRollout? ReadLocal(Store db) =>
        db.Get(LocalKey) is { } json ? JsonSerializer.Deserialize<LocalCoordinatorRollout>(json, App.Json) : null;

    internal static byte[] CommandData(CoordinatorRolloutCommand command) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rollout-command-v1", Command = command }, App.Json);

    static byte[] ObservationData(CoordinatorRolloutCommand command, CoordinatorRolloutObservation observation) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rollout-observation-v1", Command = command, Observation = observation }, App.Json);

    internal static bool MatchesAuthority(SignedCoordinatorConfiguration proof, CoordinatorRolloutCommand command) =>
        proof.Configuration is { Mode: CoordinatorState.Ready } state && command.Cluster == state.Cluster &&
        command.Coordinator == state.Coordinator && command.EffectiveAuthorityRevision == state.Revision &&
        command.Revision != Guid.Empty && command.Operation != Guid.Empty && command.Nonce != Guid.Empty && command.Generation > 0 &&
        (command.EffectiveAuthorityRevision == command.Revision ||
            proof.Authority?.Rollout is { } marker && marker.Operation == command.Operation && marker.OperationRevision == command.Revision);

    internal static bool RequestsSpace(CoordinatorRolloutCommand command) => command.Verb is "prepare-space" or "install-space";

    internal static bool HasSpaceAuthorization(CoordinatorRolloutCommand command)
    {
        var now = App.Now;
        return RequestsSpace(command) && command.SpaceUntil > now && command.SpaceUntil <= now + 125_000;
    }

    internal static bool AcceptsUpdatePlacement(Store db, CoordinatorRolloutCommand command) =>
        HasSpaceAuthorization(command) && CoordinatorState.Load(db) is { } proof && MatchesAuthority(proof, command) &&
        ReadLocal(db) is { Mode: AuditUpdate, Restricted: true } lease && lease.Operation == command.Operation &&
        lease.Generation == command.Generation && lease.Revision == command.Revision && lease.Release == command.Release;

    internal async Task<Message> Receive(Message request, SignedCoordinatorConfiguration? authority,
        StorageControl? storage, ComponentCache components, CancellationToken token)
    {
        var committed = CoordinatorState.Load(db);
        if (committed is null || authority?.Configuration.Revision != committed.Configuration.Revision ||
            request.StoreData?.Deserialize<SignedCoordinatorRolloutCommand>(App.Json) is not { Command: { } command } proof ||
            request.Target != self || request.Id != command.Coordinator || command.Node != self || !MatchesAuthority(committed, command) ||
            committed.Configuration.Members.FirstOrDefault(member => member.Node == command.Coordinator) is not { } signer ||
            db.Resolve(signer.Node) is not { Removed: false } peer || peer.Cert != signer.Fingerprint ||
            !CoordinatorMigration.Verify(CommandData(command), signer.Node, signer.Fingerprint, proof.Certificate, proof.Signature))
            return new Message(Result, Id: self, Error: "Команда обновления не подписана действующим координатором.", RequestId: request.RequestId);

        var observation = await Execute(command, storage, components, token, token, proof);
        var response = new SignedCoordinatorRolloutObservation(command, observation, identity.RawData,
            CoordinatorMigration.Sign(ObservationData(command, observation), identity));
        return new Message(Result, Id: self, RequestId: request.RequestId, StoreData: JsonSerializer.SerializeToElement(response, App.Json));
    }

    internal async Task<CoordinatorRolloutObservation> Send(CoordinatorRolloutCommand command, CoordinatorMember member,
        StorageControl? storage, ComponentCache components, RouteTransport routing, CancellationToken token,
        CancellationToken preparationLifetime)
    {
        if (command.Coordinator != self || command.Node != member.Node || CoordinatorState.Load(db) is not { } authority ||
            !MatchesAuthority(authority, command) || !authority.Configuration.Members.Any(current =>
                current.Node == self && current.Fingerprint == Certificate.Fingerprint(identity)))
            throw new UnauthorizedAccessException("Действующие полномочия координатора не позволяют выдать эту команду обновления.");
        if (member.Node == self)
            return await Execute(command, storage, components, token, preparationLifetime,
                RequestsSpace(command) ? SignCommand(command) : null);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(25));
        using var peer = await routing.Connect(member.Node, cancellation: budget.Token);
        var proof = SignCommand(command);
        var task = await RouteTransport.SendTask(peer, new Message(Request, Id: self, Target: member.Node,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json)));
        var reply = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(10), budget.Token);
        if (reply.Type != Result || reply.Id != member.Node ||
            reply.StoreData?.Deserialize<SignedCoordinatorRolloutObservation>(App.Json) is not { Observation: { } observation } signed ||
            signed.Command != command || !CoordinatorMigration.Verify(ObservationData(command, observation), member.Node,
                member.Fingerprint, signed.Certificate, signed.Signature))
            throw new IOException("Узел не подтвердил состояние обновления.");
        return observation;
    }

    SignedCoordinatorRolloutCommand SignCommand(CoordinatorRolloutCommand command) =>
        new(command, identity.RawData, CoordinatorMigration.Sign(CommandData(command), identity));

    async Task<CoordinatorRolloutObservation> Execute(CoordinatorRolloutCommand command, StorageControl? storage,
        ComponentCache components, CancellationToken token, CancellationToken preparationLifetime, SignedCoordinatorRolloutCommand? proof)
    {
        try
        {
            if (CoordinatorState.Load(db) is not { } authority || !MatchesAuthority(authority, command))
                throw new UnauthorizedAccessException("Полномочия координатора обновления сменились.");
            var installed = ComponentRelease.Installed;
            var target = CoordinatorRelease.Target();
            if (command.Verb == "platform") return new("available", installed, target);
            if (!UpdateRollout.Revision(command.Release))
                throw new IOException("Команда не содержит точную ревизию выпуска PNT.");
            if (command.Verb == "build")
            {
                if (target != command.Target || ReadOnly || Volatile.Read(ref local)?.Generation >= command.Generation)
                    throw new IOException("Узел не может начать сборку для этой платформы или заявки.");
                var build = builds.GetOrAdd((command.Operation, target), _ =>
                    new Lazy<Task<string>>(() => BuildPackage(components, command.Release!, target, token))).Value;
                if (!build.IsCompleted) return new("building", installed, target);
                try { return new("built", installed, target, Digest: await build); }
                catch { builds.TryRemove((command.Operation, target), out _); throw; }
            }
            if (storage is null || target != command.Target || command.Digest is not { Length: 64 } hash ||
                !hash.All(char.IsAsciiHexDigitLower))
                throw new IOException("Комплект не соответствует платформе узла или PNT Storage недоступен.");

            var spec = new CoordinatorUpdatePackageSpec(command.Operation, command.Revision, command.Release!, target, hash);
            CoordinatorUpdateReclamation? reclaim = null;
            if (RequestsSpace(command))
            {
                if (!HasSpaceAuthorization(command) || proof is null)
                    throw new UnauthorizedAccessException("Разрешение координатора на освобождение места истекло.");
                reclaim = new(storage, proof);
            }
            var worker = new CoordinatorUpdateWorker(App.Dir, components);
            if (command.Verb is "prepare" or "prepare-space")
            {
                if (reclaim is not null && (Volatile.Read(ref local) is not { Mode: AuditUpdate, Restricted: true } previous || !Matches(previous, command)))
                    throw new UnauthorizedAccessException("Освобождение места доступно только для подтверждённой подготовки узла.");
                var state = EnterAudit(storage, command, installed);
                await VpnControl.WaitForRuntimeChanges(db, token);
                if (!storage.AuditReady(token)) return new("preparing", installed, target, Previous: state.Previous);
                if (!state.Prepared)
                {
                    PendingPreparation preparation;
                    lock (localGate)
                    {
                        if (cancelingPreparation == command.Operation || local is not { Mode: AuditUpdate } active || !Matches(active, command))
                            throw new IOException("Подготовка обновления PNT уже отменена.");
                        preparation = preparations.GetOrAdd(command.Operation, _ => new(worker, spec, command.PackageBytes,
                            reclaim, preparationLifetime));
                    }
                    var work = preparation.Work;
                    if (!work.IsCompleted) return new(preparation.ReclaimsStorage ? Reclaiming : "preparing", installed, target,
                        Audit: true, Previous: state.Previous);
                    try { await work; MarkPrepared(command); }
                    catch (CoordinatorUpdateSpaceException error)
                    { return new(SpaceRequired, installed, target, Audit: true, Previous: state.Previous, Error: error.Message); }
                    finally { ForgetPreparation(command.Operation, preparation); }
                }
                return new("prepared", installed, target, Audit: true, Prepared: true, Previous: state.Previous);
            }
            if (command.Verb == "cancel")
            {
                await CancelPreparation(storage, command, worker, spec, installed, token);
                return new(CoordinatorUpdateState.Aborted, installed, target);
            }
            if (command.Verb == "finish")
            {
                var state = FinishAudit(storage, command);
                return new(state.Mode, installed, target, Audit: state.Restricted, Prepared: state.Prepared, Previous: state.Previous);
            }
            var lease = Volatile.Read(ref local);
            if (command.Verb == "recovered" && lease is { Mode: AuditAdministrator, Restricted: true } &&
                Matches(lease, command) && installed == command.Release && storage.AuditReady(token))
                return new("recovered", installed, target, Audit: true, Prepared: lease.Prepared, Previous: lease.Previous);
            if (lease is not { Mode: AuditUpdate, Prepared: true, Restricted: true } || !Matches(lease, command) || !storage.AuditReady(token))
                throw new IOException("Узел не подтвердил локальную подготовку и режим аудита.");
            if (command.Verb == "check")
                return new("prepared", installed, target, Audit: true, Prepared: true, Previous: lease.Previous);
            if (command.Attempt is not { } attempt || attempt == Guid.Empty)
                throw new IOException("Команда установки не содержит разрешения координатора.");
            var status = command.Verb switch
            {
                "install" or "install-space" => await worker.Start(spec, attempt, command.AttemptNumber, reclaim, token),
                "inspect" => await worker.Inspect(spec, attempt, command.AttemptNumber, token),
                _ => throw new ArgumentException("Неизвестная команда обновления.")
            };
            return new(status.Phase, ComponentRelease.Installed, target, Audit: true, Prepared: true,
                Previous: lease.Previous, Error: status.Error);
        }
        catch (CoordinatorUpdateSpaceException error)
        { return new(SpaceRequired, ComponentRelease.Installed, Audit: true, Error: error.Message); }
        catch (Exception error) when (error is not OperationCanceledException || !token.IsCancellationRequested)
        {
            return new("waiting", ComponentRelease.Installed, Error: error.GetBaseException().Message);
        }
    }

    static async Task<string> BuildPackage(ComponentCache cache, string release, string target, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromMinutes(45));
        UpdateTempFiles.Clean(budget.Token);
        using var directory = UpdateTempFiles.RolloutBuildWorkspace();
        var package = Path.Combine(directory.FullName, target.StartsWith("win-", StringComparison.Ordinal) ? "kit.zip" : "kit.tar.gz");
        var artifact = await CoordinatorRelease.BuildLocal(release, target, package, budget.Token) ??
            throw new IOException("На узле нет среды сборки комплектов PNT для этой платформы.");
        var published = await cache.Publish(PackageKey(release, target), artifact.Path, budget.Token, artifact.Digest);
        return published.Sha256;
    }

    internal static string PackageKey(string revision, string target) => "pnt-release-" + revision + "-" + target +
        (target.StartsWith("linux-", StringComparison.Ordinal) ? "-offline" : "");

    static bool Matches(LocalCoordinatorRollout saved, CoordinatorRolloutCommand command) =>
        saved.Operation == command.Operation && saved.Generation == command.Generation && saved.Revision == command.Revision &&
        saved.Release == command.Release && saved.Target == command.Target && saved.Digest == command.Digest;

    LocalCoordinatorRollout EnterAudit(StorageControl storage, CoordinatorRolloutCommand command, string? installed)
    {
        var state = storage.ChangeAuditState(() => ChangeLocal(old =>
        {
            if (cancelingPreparation == command.Operation)
                throw new IOException("Подготовка обновления PNT отменяется.");
            if (old is not null && old.Generation >= command.Generation)
            {
                if (Matches(old, command) && old.Mode == AuditUpdate) return old;
                throw new IOException("Ревизия локального обновления уже завершена или сменилась.");
            }
            if (old?.Restricted == true) throw new IOException("На узле уже действует ограничение другого обновления.");
            return new LocalCoordinatorRollout(command.Operation, command.Generation, command.Revision, command.Release!,
                command.Target!, command.Digest!, installed, AuditUpdate, true, false);
        }));
        SyncVpnGate();
        return state;
    }

    void MarkPrepared(CoordinatorRolloutCommand command) => ChangeLocal(old =>
        old is { Mode: AuditUpdate } && Matches(old, command) ? old with { Prepared = true } :
        throw new IOException("Локальный план подготовки обновления изменился."));

    void ForgetPreparation(Guid operation, PendingPreparation preparation)
    {
        if (preparations.TryRemove(new KeyValuePair<Guid, PendingPreparation>(operation, preparation))) preparation.Dispose();
    }

    async Task CancelPreparation(StorageControl storage, CoordinatorRolloutCommand command, CoordinatorUpdateWorker worker,
        CoordinatorUpdatePackageSpec spec, string? installed, CancellationToken token)
    {
        PendingPreparation? preparation;
        lock (localGate)
        {
            if (cancelingPreparation is not null) throw new IOException("Подготовка обновления PNT уже отменяется.");
            CheckCancellationLease(local, command);
            cancelingPreparation = command.Operation;
            preparations.TryGetValue(command.Operation, out preparation);
        }
        try
        {
            if (preparation is not null)
            {
                preparation.Cancel();
                try { await preparation.Work; }
                catch (Exception) when (!token.IsCancellationRequested) { /* A failed or canceled fetch leaves nothing to install. */ }
                finally { ForgetPreparation(command.Operation, preparation); }
            }
            await worker.RemovePreparation(spec, token);
            storage.ChangeAuditState(() => ChangeLocal(old =>
            {
                CheckCancellationLease(old, command);
                return new LocalCoordinatorRollout(command.Operation, command.Generation, command.Revision, spec.Release, spec.Target,
                    spec.Sha256, old?.Operation == command.Operation ? old.Previous : installed, CoordinatorUpdateState.Aborted, false, false);
            }));
            SyncVpnGate();
        }
        finally { lock (localGate) cancelingPreparation = null; }
    }

    static void CheckCancellationLease(LocalCoordinatorRollout? old, CoordinatorRolloutCommand command)
    {
        if (old is null || old.Generation < command.Generation && !old.Restricted) return;
        if (Matches(old, command) && old.Mode is AuditUpdate or CoordinatorUpdateState.Aborted) return;
        throw new IOException("Команда отмены не соответствует локальному плану обновления PNT.");
    }

    LocalCoordinatorRollout FinishAudit(StorageControl storage, CoordinatorRolloutCommand command)
    {
        var mode = command.Administrator ? AuditAdministrator : CoordinatorState.Ready;
        var state = storage.ChangeAuditState(() => ChangeLocal(old =>
        {
            var recovering = old?.Mode == AuditAdministrator && mode == CoordinatorState.Ready && !command.Restricted;
            if (old is null || !Matches(old, command) || (command.Restricted && !command.Administrator) ||
                (old.Mode != AuditUpdate && !recovering && (old.Mode != mode || old.Restricted != command.Restricted)))
                throw new IOException("Команда завершения не совпадает с локальным планом обновления.");
            return old with { Mode = mode, Restricted = command.Restricted };
        }));
        SyncVpnGate();
        return state;
    }

    void SyncVpnGate()
    {
        lock (vpnGate)
        {
            if (ReadOnly && !vpn.IsCancellationRequested) vpn.Cancel();
            else if (!ReadOnly && vpn.IsCancellationRequested)
            {
                vpn.Dispose();
                vpn = new CancellationTokenSource();
            }
        }
    }

    readonly object localGate = new();
    LocalCoordinatorRollout ChangeLocal(Func<LocalCoordinatorRollout?, LocalCoordinatorRollout> change)
    {
        lock (localGate)
        {
            var prior = local;
            var next = change(prior);
            if (prior != next)
            {
                db.WriteCoordinatorRolloutNode(LocalKey, JsonSerializer.Serialize(next, App.Json));
                Volatile.Write(ref local, next);
            }
            return next;
        }
    }
}
