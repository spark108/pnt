using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Pnt;

internal sealed record CoordinatorMember(string Node, string Fingerprint, int Priority, string? Parent,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? RelayEnabled = null);
internal sealed record CoordinatorRetiredLegacyWave(string Id, string Commit);
internal sealed record CoordinatorConfiguration(int Protocol, string Cluster, string Coordinator, string Release,
    Guid Revision, Guid? Previous, long Sequence, string Mode, CoordinatorMember[] Members,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AdministratorKey = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? SettingsHash = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRetiredLegacyWave? RetiredLegacyWave = null);
internal sealed record SignedCoordinatorConfiguration(CoordinatorConfiguration Configuration, byte[] Certificate, byte[] Signature,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorAuthorityProof? Authority = null);

internal static partial class CoordinatorState
{
    internal const string Audit = "audit";
    internal const string Ready = "ready";
    internal const int InitialPriority = 1000;
    internal const string Key = "coordinator:state";
    const int Protocol = 1;
    const int PreferredStep = 10;

    sealed record LocalState(SignedCoordinatorConfiguration State, bool Activated);
    sealed record VerifiedState(LocalState Local, CoordinatorConfiguration[] History)
    {
        internal readonly Lazy<string> SignedContent = new(() => JsonSerializer.Serialize(Local.State, App.Json));
    }
    static readonly CoordinatorVerifiedMetadata<VerifiedState> verified = new(static (_, value) => VerifyStored(value));

    internal static SignedCoordinatorConfiguration? Load(Store db) => Read(db.Get(Key), db)?.State;

    internal static CoordinatorConfiguration? LoadConfiguration(Store db, bool requireActivated = false)
    {
        var local = verified.Read(db, db.Get(Key))?.Local;
        if (local is null || requireActivated && !local.Activated) return null;
        return CopyConfiguration(local.State.Configuration);
    }

    internal static bool IsConfigured(Store db) => verified.Read(db, db.Get(Key)) is not null;

    internal static bool WasActivated(Store db) => verified.Read(db, db.Get(Key))?.Local.Activated == true;

    static CoordinatorConfiguration CopyConfiguration(CoordinatorConfiguration value) => value with { Members = [.. value.Members] };

    internal static bool Activate(Store db)
    {
        var activated = false;
        db.ChangeCoordinatorMetadata(old =>
        {
            if (Read(old, db) is not { } local) return null;
            activated = true;
            if (local.Activated) return null;
            RequireLocalMember(db, local.State.Configuration);
            RequireNoLegacyWave(db, local.State.Configuration.RetiredLegacyWave);
            return Serialize(local with { Activated = true });
        });
        return activated;
    }

    internal static bool RollbackUnstarted(Store db, string release) =>
        db.ChangeCoordinatorMetadata(old => Read(old, db) is { Activated: false } local &&
            string.Equals(local.State.Configuration.Release, release, StringComparison.OrdinalIgnoreCase) ? "null" : null);

    internal static SignedCoordinatorConfiguration Bootstrap(Store db, X509Certificate2 identity, string release,
        string? retireWave = null)
    {
        if (!UpdateRollout.Revision(release)) throw new ArgumentException("Укажите полный SHA Git холодного обновления PNT.");
        release = release.ToLowerInvariant();
        if (retireWave is not null && (!UpdateRollout.Revision(retireWave) || string.Equals(retireWave, release, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("Укажите полный SHA Git прежней волны PNT, отличный от ревизии холодного перехода.");
        retireWave = retireWave?.ToLowerInvariant();
        var coordinator = Certificate.Id(identity);
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            var (cluster, self, members) = LocalMembership(db);
            if (self.Id != coordinator || self.Cert != Certificate.Fingerprint(identity))
                throw new UnauthorizedAccessException("Идентичность первого координатора не совпадает с локальным узлом.");
            if (Read(old, db) is { } local)
            {
                var saved = local.State.Configuration;
                if (saved.Cluster != cluster || saved.Coordinator != coordinator || saved.Release != release || saved.Mode != Audit ||
                    saved.RetiredLegacyWave?.Commit != retireWave)
                    throw new InvalidOperationException("На узле уже сохранена другая конфигурация координатора PNT.");
                RequireNoLegacyWave(db, saved.RetiredLegacyWave);
                result = local.State;
                return null;
            }
            var pending = PendingLegacyWave(db);
            CoordinatorRetiredLegacyWave? retired = null;
            if (retireWave is null) RequireNoLegacyWave(pending, null);
            else if (pending is not null && string.Equals(pending.Commit, retireWave, StringComparison.OrdinalIgnoreCase))
                retired = new(pending.Id.ToLowerInvariant(), retireWave);
            else throw new InvalidOperationException("Указанный SHA не совпадает с незавершённой волной PNT на этом узле.");
            var parents = NodePlacement.Parents(members, db.NodePlacements());
            if (parents.ContainsKey(coordinator))
                throw new InvalidOperationException("Для холодного обновления выберите узел без родителя в кластере PNT.");
            if (members.Length > InitialPriority)
                throw new InvalidOperationException("Начальный приоритет 1000 меньше числа узлов кластера PNT.");
            var ranked = Rank(coordinator, members, parents);
            var configuration = new CoordinatorConfiguration(Protocol, cluster, coordinator, release,
                Guid.NewGuid(), null, 1, Audit, ranked, RetiredLegacyWave: retired);
            result = Sign(configuration, identity);
            return Serialize(new LocalState(result, false));
        });
        return result!;
    }

    internal static SignedCoordinatorConfiguration Import(Store db, SignedCoordinatorConfiguration incoming, string expectedCoordinator)
    {
        if (!Verify(incoming) || incoming.Configuration is not { Sequence: 1, Mode: Audit } configuration ||
            configuration.Coordinator != expectedCoordinator)
            throw new UnauthorizedAccessException("Подпись или назначение первого координатора PNT не подтверждены.");
        db.ChangeCoordinatorMetadata(old =>
        {
            RequireLocalMember(db, configuration);
            RequireNoLegacyWave(db, configuration.RetiredLegacyWave);
            if (Read(old, db) is { } local)
            {
                if (!SameConfiguration(local.State.Configuration, configuration))
                    throw new InvalidOperationException("На узле уже сохранена другая конфигурация координатора PNT.");
                return null;
            }
            return Serialize(new LocalState(incoming, false));
        });
        return incoming;
    }

    // Gossip can advance an explicitly pinned authority. It cannot appoint the first coordinator.
    internal static bool Accept(Store db, SignedCoordinatorConfiguration incoming)
    {
        if (!Verify(incoming, out var history) || incoming.Configuration.Mode != Ready) return false;
        return db.ChangeCoordinatorMembership(tx =>
        {
            if (verified.Read(db, tx.State)?.Local is not { Activated: true } local || !ExtendsPinnedAuthority(local.State.Configuration, history) ||
                HasRevokedAuthority(db, local.State.Configuration, history, incoming.Authority) ||
                HasUnappliedRemovals(db, local.State.Configuration, history, incoming.Authority))
                return false;
            if (incoming.Authority is { Rollout: not null } or { Recovery: not null } && db.Get("self") == incoming.Configuration.Coordinator)
                return false;
            var baseline = local.State.Configuration;
            var admitted = NewAdmissions(baseline, history, incoming.Authority);
            var nodes = tx.Nodes().ToDictionary(node => node.Id, StringComparer.Ordinal);
            if (!AddAdmissionNodes(nodes, admitted) || (baseline.Mode == Audit && !MatchesLocal(db, baseline, true))) return false;
            var departed = new List<Node>();
            foreach (var departure in Departures(incoming))
                if (nodes.TryGetValue(departure.Report.Node, out var former) && !former.Removed)
                    nodes[former.Id] = RetireDepartingNode(former, departure.Report.Completed);
            foreach (var departure in Departures(incoming))
                if (nodes.TryGetValue(departure.Report.Node, out var former))
                    departed.Add(former);
            var ownDeparture = departed.Any(node => node.Id == tx.Self);
            if (ownDeparture ? !MatchesAfterOwnDeparture(db, incoming.Configuration, nodes) :
                !MatchesLocal(db, incoming.Configuration, false, [.. nodes.Values])) return false;
            foreach (var admission in admitted) tx.PutNode(admission.Node);
            foreach (var departure in departed) tx.PutNode(departure);
            if (ownDeparture) tx.RecordOwnDeparture();
            if (incoming.Configuration.SettingsHash != baseline.SettingsHash)
                tx.ApplyClusterSettings(CoordinatorClusterSettings.Materialize(incoming));
            tx.SetState(Serialize(local with { State = incoming }));
            return true;
        });
    }

    internal static SignedCoordinatorConfiguration Complete(Store db, X509Certificate2 identity, Guid expectedRevision)
    {
        SignedCoordinatorConfiguration? result = null;
        var signer = Certificate.Id(identity);
        db.ChangeCoordinatorMetadata(old =>
        {
            if (Read(old, db) is not { Activated: true } local)
                throw new InvalidOperationException("Холодное обновление PNT ещё не запущено.");
            var current = local.State.Configuration;
            var (_, self, _) = RequireLocalMember(db, current);
            if (signer != current.Coordinator || signer != self.Id || self.Cert != Certificate.Fingerprint(identity))
                throw new UnauthorizedAccessException("Завершить холодное обновление может только действующий координатор PNT.");
            if (current is { Mode: Ready, Sequence: 2 } && current.Previous == expectedRevision)
            {
                result = local.State;
                return null;
            }
            if (current is not { Mode: Audit } || current.Revision != expectedRevision)
                throw new InvalidOperationException("Ревизия холодного обновления PNT изменилась.");
            var ready = current with {
                Mode = Ready, Revision = Guid.NewGuid(), Previous = current.Revision, Sequence = current.Sequence + 1
            };
            result = Sign(ready, identity);
            return Serialize(local with { State = result });
        });
        return result!;
    }

    static CoordinatorMember[] Rank(string coordinator, Node[] members, IReadOnlyDictionary<string, string> parents)
    {
        var byId = members.ToDictionary(node => node.Id, StringComparer.Ordinal);
        var ordered = new List<string> { coordinator };
        var placed = new HashSet<string>(StringComparer.Ordinal) { coordinator };
        var ancestors = new Stack<string>();
        foreach (var member in byId.Keys.Order(StringComparer.Ordinal))
        {
            for (string? id = member; id is not null && placed.Add(id); id = parents.GetValueOrDefault(id))
                ancestors.Push(id);
            while (ancestors.TryPop(out var next)) ordered.Add(next);
        }
        var step = members.Length == 1 ? PreferredStep : Math.Min(PreferredStep, (InitialPriority - 1) / (members.Length - 1));
        return ordered.Select((id, index) => new CoordinatorMember(id, byId[id].Cert,
            InitialPriority - index * step, parents.GetValueOrDefault(id))).ToArray();
    }

    static (string Cluster, Node Self, Node[] Members) LocalMembership(Store db, Node[]? projected = null)
    {
        var cluster = db.Get("cluster");
        var self = db.Self();
        var members = (projected is null ? db.Nodes() : (IEnumerable<Node>)projected).Where(node => !node.Removed).ToArray();
        if (!Hex(cluster, 32) || self is not { Removed: false } || db.Get("left") == "1" ||
            !members.Any(member => member.Id == self.Id && member.Cert == self.Cert))
            throw new InvalidOperationException("Для холодного обновления узел должен состоять в активном кластере PNT.");
        return (cluster!, self, members);
    }

    static UpdateNotice? PendingLegacyWave(Store db) =>
        db.Update() is { Wave: not null } notice &&
        UpdateRollout.Pending(notice, db.Nodes().ToDictionary(node => node.Id, StringComparer.Ordinal)) ? notice : null;

    static void RequireNoLegacyWave(Store db, CoordinatorRetiredLegacyWave? retired) =>
        RequireNoLegacyWave(PendingLegacyWave(db), retired);

    static void RequireNoLegacyWave(UpdateNotice? pending, CoordinatorRetiredLegacyWave? retired)
    {
        if (pending is null) return;
        if (retired is null)
            throw new InvalidOperationException($"Холодное обновление недоступно, пока не завершена волна PNT {pending.Commit} ({pending.Id}).");
        if (!string.Equals(pending.Id, retired.Id, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(pending.Commit, retired.Commit, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Незавершённая волна PNT {pending.Commit} ({pending.Id}) не совпадает с подписанным решением координатора.");
    }

    static (string Cluster, Node Self, Node[] Members) RequireLocalMember(Store db, CoordinatorConfiguration configuration)
    {
        var membership = LocalMembership(db);
        if (!MatchesMembers(db, configuration, membership) ||
            configuration.Mode == Audit && !MatchesPlacements(configuration, membership.Members, db.NodePlacements()))
            throw new InvalidOperationException("Состав, идентичности или размещение узлов не совпадают с подписанной таблицей PNT.");
        return membership;
    }

    static bool MatchesLocal(Store db, CoordinatorConfiguration configuration, bool checkPlacements, Node[]? projected = null)
    {
        try
        {
            var membership = LocalMembership(db, projected);
            return MatchesMembers(db, configuration, membership) &&
                (!checkPlacements || MatchesPlacements(configuration, membership.Members, db.NodePlacements()));
        }
        catch (InvalidOperationException) { return false; }
    }

    static bool MatchesMembers(Store db, CoordinatorConfiguration configuration, (string Cluster, Node Self, Node[] Members) membership)
    {
        if (configuration.Cluster != membership.Cluster ||
            !configuration.Members.Any(member => member.Node == membership.Self.Id && member.Fingerprint == membership.Self.Cert))
            return false;
        var localMembers = membership.Members.ToDictionary(node => node.Id, StringComparer.Ordinal);
        if (!configuration.Members.All(member => localMembers.Remove(member.Node, out var local) && local.Cert == member.Fingerprint)) return false;
        if (localMembers.Count == 0) return true;
        if (configuration.Mode != Ready) return false;
        var revoked = RevokedIdentities(db);
        return localMembers.Values.All(member => revoked.Contains((member.Id, member.Cert)));
    }

    static bool MatchesPlacements(CoordinatorConfiguration configuration, Node[] members, NodePlacement[] placements)
    {
        var parents = NodePlacement.Parents(members, placements);
        return configuration.Members.All(member => member.Parent == parents.GetValueOrDefault(member.Node));
    }

    static bool IsCompletion(CoordinatorConfiguration current, CoordinatorConfiguration incoming) =>
        current is { Mode: Audit, Sequence: 1 } && incoming is { Mode: Ready, Sequence: 2 } &&
        incoming.Previous == current.Revision && incoming.Revision != current.Revision &&
        incoming.Cluster == current.Cluster && incoming.Coordinator == current.Coordinator &&
        incoming.Release == current.Release && incoming.RetiredLegacyWave == current.RetiredLegacyWave &&
        incoming.Members.SequenceEqual(current.Members);

    static bool SameConfiguration(CoordinatorConfiguration left, CoordinatorConfiguration right) =>
        left.Members.SequenceEqual(right.Members) && left with { Members = right.Members } == right;

    static bool Hex(string? value, int length) => value is not null && value.Length == length && value.All(char.IsAsciiHexDigit);
    static bool ValidNode(string? value) => value is { Length: 16 } && value.All(char.IsAsciiHexDigitLower);

    static bool Valid(CoordinatorConfiguration value)
    {
        if (value.Protocol != Protocol || !Hex(value.Cluster, 32) || value.Revision == Guid.Empty ||
            !UpdateRollout.Revision(value.Release) || value.Release.Any(char.IsAsciiLetterUpper) ||
            value.Members is not { Length: > 0 and <= InitialPriority } ||
            value is not ({ Mode: Audit, Sequence: 1, Previous: null } or { Mode: Ready, Sequence: >= 2, Previous: not null }) ||
            value.Previous == Guid.Empty || value.Previous == value.Revision ||
            value.RetiredLegacyWave is { } retired && (!Hex(retired.Id, 32) || retired.Id.Any(char.IsAsciiLetterUpper) ||
                !UpdateRollout.Revision(retired.Commit) || retired.Commit.Any(char.IsAsciiLetterUpper) || retired.Commit == value.Release) ||
            value.AdministratorKey is { } key && (value.Sequence <= 2 || !CoordinatorRevocation.ValidAdministratorKey(key))) return false;
        var byId = new Dictionary<string, CoordinatorMember>(StringComparer.Ordinal);
        var priorities = new HashSet<int>();
        var signedRelay = value.Members[0]?.RelayEnabled is not null;
        if (value.Sequence <= 2 && signedRelay || value.SettingsHash is not null && (value.Sequence <= 2 || !Hex(value.SettingsHash, 64))) return false;
        foreach (var member in value.Members)
            if (member is null || !ValidNode(member.Node) || !Hex(member.Fingerprint, 64) ||
                member.Priority <= 0 || value.Sequence <= 2 && member.Priority > InitialPriority || !priorities.Add(member.Priority) ||
                member.RelayEnabled.HasValue != signedRelay || !byId.TryAdd(member.Node, member)) return false;
        if (!ValidNode(value.Coordinator) || !byId.TryGetValue(value.Coordinator, out var coordinator) || coordinator.Parent is not null ||
            value.Sequence <= 2 && coordinator.Priority != InitialPriority)
            return false;
        return value.Members.All(member => member.Parent is null ||
            byId.TryGetValue(member.Parent, out var parent) && parent.Priority > member.Priority);
    }

    static byte[] SignedBytes(CoordinatorConfiguration configuration, CoordinatorPriorityMove? move, CoordinatorParentMove? parentMove,
        CoordinatorRolloutAuthority? rollout, string? adminKeyPin, SignedCoordinatorRevocation? removal, CoordinatorAdmission? admission,
        CoordinatorRelayChange? relay, CoordinatorSettingsChange? settings, SignedCoordinatorNodeOperationReport? departure)
    {
        if (departure is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-member-departure-v1", Configuration = configuration, Departure = departure }, App.Json);
        if (settings is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-settings-v1", Configuration = configuration, Settings = settings }, App.Json);
        if (relay is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-relay-policy-v1", Configuration = configuration, Relay = relay }, App.Json);
        if (admission is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-member-admission-v1", Configuration = configuration, Admission = admission }, App.Json);
        if (removal is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-member-removal-v1", Configuration = configuration, Removal = removal }, App.Json);
        if (adminKeyPin is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-admin-key-v1", Configuration = configuration, AdminKeyPin = adminKeyPin }, App.Json);
        if (rollout is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rollout-handoff-v1", Configuration = configuration, Rollout = rollout }, App.Json);
        if (parentMove is not null)
            return JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-placement-v1", Configuration = configuration, ParentMove = parentMove }, App.Json);
        return move is null ? JsonSerializer.SerializeToUtf8Bytes(configuration, App.Json) :
            JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-rank-v1", Configuration = configuration, Move = move }, App.Json);
    }

    static SignedCoordinatorConfiguration Sign(CoordinatorConfiguration configuration, X509Certificate2 identity,
        CoordinatorPriorityMove? move = null, CoordinatorParentMove? parentMove = null, CoordinatorRolloutAuthority? rollout = null,
        string? adminKeyPin = null, SignedCoordinatorRevocation? removal = null, CoordinatorAdmission? admission = null,
        CoordinatorRelayChange? relay = null, CoordinatorSettingsChange? settings = null, SignedCoordinatorNodeOperationReport? departure = null)
    {
        if (!Valid(configuration)) throw new InvalidDataException("Недопустимая конфигурация координатора PNT.");
        using var sign = identity.GetECDsaPrivateKey() ??
            throw new UnauthorizedAccessException("Нет ключа подписи координатора PNT.");
        return new(configuration, identity.RawData, sign.SignData(SignedBytes(configuration, move, parentMove, rollout, adminKeyPin, removal, admission, relay, settings, departure), HashAlgorithmName.SHA256));
    }

    static bool Verify(SignedCoordinatorConfiguration? value) => Verify(value, out _);

    static bool Verify(SignedCoordinatorConfiguration? value, out CoordinatorConfiguration[] history)
    {
        history = [];
        if (value is not { Configuration: { } configuration } || !Valid(configuration)) return false;
        if (configuration.Sequence > 2) return VerifyAuthority(value, out history);
        var coordinator = configuration.Members.First(member => member.Node == configuration.Coordinator);
        if (value.Authority is not null || !VerifySignature(configuration, coordinator, value.Certificate, value.Signature))
            return false;
        history = [configuration];
        return true;
    }

    static bool VerifySignature(CoordinatorConfiguration configuration, CoordinatorMember authority, byte[]? certificate, byte[]? signature,
        CoordinatorPriorityMove? move = null, CoordinatorParentMove? parentMove = null, CoordinatorRolloutAuthority? rollout = null,
        string? adminKeyPin = null, SignedCoordinatorRevocation? removal = null, CoordinatorAdmission? admission = null,
        CoordinatorRelayChange? relay = null, CoordinatorSettingsChange? settings = null, SignedCoordinatorNodeOperationReport? departure = null)
    {
        if (certificate is not { Length: > 0 and <= 4096 } || signature is not { Length: > 0 and <= 256 }) return false;
        try
        {
            using var cert = X509CertificateLoader.LoadCertificate(certificate);
            if (Certificate.Id(cert) != authority.Node || Certificate.Fingerprint(cert) != authority.Fingerprint)
                return false;
            using var sign = cert.GetECDsaPublicKey();
            return sign?.VerifyData(SignedBytes(configuration, move, parentMove, rollout, adminKeyPin, removal, admission, relay, settings, departure), signature, HashAlgorithmName.SHA256) == true;
        }
        catch (CryptographicException) { return false; }
    }

    static string Serialize(LocalState value) => JsonSerializer.Serialize(value, App.Json);

    static VerifiedState VerifyStored(string value)
    {
        var local = JsonSerializer.Deserialize<LocalState>(value, App.Json);
        if (local is null || !Verify(local.State, out var history))
            throw new InvalidDataException("Сохранённая конфигурация координатора PNT повреждена.");
        return new(local, history);
    }

    // Callers may carry these records into a new revision. Keep their mutable arrays out of the cache.
    static LocalState? Read(string? value, Store? db = null)
    {
        if (value is null or "null") return null;
        if (db is null) return VerifyStored(value).Local;
        _ = verified.Read(db, value);
        return JsonSerializer.Deserialize<LocalState>(value, App.Json)!;
    }
}

sealed partial class Store
{
    internal bool ChangeCoordinatorMetadata(Func<string?, string?> change) => ChangeMeta(CoordinatorState.Key, change);
}
