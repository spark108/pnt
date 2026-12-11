using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Pnt;

internal sealed record CoordinatorAdmission(Guid Request, Node Node);

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration AdmitMember(Store db, X509Certificate2 identity, Guid expectedRevision,
        string candidateId, string expectedFingerprint, Guid request)
    {
        if (!ValidNode(candidateId) || !ValidFingerprint(expectedFingerprint) || request == Guid.Empty)
            throw new ArgumentException("Укажите данные точной заявки на присоединение к PNT.");
        return db.ChangeCoordinatorMembership(tx =>
        {
            var local = RequireChange(db, identity, expectedRevision, tx.State);
            var current = local.State.Configuration;
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db))
                throw new InvalidOperationException("Приём узлов PNT недоступен во время локального аудита обновления.");
            if (CoordinatorRevocations.Load(db).Any(value => value.Decision.Node == candidateId || value.Decision.Fingerprint == expectedFingerprint))
                throw new UnauthorizedAccessException("Отозванная идентичность не может снова войти в PNT.");
            var previous = Admissions(local.State.Authority).ToArray();
            if (previous.Any(value => value.Request == request && value.Node.Id == candidateId && value.Node.Cert == expectedFingerprint) &&
                current.Members.Any(member => member.Node == candidateId && member.Fingerprint == expectedFingerprint)) return local.State;
            if (tx.Nodes().Any(node => node.Id == candidateId || node.Cert == expectedFingerprint) ||
                previous.Any(value => value.Request == request || value.Node.Id == candidateId || value.Node.Cert == expectedFingerprint) ||
                local.State.Authority?.Root.Configuration.Members.Any(member => member.Node == candidateId || member.Fingerprint == expectedFingerprint) == true)
                throw new UnauthorizedAccessException("Идентичность или заявка уже использовалась в PNT.");

            var now = App.Now;
            if (tx.FindJoin(candidateId) is not { Status: "pending", EnrollmentNonce: { } nonce } pending ||
                nonce != request || pending.Cert != expectedFingerprint || pending.Created <= now - 600_000 || pending.Created > now)
                throw new InvalidOperationException("Ожидающая заявка PNT с указанным сертификатом устарела или была заменена.");

            var behindNat = pending.BehindNat || Enrollment.Private(pending.Ip) && pending.Ip != pending.ObservedIp;
            var admission = new CoordinatorAdmission(request,
                new Node(candidateId, pending.Name, pending.Ip, pending.Cert, now, BehindNat: behindNat, Platform: pending.Platform));
            if (BuildAdmissionStep(current, Guid.NewGuid(), admission) is not { } next)
                throw new InvalidOperationException("Данные заявки или доступные приоритеты PNT не позволяют принять узел.");
            var accepted = Sign(next, identity, admission: admission) with { Authority = AdvanceProof(local.State, null, admission: admission) };
            tx.PutNode(admission.Node);
            tx.AcceptJoin(pending);
            tx.SetState(Serialize(local with { State = accepted }));
            return accepted;
        });
    }

    internal static SignedCoordinatorConfiguration ImportAdmission(Store db, X509Certificate2 local, SignedCoordinatorConfiguration incoming,
        Guid request, string expectedCoordinator, string expectedFingerprint, string keyHash, IReadOnlyList<Node> nodes,
        IReadOnlyList<SignedCoordinatorRevocation>? revocations = null, CoordinatorEnrollmentBootstrap? expectedBootstrap = null)
    {
        var nodeId = Certificate.Id(local);
        var fingerprint = Certificate.Fingerprint(local);
        if (request == Guid.Empty || !Hex(keyHash, 64) || !Verify(incoming, out var history) ||
            incoming.Configuration is not { Mode: Ready } config || config.Coordinator != expectedCoordinator ||
            AuthorityMember(config).Fingerprint != expectedFingerprint ||
            !config.Members.Any(member => member.Node == nodeId && member.Fingerprint == fingerprint) ||
            Admissions(incoming.Authority).FirstOrDefault(value =>
                value.Request == request && value.Node.Id == nodeId && value.Node.Cert == fingerprint) is not { } ownAdmission)
            throw new UnauthorizedAccessException("Подписанный приём PNT не соответствует заявке, сертификату или закреплённому координатору.");

        var known = history.SelectMany(value => value.Members).Select(member => (member.Node, member.Fingerprint)).ToHashSet();
        var revoked = AdmissionRevocations(incoming.Authority).Concat(revocations ?? [])
            .Where(value => value is { Decision: { } decision } && known.Contains((decision.Node, decision.Fingerprint)) &&
                CoordinatorRevocation.Verify(value, config.AdministratorKey, config.Cluster, decision.Node, decision.Fingerprint))
            .DistinctBy(value => (value.Decision.Node, value.Decision.Fingerprint)).ToArray();
        if (revoked.Any(value => value.Decision.Node == nodeId || value.Decision.Node == config.Coordinator))
            throw new UnauthorizedAccessException("Участник или координатор PNT отозван.");

        var advertised = ValidateWelcomeNodes(nodes, config, revoked, ownAdmission.Node);
        return db.ChangeCoordinatorMembership(tx =>
        {
            if (expectedBootstrap is not null && (expectedBootstrap.Nonce != request || expectedBootstrap.Fingerprint != expectedFingerprint ||
                CoordinatorEnrollment.Bootstrap(db) != expectedBootstrap))
                throw new InvalidOperationException("Локальные параметры подписанного вступления PNT изменились.");
            if (Read(tx.State) is { } existing)
            {
                if (existing.Activated && SameConfiguration(existing.State.Configuration, config) && tx.Cluster == config.Cluster &&
                    tx.Self == nodeId && tx.KeyHash == keyHash) return existing.State;
                throw new InvalidOperationException("Локальная база уже содержит другой подписанный состав PNT.");
            }
            if (tx.Cluster is not null || tx.Left || tx.Self is { } own && own != nodeId ||
                tx.Nodes().Any(value => !advertised.TryGetValue(value.Id, out var allowed) || value.Cert != allowed.Cert || value.Removed))
                throw new InvalidOperationException("Присоединение PNT не может перезаписать ранее созданную идентичность или кластер.");

            foreach (var member in advertised.Values) tx.PutNode(member);
            tx.StartAdmission(config.Cluster, nodeId, keyHash, expectedFingerprint, revoked);
            if (config.SettingsHash is not null) tx.ApplyClusterSettings(CoordinatorClusterSettings.Materialize(incoming));
            tx.SetState(Serialize(new LocalState(incoming, true)));
            return incoming;
        });
    }

    internal static Node[] AdmissionEvidenceFromChain(Store db, SignedCoordinatorConfiguration? incoming)
    {
        if (incoming is not { Authority: { } proof } || !Verify(incoming, out var history) ||
            Read(db.Get(Key)) is not { Activated: true, State.Configuration: { } pinned } || !ExtendsPinnedAuthority(pinned, history)) return [];
        return NewAdmissions(pinned, history, proof).Select(value => value.Node).ToArray();
    }

    internal static Guid? AcceptedEnrollmentNonce(SignedCoordinatorConfiguration state, string node, string fingerprint) =>
        Admissions(state.Authority).FirstOrDefault(value => value.Node.Id == node && value.Node.Cert == fingerprint)?.Request;

    static Dictionary<string, Node> ValidateWelcomeNodes(IReadOnlyList<Node> nodes, CoordinatorConfiguration state,
        IReadOnlyList<SignedCoordinatorRevocation> revoked, Node self)
    {
        var members = state.Members.ToDictionary(member => member.Node, member => member.Fingerprint, StringComparer.Ordinal);
        var retired = revoked.Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
        var result = new Dictionary<string, Node>(StringComparer.Ordinal) { [self.Id] = self };
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var node in nodes)
        {
            if (node is null || !ValidNode(node.Id) || !seen.Add(node.Id))
                throw new InvalidDataException("Список узлов приёма PNT содержит недопустимые или повторяющиеся записи.");
            if (!members.TryGetValue(node.Id, out var candidate) && !retired.Contains((node.Id, node.Cert))) continue;
            if (!ValidNodeDescriptor(node) || candidate is not null && (candidate != node.Cert || node.Removed))
                throw new UnauthorizedAccessException("Запись узла приёма не совпадает с подписанным составом PNT.");
            if (node.Id != self.Id) result.Add(node.Id, node);
        }
        if (members.Keys.Any(id => !result.ContainsKey(id)))
            throw new InvalidDataException("Приём PNT не содержит записи для каждого участника подписанного состава.");
        return result;
    }

    static bool AddAdmissionNodes(Dictionary<string, Node> nodes, IEnumerable<CoordinatorAdmission> admissions)
    {
        foreach (var admission in admissions)
        {
            var node = admission.Node;
            if (nodes.TryGetValue(node.Id, out var previous) && (previous.Removed || previous.Cert != node.Cert)) return false;
            nodes[node.Id] = node;
        }
        return true;
    }

    static bool MatchesAdmissionPrefix(Store db, CoordinatorConfiguration pinned, CoordinatorConfiguration[] history, CoordinatorAuthorityProof proof)
    {
        var nodes = db.Nodes().ToDictionary(node => node.Id, StringComparer.Ordinal);
        return (pinned.Mode != Audit || MatchesLocal(db, pinned, true)) &&
            AddAdmissionNodes(nodes, NewAdmissions(pinned, history, proof)) &&
            MatchesLocal(db, history[^1], false, [.. nodes.Values]);
    }

    static CoordinatorAdmission[] NewAdmissions(CoordinatorConfiguration pinned, CoordinatorConfiguration[] history, CoordinatorAuthorityProof? proof)
    {
        if (proof is null) return [];
        var result = new List<CoordinatorAdmission>();
        for (var i = 1; i < history.Length; i++)
        {
            if (history[i].Sequence <= pinned.Sequence) continue;
            if ((i <= proof.Steps.Length ? proof.Steps[i - 1].Admission : proof.Admission) is { } admission) result.Add(admission);
        }
        return [.. result];
    }

    static IEnumerable<CoordinatorAdmission> Admissions(CoordinatorAuthorityProof? proof)
    {
        if (proof is null) yield break;
        foreach (var step in proof.Steps)
            if (step.Admission is { } admission) yield return admission;
        if (proof.Admission is { } head) yield return head;
    }

    static IEnumerable<SignedCoordinatorRevocation> AdmissionRevocations(CoordinatorAuthorityProof? proof)
    {
        if (proof is null) yield break;
        foreach (var step in proof.Steps)
        {
            if (step.Removal is { } removal) yield return removal;
            if (step.Recovery?.Decision.Revocation is { } recovery) yield return recovery;
        }
        if (proof.Removal is { } lastRemoval) yield return lastRemoval;
        if (proof.Recovery?.Decision.Revocation is { } lastRecovery) yield return lastRecovery;
    }

    static CoordinatorConfiguration? BuildAdmissionStep(CoordinatorConfiguration previous, Guid revision, CoordinatorAdmission admission)
    {
        if (!ValidAdmission(admission) || previous.Members.Length >= InitialPriority ||
            previous.Members.Any(member => member.Node == admission.Node.Id || member.Fingerprint == admission.Node.Cert)) return null;
        var members = previous.Members;
        var last = members.Min(member => member.Priority);
        if (last == 1)
        {
            if (members.Any(member => member.Priority == int.MaxValue)) return null;
            members = members.Select(member => member with { Priority = member.Priority + 1 }).ToArray();
            last = 2;
        }
        return NextAuthority(previous, previous.Coordinator, revision) with
        {
            Members = [.. members, new CoordinatorMember(admission.Node.Id, admission.Node.Cert, last - 1, null,
                previous.Members[0].RelayEnabled.HasValue ? true : null)]
        };
    }

    static bool ValidFingerprint(string? value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigitUpper);

    static bool ValidNodeDescriptor(Node? value) => value is { Name.Length: > 0 and <= 64, Platform: "linux" or "windows", Version: > 0 } &&
        ValidNode(value.Id) && ValidFingerprint(value.Cert) && !value.Name.Any(char.IsControl) &&
        IPAddress.TryParse(value.Ip, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() == value.Ip &&
        (value.Location is null || GeoLocations.Valid(value.Location));

    static bool ValidAdmission(CoordinatorAdmission value) => value is { Request: var request, Node: { Removed: false, Updating: false,
        UpdatingSince: 0, RelayEnabled: true, Location: null, SoftwareRevision: null, SoftwareVersion: null, AppliedRollout: null } node } &&
        request != Guid.Empty && ValidNodeDescriptor(node);
}

sealed partial class Store
{
    internal T ChangeCoordinatorMembership<T>(Func<CoordinatorMembershipWrite, T> operation) => Write(connection =>
    {
        using var tx = new CoordinatorMembershipWrite(connection);
        var result = operation(tx);
        tx.Commit();
        return result;
    });

    internal sealed partial class CoordinatorMembershipWrite(SqliteConnection connection) : IDisposable
    {
        readonly SyncBatch batch = new(connection);

        internal string? State => batch.Scalar("SELECT v FROM meta WHERE k='coordinator:state'") as string;
        internal string? Cluster => batch.Scalar("SELECT v FROM meta WHERE k='cluster'") as string;
        internal string? Self => batch.Scalar("SELECT v FROM meta WHERE k='self'") as string;
        internal string? KeyHash => batch.Scalar("SELECT v FROM meta WHERE k='key_hash'") as string;
        internal bool Left => batch.Scalar("SELECT v FROM meta WHERE k='left'") as string == "1";
        internal List<Node> Nodes() => batch.Read<Node>("nodes");
        internal JoinRequest? FindJoin(string node) => batch.Read<JoinRequest>("join_requests").FirstOrDefault(value => value.Id == node);

        internal void PutNode(Node value) => batch.Execute("""
            INSERT INTO nodes(id,json,version) VALUES($id,$json,$version)
            ON CONFLICT(id) DO UPDATE SET json=excluded.json,version=excluded.version
            """, ("$id", value.Id), ("$json", JsonSerializer.Serialize(value, App.Json)), ("$version", value.Version));

        internal void AcceptJoin(JoinRequest request) => batch.Execute("UPDATE join_requests SET json=$json WHERE id=$id",
            ("$json", JsonSerializer.Serialize(request with { Status = "accepted" }, App.Json)), ("$id", request.Id));

        internal void SetState(string serialized) => Metadata(CoordinatorState.Key, serialized);
        internal void RecordOwnDeparture() => Metadata("left", "1");

        internal void StartAdmission(string cluster, string self, string keyHash, string fingerprint, SignedCoordinatorRevocation[] revoked)
        {
            Metadata("cluster", cluster);
            Metadata("self", self);
            Metadata("key_hash", keyHash);
            Metadata("bootstrap_peer_cert", fingerprint);
            if (revoked.Length != 0) Metadata("coordinator:revocations", JsonSerializer.Serialize(revoked, App.Json));
        }

        void Metadata(string key, string value) => batch.Execute("""
            INSERT INTO meta(k,v) VALUES($key,$value) ON CONFLICT(k) DO UPDATE SET v=excluded.v
            """, ("$key", key), ("$value", value));

        internal void Commit() => batch.Commit();

        public void Dispose() => batch.Dispose();
    }
}
