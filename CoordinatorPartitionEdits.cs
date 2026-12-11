using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorPartitionRelayOperation(Guid Id, string Node, bool Enabled, string Previous, long Sequence);
internal sealed record SignedCoordinatorPartitionRelayOperation(CoordinatorPartitionRelayOperation Operation, byte[] Signature);
internal sealed record CoordinatorPartitionRelayJournal(CoordinatorPartitionProof Proof, SignedCoordinatorPartitionRelayOperation[] Operations);
internal sealed record CoordinatorPartitionRelaySlice(CoordinatorPartitionObservation Observation, byte[] Certificate, byte[] Signature,
    SignedCoordinatorPartitionRelayOperation[] Operations);
internal sealed record CoordinatorPartitionRelayBundle(SignedCoordinatorConfiguration Baseline, CoordinatorPartitionRelaySlice[] Scopes);

internal static class CoordinatorPartitionEdits
{
    internal const string AuthoredKey = "coordinator:partition-relay-edits";
    internal const string ReplicaKey = "coordinator:partition-relay-replicas";
    const int MaximumJournals = 8;
    const int MaximumOperations = 64;

    sealed record RelayReplica(Guid LocalSnapshot, CoordinatorPartitionRelayJournal Journal);

    internal static CoordinatorPartitionRelayJournal AppendRelay(Store db, X509Certificate2 identity, Guid snapshot,
        Guid expectedRevision, Guid operation, string target, bool enabled, string? expectedScope = null)
    {
        if (operation == Guid.Empty) throw new ArgumentException("Укажите идентификатор изменения реле PNT.");
        CoordinatorPartitionRelayJournal? result = null;
        db.ChangeCoordinatorPartitionEdits(false, old =>
        {
            var own = Certificate.Id(identity);
            if (LocalView(db) is not { Observation: { } view } proof || view.Id != snapshot || view.Revision != expectedRevision ||
                expectedScope is not null && ScopeDigest(proof) != expectedScope ||
                view.Observer != own || view.Candidate != own || db.Self() is not { Removed: false } local || local.Id != own ||
                local.Cert != Certificate.Fingerprint(identity) ||
                !proof.Baseline.Configuration.Members.Any(member => member.Node == own && member.Fingerprint == local.Cert))
                throw new UnauthorizedAccessException("Изменить реле может только подтверждённый координатор этой части PNT.");
            if (!view.Reachable.Contains(target, StringComparer.Ordinal) ||
                proof.Baseline.Configuration.Members.FirstOrDefault(member => member.Node == target) is not { } targetMember ||
                CoordinatorRevocations.Contains(db, target, targetMember.Fingerprint))
                throw new ArgumentException("Укажите подтверждённый доступный узел этой части PNT.");

            var journals = ReadJournals(old);
            var related = journals.Where(journal => journal.Proof.Observation.Id == snapshot).ToArray();
            foreach (var journal in related)
            {
                if (journal.Operations.FirstOrDefault(entry => entry.Operation.Id == operation) is not { Operation: { } recorded }) continue;
                if (recorded.Node != target || recorded.Enabled != enabled)
                    throw new UnauthorizedAccessException("Идентификатор уже закреплён за другим изменением реле PNT.");
                result = journal;
                return null;
            }

            var scope = ScopeDigest(proof);
            var index = Array.FindIndex(journals, journal => ScopeDigest(journal.Proof) == scope);
            var existing = index < 0 ? null : journals[index];
            if ((existing is null && journals.Length >= MaximumJournals) || existing?.Operations.Length >= MaximumOperations)
                throw new IOException("Журнал изменений реле PNT заполнен. Дождитесь сверки с действующим координатором.");
            var sequence = related.SelectMany(journal => journal.Operations).Select(entry => entry.Operation.Sequence).DefaultIfEmpty().Max();
            var record = new CoordinatorPartitionRelayOperation(operation, target, enabled,
                existing is null ? scope : Digest(existing), checked(sequence + 1));
            var signed = new SignedCoordinatorPartitionRelayOperation(record, CoordinatorMigration.Sign(OperationBytes(scope, record), identity));
            result = new CoordinatorPartitionRelayJournal(existing?.Proof ?? proof, [.. existing?.Operations ?? [], signed]);
            if (index < 0) journals = [.. journals, result];
            else journals[index] = result;
            return JsonSerializer.Serialize(journals, App.Json);
        });
        return result!;
    }

    internal static CoordinatorPartitionRelayJournal? Active(Store db)
    {
        if (LocalView(db) is not { Observation: { } view } proof) return null;
        if (view.Observer == view.Candidate)
        {
            var digest = ScopeDigest(proof);
            return Pending(db).FirstOrDefault(value => ScopeDigest(value.Proof) == digest);
        }
        return ReadReplicas(db.Get(ReplicaKey)).Where(value => value.LocalSnapshot == view.Id && SameView(view, value.Journal.Proof.Observation))
            .OrderByDescending(value => value.Journal.Proof.Observation.Started)
            .ThenByDescending(value => value.Journal.Operations[^1].Operation.Sequence).FirstOrDefault()?.Journal;
    }

    internal static CoordinatorPartitionRelayJournal[] Pending(Store db) => ReadJournals(db.Get(AuthoredKey));

    internal static CoordinatorPartitionRelayBundle? PendingBundle(Store db)
    {
        var open = CoordinatorPartitionState.Load(db)?.Observation.Id;
        var pending = Pending(db);
        var first = pending.FirstOrDefault(journal => journal.Proof.Observation.Id != open);
        return first is null ? null : BuildBundle(pending, first.Proof.Observation.Id);
    }

    internal static CoordinatorPartitionRelayJournal[] Journals(CoordinatorPartitionRelayBundle bundle) => bundle.Scopes
        .Select(scope => new CoordinatorPartitionRelayJournal(new CoordinatorPartitionProof(scope.Observation, bundle.Baseline,
            scope.Certificate, scope.Signature), scope.Operations)).ToArray();

    internal static bool VerifyBundle(Store db, CoordinatorPartitionRelayBundle? bundle)
    {
        if (!ValidBundleShape(bundle)) return false;
        var journals = Journals(bundle!);
        if (journals.Any(journal => !Verify(db, journal))) return false;
        var first = journals[0].Proof.Observation;
        if (journals.Any(journal => journal.Proof.Observation is { } view &&
            (view.Id != first.Id || view.Cluster != first.Cluster || view.Revision != first.Revision || view.PreviousCoordinator != first.PreviousCoordinator ||
                view.Observer != first.Observer || view.Candidate != first.Candidate || view.Started != first.Started || view.StorageSnapshot != first.StorageSnapshot)))
            return false;
        var scopes = journals.Select(journal => ScopeDigest(journal.Proof)).ToArray();
        if (!scopes.SequenceEqual(scopes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))) return false;
        var operations = journals.SelectMany(journal => journal.Operations).Select(entry => entry.Operation).OrderBy(entry => entry.Sequence).ToArray();
        return operations.Select(entry => entry.Id).Distinct().Count() == operations.Length &&
            operations.Select(entry => entry.Sequence).SequenceEqual(Enumerable.Range(1, operations.Length).Select(index => (long)index));
    }

    internal static string BundleDigest(CoordinatorPartitionRelayBundle bundle) => Hash(JsonSerializer.SerializeToUtf8Bytes(new
    {
        Purpose = "pnt-partition-relay-bundle-v1", Scopes = Journals(bundle).Select(Digest).ToArray()
    }, App.Json));

    internal static bool AcknowledgeBundle(Store db, CoordinatorPartitionRelayBundle bundle)
    {
        if (!ValidBundleShape(bundle)) return false;
        var snapshot = bundle.Scopes[0].Observation.Id;
        var received = BundleDigest(bundle);
        return db.ChangeCoordinatorPartitionEdits(false, old =>
        {
            var existing = ReadJournals(old);
            if (CoordinatorPartitionState.Load(db)?.Observation.Id == snapshot ||
                BuildBundle(existing, snapshot) is not { } current || BundleDigest(current) != received) return null;
            return JsonSerializer.Serialize(existing.Where(journal => journal.Proof.Observation.Id != snapshot), App.Json);
        });
    }

    internal static bool AcceptReplica(Store db, CoordinatorPartitionRelayJournal incoming)
    {
        if (!Verify(db, incoming)) return false;
        var accepted = false;
        db.ChangeCoordinatorPartitionEdits(true, old =>
        {
            var proposed = incoming.Proof.Observation;
            if (LocalView(db) is not { Observation: { } view } || view.Observer == view.Candidate || !SameView(view, proposed)) return null;

            var replicas = ReadReplicas(old);
            var priorEpoch = replicas.Select(value => value.Journal.Proof.Observation).Where(value => value.Cluster == proposed.Cluster &&
                value.Observer == proposed.Observer && value.Revision == proposed.Revision).MaxBy(value => value.Started);
            if (priorEpoch is not null && (priorEpoch.Started > proposed.Started || priorEpoch.Started == proposed.Started && priorEpoch.Id != proposed.Id) ||
                replicas.Any(value => value.LocalSnapshot != view.Id &&
                value.Journal.Proof.Observation.Id == proposed.Id)) return null;

            var scope = ScopeDigest(incoming.Proof);
            var index = Array.FindIndex(replicas, value => ScopeDigest(value.Journal.Proof) == scope);
            var earlier = replicas.Where((value, i) => i != index && value.Journal.Proof.Observation.Id == proposed.Id)
                .SelectMany(value => value.Journal.Operations).ToArray();
            if (incoming.Operations.Any(value => earlier.Any(other =>
                other.Operation.Id == value.Operation.Id || other.Operation.Sequence == value.Operation.Sequence))) return null;
            if (index >= 0)
            {
                var known = replicas[index].Journal.Operations;
                var common = Math.Min(known.Length, incoming.Operations.Length);
                if (!known.Take(common).Select(value => value.Operation)
                    .SequenceEqual(incoming.Operations.Take(common).Select(value => value.Operation)))
                    return null;
                accepted = true;
                if (known.Length >= incoming.Operations.Length) return null;
                replicas[index] = new(view.Id, incoming);
            }
            else
            {
                if (replicas.Length == MaximumJournals)
                {
                    var obsolete = Array.FindIndex(replicas, value => value.LocalSnapshot != view.Id);
                    if (obsolete < 0) return null;
                    replicas = replicas.Where((_, replica) => replica != obsolete).ToArray();
                }
                replicas = [.. replicas, new RelayReplica(view.Id, incoming)];
                accepted = true;
            }
            return JsonSerializer.Serialize(replicas, App.Json);
        });
        return accepted;
    }

    internal static bool Verify(Store db, CoordinatorPartitionRelayJournal? journal)
    {
        if (!ValidShape(journal) || !CoordinatorPartitionState.Verify(db, journal!.Proof)) return false;
        var scope = ScopeDigest(journal.Proof);
        var previous = scope;
        var sequence = 0L;
        var ids = new HashSet<Guid>();
        var reachable = journal.Proof.Observation.Reachable.ToHashSet(StringComparer.Ordinal);
        if (IssuerRevoked(db, journal.Proof)) return false;
        try
        {
            using var cert = X509CertificateLoader.LoadCertificate(journal.Proof.Certificate);
            using var key = cert.GetECDsaPublicKey();
            if (key is null) return false;
            foreach (var entry in journal.Operations)
            {
                var operation = entry.Operation;
                if (operation.Previous != previous || !ids.Add(operation.Id) || operation.Sequence <= sequence || !reachable.Contains(operation.Node))
                    return false;
                var bytes = OperationBytes(scope, operation);
                if (!key.VerifyData(bytes, entry.Signature, HashAlgorithmName.SHA256)) return false;
                previous = Hash(bytes);
                sequence = operation.Sequence;
            }
            return true;
        }
        catch (CryptographicException) { return false; }
    }

    internal static string Digest(CoordinatorPartitionRelayJournal journal) =>
        Hash(OperationBytes(ScopeDigest(journal.Proof), journal.Operations[^1].Operation));

    static CoordinatorPartitionRelayBundle? BuildBundle(IEnumerable<CoordinatorPartitionRelayJournal> journals, Guid snapshot)
    {
        var sealedScope = journals.Where(journal => journal.Proof.Observation.Id == snapshot)
            .OrderBy(journal => ScopeDigest(journal.Proof), StringComparer.Ordinal).ToArray();
        return sealedScope.Length == 0 ? null : new CoordinatorPartitionRelayBundle(sealedScope[0].Proof.Baseline,
            sealedScope.Select(journal => new CoordinatorPartitionRelaySlice(journal.Proof.Observation, journal.Proof.Certificate,
                journal.Proof.Signature, journal.Operations)).ToArray());
    }

    static bool ValidBundleShape(CoordinatorPartitionRelayBundle? bundle) =>
        bundle is { Baseline.Configuration: not null, Scopes: { Length: > 0 and <= MaximumJournals } scopes } &&
        scopes.All(scope => scope is { Observation: not null, Certificate: not null, Signature: not null, Operations: not null }) &&
        Journals(bundle).All(ValidShape);

    internal static CoordinatorPartitionProof? LocalView(Store db, bool requireRelay = true)
    {
        if (CoordinatorPartitionState.Load(db) is not { Observation: { } view } proof || requireRelay && !SignedRelay(proof) ||
            view.Observer != db.Get("self") || view.Cluster != db.Get("cluster") || db.Get("left") == "1" ||
            CoordinatorState.Load(db)?.Configuration is not { Mode: CoordinatorState.Ready } current || current.Revision != view.Revision ||
            !CoordinatorState.WasActivated(db) || IssuerRevoked(db, proof) || !CoordinatorRolloutRuntime.CanRecoverCoordinator(db) ||
            CoordinatorUpdateState.Load(db) is { Phase: not CoordinatorRolloutState.Ready }) return null;
        var own = current.Members.FirstOrDefault(member => member.Node == view.Observer);
        return own is null || CoordinatorRevocations.Contains(db, own.Node, own.Fingerprint) ? null : proof;
    }

    internal static bool SameView(CoordinatorPartitionObservation local, CoordinatorPartitionObservation remote) =>
        local.Cluster == remote.Cluster && local.Revision == remote.Revision && local.PreviousCoordinator == remote.PreviousCoordinator &&
        remote.Observer == remote.Candidate && local.Candidate == remote.Candidate && local.Reachable.SequenceEqual(remote.Reachable);

    static bool SignedRelay(CoordinatorPartitionProof proof) =>
        proof.Baseline?.Configuration is { Mode: CoordinatorState.Ready, Members.Length: > 0 } baseline &&
        baseline.Members[0]?.RelayEnabled is not null;

    internal static bool IssuerRevoked(Store db, CoordinatorPartitionProof proof) =>
        proof.Baseline.Configuration.Members.FirstOrDefault(member => member.Node == proof.Observation.Candidate) is not { } candidate ||
        CoordinatorRevocations.Contains(db, candidate.Node, candidate.Fingerprint);

    internal static string ScopeDigest(CoordinatorPartitionProof proof) => Hash(JsonSerializer.SerializeToUtf8Bytes(new
    {
        Purpose = "pnt-partition-relay-scope-v1", proof.Observation, Baseline = proof.Baseline.Configuration
    }, App.Json));

    static byte[] OperationBytes(string scope, CoordinatorPartitionRelayOperation operation) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-relay-edit-v1", Scope = scope, Operation = operation }, App.Json);

    static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    static bool ValidShape(CoordinatorPartitionRelayJournal? value) => value is
        { Proof: { Observation: { } view } proof, Operations: { Length: > 0 and <= MaximumOperations } operations } &&
        view.Id != Guid.Empty && view.Observer == view.Candidate && SignedRelay(proof) &&
        operations.All(entry => entry is { Operation: { Id: var id, Node.Length: 16, Previous.Length: 64, Sequence: > 0 },
            Signature.Length: > 0 and <= 256 } && id != Guid.Empty);

    static CoordinatorPartitionRelayJournal[] ReadJournals(string? value)
    {
        if (value is null) return [];
        return JsonSerializer.Deserialize<CoordinatorPartitionRelayJournal[]>(value, App.Json) is { Length: <= MaximumJournals } journals &&
            journals.All(ValidShape) ? journals : throw new InvalidDataException("Сохранённый журнал изменений реле PNT повреждён.");
    }

    static RelayReplica[] ReadReplicas(string? value)
    {
        if (value is null) return [];
        return JsonSerializer.Deserialize<RelayReplica[]>(value, App.Json) is { Length: <= MaximumJournals } replicas &&
            replicas.All(replica => replica is { LocalSnapshot: var snapshot } && snapshot != Guid.Empty && ValidShape(replica.Journal))
            ? replicas : throw new InvalidDataException("Сохранённая копия журнала изменений реле PNT повреждена.");
    }
}

sealed partial class Store
{
    internal bool ChangeCoordinatorPartitionEdits(bool replica, Func<string?, string?> change) =>
        ChangeMeta(replica ? CoordinatorPartitionEdits.ReplicaKey : CoordinatorPartitionEdits.AuthoredKey, change);
}
