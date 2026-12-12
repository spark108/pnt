using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorPartitionObservation(Guid Id, string Cluster, Guid Revision, string PreviousCoordinator,
    string Observer, string Candidate, string[] Reachable, long Started, string? StorageSnapshot);

internal sealed record CoordinatorPartitionProof(CoordinatorPartitionObservation Observation, SignedCoordinatorConfiguration Baseline,
    byte[] Certificate, byte[] Signature);

internal static class CoordinatorPartitionState
{
    internal const string Key = "coordinator:partition";
    const int MaxSnapshotLength = 131_072;
    sealed record LocalPartition(CoordinatorPartitionProof Proof, bool Active, CoordinatorPartitionProof[]? Pending = null);
    static readonly CoordinatorVerifiedMetadata<LocalPartition> verified = new(VerifyStored);

    internal static CoordinatorPartitionProof? Load(Store db)
    {
        var serialized = db.Get(Key);
        return verified.Read(db, serialized) is { Active: true } ? Deserialize(serialized!)!.Proof : null;
    }

    internal static CoordinatorPartitionProof? Snapshot(Store db)
    {
        var state = Read(db, db.Get(Key));
        return state?.Pending?.FirstOrDefault() ?? state?.Proof;
    }

    internal static bool Clear(Store db, Guid snapshotId) => db.ChangeCoordinatorPartition(old =>
    {
        if (Read(db, old) is not { Active: false } current) return null;
        if (current.Pending is { Length: > 0 } pending)
            return pending[0].Observation.Id == snapshotId ? Serialize(current with { Pending = pending[1..] }) : null;
        return current.Proof.Observation.Id == snapshotId ? "null" : null;
    });

    // The caller supplies a stable reachability view verified through PNT. It is not a global grant of authority.
    internal static CoordinatorPartitionProof? Observe(Store db, X509Certificate2 identity,
        IReadOnlyCollection<string> stableReachable, string? storageSnapshot = null, Guid? expectedRevision = null)
    {
        if (stableReachable.Count > CoordinatorState.InitialPriority || storageSnapshot?.Length > MaxSnapshotLength)
            throw new ArgumentException("Слишком большой снимок отделившейся части PNT.");
        CoordinatorPartitionProof? result = null;
        var observer = Certificate.Id(identity);
        db.ChangeCoordinatorPartition(old =>
        {
            var previous = Read(db, old);
            var baseline = CoordinatorState.Load(db);
            if (baseline?.Configuration is not { Mode: CoordinatorState.Ready } configuration || !CoordinatorState.WasActivated(db) ||
                configuration.Cluster != db.Get("cluster") || db.Get("left") == "1" ||
                db.Self() is not { Removed: false } own || own.Id != observer || own.Cert != Certificate.Fingerprint(identity))
                return Deactivate(previous);
            if (expectedRevision is { } expected && configuration.Revision != expected) return null;
            var roster = configuration.Members.ToDictionary(member => member.Node, StringComparer.Ordinal);
            if (!roster.TryGetValue(observer, out var entry) || entry.Fingerprint != own.Cert) return Deactivate(previous);

            var active = db.Nodes().Where(node => !node.Removed).ToDictionary(node => node.Id, StringComparer.Ordinal);
            var reachable = stableReachable.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            if (!reachable.Contains(observer, StringComparer.Ordinal) || reachable.Any(id =>
                id is null || !roster.TryGetValue(id, out var member) || !active.TryGetValue(id, out var node) || node.Cert != member.Fingerprint))
                throw new ArgumentException("Снимок связи содержит узел вне подтверждённого состава PNT или не содержит этот узел.");

            // Keep the original snapshot available for reconciliation, even after connectivity returns or the authority advances.
            if (reachable.Contains(configuration.Coordinator, StringComparer.Ordinal))
                return Deactivate(previous);

            var candidate = Highest(roster, reachable);
            var continuing = previous is { Active: true } && previous.Proof.Observation.Revision == configuration.Revision;
            var starting = continuing ? previous!.Proof.Observation : null;
            if (starting is not null && starting.Candidate == candidate && starting.Reachable.SequenceEqual(reachable))
            {
                result = previous!.Proof;
                return null;
            }
            var pending = previous?.Pending ?? [];
            if (!continuing && previous is not null)
                pending = [.. pending, previous.Proof];
            var observation = new CoordinatorPartitionObservation(starting?.Id ?? Guid.NewGuid(), configuration.Cluster,
                configuration.Revision, configuration.Coordinator, observer, candidate, reachable,
                starting?.Started ?? App.Now, starting is null ? storageSnapshot : starting.StorageSnapshot);
            result = Sign(observation, continuing ? previous!.Proof.Baseline : baseline, identity);
            return Serialize(new LocalPartition(result, true, pending));
        });
        return result;
    }

    internal static bool Verify(Store db, CoordinatorPartitionProof? proof)
    {
        if (!VerifySignedProof(proof, baseline => CoordinatorState.VerifyKnownPartitionBaseline(db, baseline))) return false;
        var observer = proof!.Baseline.Configuration.Members.First(member => member.Node == proof.Observation.Observer);
        return db.Nodes().Any(node => !node.Removed && node.Id == observer.Node && node.Cert == observer.Fingerprint);
    }

    static string? Deactivate(LocalPartition? previous) =>
        previous is { Active: true } ? Serialize(previous with { Active = false }) : null;

    static string Serialize(LocalPartition state) => JsonSerializer.Serialize(state, App.Json);

    static LocalPartition? Deserialize(string value) => JsonSerializer.Deserialize<LocalPartition>(value, App.Json);

    static LocalPartition? Read(Store db, string? value) => verified.Read(db, value) is null ? null : Deserialize(value!);

    static LocalPartition VerifyStored(Store db, string value)
    {
        var state = Deserialize(value);
        bool VerifyAuthority(SignedCoordinatorConfiguration baseline) => CoordinatorState.VerifyPartitionBaseline(db, baseline);
        bool Valid(CoordinatorPartitionProof proof) => VerifySignedProof(proof, VerifyAuthority);
        return state is not null && Valid(state.Proof) && (state.Pending is null || state.Pending.All(Valid)) ? state :
            throw new InvalidDataException("Сохранённый снимок отделившейся части PNT повреждён.");
    }

    static string Highest(IReadOnlyDictionary<string, CoordinatorMember> roster, IEnumerable<string> reachable) =>
        reachable.Select(id => roster[id]).OrderByDescending(member => member.Priority).ThenBy(member => member.Node, StringComparer.Ordinal).First().Node;

    static byte[] SignedBytes(CoordinatorPartitionObservation observation, CoordinatorConfiguration baseline) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-observation-v1", Observation = observation, Baseline = baseline }, App.Json);

    static CoordinatorPartitionProof Sign(CoordinatorPartitionObservation observation, SignedCoordinatorConfiguration baseline,
        X509Certificate2 identity)
    {
        using var key = identity.GetECDsaPrivateKey() ?? throw new CryptographicException("Нет ключа подписи снимка PNT.");
        return new(observation, baseline, identity.RawData,
            key.SignData(SignedBytes(observation, baseline.Configuration), HashAlgorithmName.SHA256));
    }

    internal static bool VerifySignedProof(CoordinatorPartitionProof? proof) => VerifySignedProof(proof, CoordinatorState.VerifyPartitionBaseline);

    static bool VerifySignedProof(CoordinatorPartitionProof? proof, Func<SignedCoordinatorConfiguration, bool> verifyBaseline)
    {
        if (proof is not { Observation: { } observation, Baseline.Configuration: { Mode: CoordinatorState.Ready } baseline,
                Certificate.Length: > 0 and <= 4096, Signature.Length: > 0 and <= 256 } ||
            observation.Id == Guid.Empty || observation.Started <= 0 ||
            observation.Cluster != baseline.Cluster || observation.Revision != baseline.Revision ||
            observation.PreviousCoordinator != baseline.Coordinator || observation.StorageSnapshot?.Length > MaxSnapshotLength ||
            observation.Reachable is not { Length: > 0 and <= CoordinatorState.InitialPriority } ||
            !verifyBaseline(proof.Baseline)) return false;

        var roster = baseline.Members.ToDictionary(member => member.Node, StringComparer.Ordinal);
        var reachable = observation.Reachable;
        if (observation.Observer is null || !roster.TryGetValue(observation.Observer, out var author) ||
            reachable.Any(node => node is null || !roster.ContainsKey(node)) ||
            !reachable.SequenceEqual(reachable.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)) ||
            !reachable.Contains(observation.Observer, StringComparer.Ordinal) ||
            reachable.Contains(baseline.Coordinator, StringComparer.Ordinal) || observation.Candidate != Highest(roster, reachable))
            return false;
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(proof.Certificate);
            if (Certificate.Id(certificate) != author.Node || Certificate.Fingerprint(certificate) != author.Fingerprint) return false;
            using var key = certificate.GetECDsaPublicKey();
            return key?.VerifyData(SignedBytes(observation, baseline), proof.Signature, HashAlgorithmName.SHA256) == true;
        }
        catch (CryptographicException) { return false; }
    }
}

internal static partial class CoordinatorState
{
    internal static bool VerifyPartitionBaseline(SignedCoordinatorConfiguration snapshot) =>
        snapshot.Configuration is { Mode: Ready } && Verify(snapshot);

    internal static bool VerifyPartitionBaseline(Store db, SignedCoordinatorConfiguration snapshot) =>
        verified.LastVerified(db) is { } saved && MatchesStoredProof(saved, snapshot) || VerifyPartitionBaseline(snapshot);

    internal static bool VerifyKnownPartitionBaseline(Store db, SignedCoordinatorConfiguration snapshot) =>
        snapshot.Configuration is { Mode: Ready, Members: not null } configuration &&
        verified.Read(db, db.Get(Key)) is { } saved && (MatchesStoredProof(saved, snapshot) ||
            saved.History.Any(known => SameConfiguration(known, configuration)) && VerifyPartitionBaseline(snapshot));

    static bool MatchesStoredProof(VerifiedState saved, SignedCoordinatorConfiguration snapshot)
    {
        if (snapshot.Configuration is not { Mode: Ready, Members: not null } expected ||
            !SameConfiguration(saved.Local.State.Configuration, expected)) return false;
        try { return saved.SignedContent.Value == JsonSerializer.Serialize(snapshot, App.Json); }
        catch (Exception error) when (error is JsonException or InvalidOperationException) { return false; }
    }

    internal static bool IsKnownAuthoritySnapshot(Store db, SignedCoordinatorConfiguration snapshot) =>
        verified.Read(db, db.Get(Key)) is { History: { } history } &&
        history.Any(known => SameConfiguration(known, snapshot.Configuration));

    internal static bool HasStoredAuthorityRevision(Store db, SignedCoordinatorConfiguration latest, Guid revision) =>
        verified.Read(db, db.Get(Key)) is { } saved && MatchesStoredProof(saved, latest)
            ? saved.History.Any(known => known.Revision == revision)
            : HasAuthorityRevision(latest, latest.Configuration.Cluster, revision);

    internal static bool HasAuthorityRevision(SignedCoordinatorConfiguration? latest, string cluster, Guid revision, string? coordinator = null) =>
        latest?.Configuration.Cluster == cluster && Verify(latest, out var history) && history.Any(known =>
            known.Revision == revision && (coordinator is null || known.Coordinator == coordinator));
}

sealed partial class Store
{
    internal bool ChangeCoordinatorPartition(Func<string?, string?> change) => ChangeMeta(CoordinatorPartitionState.Key, change);
}
