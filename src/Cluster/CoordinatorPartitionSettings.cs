using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorPartitionSettingRequest(Guid Request, string Sender, string Scope, CoordinatorSettingEdit[] Edits);
internal sealed record SignedCoordinatorPartitionSettingRequest(CoordinatorPartitionSettingRequest Request, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorPartitionSettingsScope(CoordinatorPartitionObservation Observation, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorPartitionSettingsJournal(CoordinatorPartitionProof Proof, CoordinatorPartitionSettingsScope[] Scopes,
    CoordinatorPartitionSettingRequest[] Requests, byte[] Signature);
internal sealed record CoordinatorPartitionSettingsReceipt(Guid Snapshot, string Digest, Guid Revision, string Coordinator);
internal sealed record SignedCoordinatorPartitionSettingsReceipt(CoordinatorPartitionSettingsReceipt Receipt, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorPartitionSettingsReportIntent(Guid Revision, string Coordinator, string Reporter, string Digest);
internal sealed record SignedCoordinatorPartitionSettingsReport(CoordinatorPartitionSettingsReportIntent Intent, CoordinatorPartitionSettingsJournal Journal,
    byte[] Certificate, byte[] Signature);

internal static class CoordinatorPartitionSettings
{
    const string AuthorKey = "coordinator:partition-settings-authored";
    const string ReplicaKey = "coordinator:partition-settings-replica";
    const int JournalLimit = 8;
    const int RequestLimit = 64;
    sealed record Replica(Guid LocalSnapshot, CoordinatorPartitionSettingsJournal Journal);

    internal static CoordinatorPartitionProof? LocalView(Store db)
    {
        if (CoordinatorPartitionState.Load(db) is not { Observation: { } observation } proof ||
            CoordinatorState.LoadConfiguration(db) is not { Mode: CoordinatorState.Ready, SettingsHash: not null } authority ||
            authority.Revision != observation.Revision || !CoordinatorRolloutRuntime.CanRecoverCoordinator(db) || db.Get("left") == "1" ||
            CoordinatorUpdateState.BlocksClusterChanges(db) ||
            db.Self() is not { Removed: false } local || local.Id != observation.Observer || CoordinatorRevocations.Contains(db, local) ||
            !authority.Members.Any(member => member.Node == local.Id && member.Fingerprint == local.Cert) ||
            authority.Members.FirstOrDefault(member => member.Node == observation.Candidate) is not { } candidate ||
            CoordinatorRevocations.Contains(db, candidate.Node, candidate.Fingerprint)) return null;
        return proof;
    }

    internal static CoordinatorPartitionSettingsJournal? Active(Store db)
    {
        if (LocalView(db) is not { Observation: { } local } proof) return null;
        if (local.Observer == local.Candidate)
            return Pending(db).FirstOrDefault(journal => CoordinatorPartitionEdits.ScopeDigest(journal.Proof) == CoordinatorPartitionEdits.ScopeDigest(proof));
        return db.Get(ReplicaKey) is { } value && JsonSerializer.Deserialize<Replica>(value, App.Json) is { } replica &&
            replica.LocalSnapshot == local.Id && SameView(local, replica.Journal.Proof.Observation) ? replica.Journal : null;
    }

    internal static CoordinatorPartitionSettingsJournal[] Pending(Store db) => Parse(db.Get(AuthorKey));
    static CoordinatorPartitionSettingsJournal[] Parse(string? json) => json is null ? [] : JsonSerializer.Deserialize<CoordinatorPartitionSettingsJournal[]>(json, App.Json) ?? [];

    internal static CoordinatorPartitionSettingsJournal Append(Store db, X509Certificate2 identity,
        CoordinatorPartitionProof observed, CoordinatorPartitionSettingRequest request)
    {
        return db.WriteCoordinatorMetadata((read, write) =>
        {
            if (LocalView(db) is not { Observation: { } view } proof || view.Observer != view.Candidate ||
                view.Candidate != Certificate.Id(identity) || CoordinatorPartitionEdits.ScopeDigest(proof) != CoordinatorPartitionEdits.ScopeDigest(observed) ||
                request.Scope != CoordinatorPartitionEdits.ScopeDigest(proof) || !ValidRequest(view, request))
                throw new UnauthorizedAccessException("Связная часть для изменения настроек PNT изменилась.");
            var saved = Parse(read(AuthorKey));
            var old = saved.FirstOrDefault(item => item.Proof.Observation.Id == view.Id);
            var requests = old?.Requests ?? [];
            if (requests.SingleOrDefault(entry => entry.Request == request.Request) is { } duplicate)
            {
                if (CoordinatorClusterSettings.Digest(duplicate) != CoordinatorClusterSettings.Digest(request))
                    throw new UnauthorizedAccessException("Идентификатор принадлежит другой заявке настроек PNT.");
                return old!;
            }
            if (old is null && saved.Length >= JournalLimit || requests.Length >= RequestLimit)
                throw new IOException("Журнал настроек связной части заполнен и ждёт сверки.");
            var viewSettings = Settings(proof, requests);
            if (!CoordinatorClusterSettings.Fold(new(request.Request, request.Sender, null, request.Edits), viewSettings))
                throw new IOException("Настройка изменилась или конфликтует с настройками связной части.");
            requests = [.. requests, request];
            var journal = Sign(proof, old, requests, identity);
            write(AuthorKey, saved.Where(item => item != old).Append(journal).ToArray());
            return journal;
        });
    }

    internal static void RefreshScope(Store db, X509Certificate2 identity)
    {
        if (LocalView(db) is not { Observation: { } active } || active.Candidate != Certificate.Id(identity) ||
            Pending(db).All(value => value.Proof.Observation.Id != active.Id || SameView(value.Proof.Observation, active))) return;
        db.WriteCoordinatorMetadata((read, write) =>
        {
            var saved = Parse(read(AuthorKey));
            if (LocalView(db) is not { Observation: { } view } proof || view.Candidate != view.Observer || view.Candidate != Certificate.Id(identity) ||
                saved.FirstOrDefault(value => value.Proof.Observation.Id == view.Id) is not { } previous || SameView(previous.Proof.Observation, view)) return false;
            var updated = Sign(proof, previous, previous.Requests, identity);
            write(AuthorKey, saved.Select(value => value == previous ? updated : value).ToArray());
            return true;
        });
    }

    static CoordinatorPartitionSettingsJournal Sign(CoordinatorPartitionProof proof, CoordinatorPartitionSettingsJournal? prior,
        CoordinatorPartitionSettingRequest[] requests, X509Certificate2 identity)
    {
        var scopes = prior?.Scopes ?? [];
        var scope = CoordinatorPartitionEdits.ScopeDigest(proof);
        if (!scopes.Any(item => ScopeDigest(item, proof.Baseline) == scope))
            scopes = [.. scopes, new CoordinatorPartitionSettingsScope(proof.Observation, proof.Certificate, proof.Signature)];
        if (scopes.Length > RequestLimit) throw new IOException("Журнал связной части PNT ждёт сверки после изменения состава.");
        var journal = new CoordinatorPartitionSettingsJournal(proof, scopes, requests, CoordinatorMigration.Sign(Bytes(proof, scopes, requests), identity));
        CoordinatorClusterSettings.CheckWireSize(journal);
        return journal;
    }

    internal static bool AcceptReplica(Store db, CoordinatorPartitionSettingsJournal journal)
    {
        if (!Verify(db, journal)) return false;
        return db.WriteCoordinatorMetadata((read, write) =>
        {
            if (LocalView(db)?.Observation is not { } local || local.Candidate == local.Observer || !SameView(local, journal.Proof.Observation)) return false;
            if (read(ReplicaKey) is { } raw && JsonSerializer.Deserialize<Replica>(raw, App.Json) is { Journal: { } saved } replica)
            {
                var previous = saved.Proof.Observation;
                var incoming = journal.Proof.Observation;
                if (previous.Candidate == incoming.Candidate && previous.Revision == incoming.Revision)
                {
                    if (previous.Started > incoming.Started || previous.Id == incoming.Id && replica.LocalSnapshot != local.Id) return false;
                    if (previous.Id == incoming.Id)
                    {
                        var common = Math.Min(saved.Requests.Length, journal.Requests.Length);
                        if (!saved.Requests.Take(common).Select(CoordinatorClusterSettings.Digest)
                            .SequenceEqual(journal.Requests.Take(common).Select(CoordinatorClusterSettings.Digest))) return false;
                        if (saved.Requests.Length > journal.Requests.Length || saved.Requests.Length == journal.Requests.Length &&
                            CoordinatorPartitionEdits.ScopeDigest(saved.Proof) == CoordinatorPartitionEdits.ScopeDigest(journal.Proof)) return true;
                    }
                }
            }
            write(ReplicaKey, new Replica(local.Id, journal));
            return true;
        });
    }

    internal static bool Verify(Store db, CoordinatorPartitionSettingsJournal? journal)
    {
        if (journal is not { Proof.Observation: { } view, Proof.Baseline.Configuration.SettingsHash: not null,
                Scopes: { Length: > 0 and <= RequestLimit } scopes, Requests: { Length: > 0 and <= RequestLimit } requests } || view.Candidate != view.Observer ||
            !CoordinatorPartitionState.Verify(db, journal.Proof) || journal.Proof.Baseline.Configuration.Members.FirstOrDefault(member =>
                member.Node == view.Candidate) is not { } author || CoordinatorRevocations.Contains(db, author.Node, author.Fingerprint) ||
            requests.Any(request => request is null) || requests.Select(value => value.Request).Distinct().Count() != requests.Length ||
            scopes.Any(scope => scope?.Observation is not { } observed || observed.Id != view.Id || observed.Observer != view.Observer ||
                observed.Candidate != view.Candidate || observed.Revision != view.Revision || observed.Started != view.Started ||
                !CoordinatorPartitionState.Verify(db, ScopeProof(scope, journal.Proof.Baseline)))) return false;
        var views = new Dictionary<string, CoordinatorPartitionObservation>(StringComparer.Ordinal);
        foreach (var scope in scopes)
            if (!views.TryAdd(ScopeDigest(scope, journal.Proof.Baseline), scope.Observation)) return false;
        if (!views.ContainsKey(CoordinatorPartitionEdits.ScopeDigest(journal.Proof)) || requests.Any(request => request.Scope is null ||
                !views.TryGetValue(request.Scope, out var observed) || !ValidRequest(observed, request)) ||
            !CoordinatorMigration.Verify(Bytes(journal.Proof, scopes, requests), author.Node, author.Fingerprint, journal.Proof.Certificate, journal.Signature)) return false;
        try { _ = Settings(journal.Proof, requests); return true; }
        catch (InvalidDataException) { return false; }
    }

    internal static bool Remove(Store db, CoordinatorPartitionSettingsJournal journal) => db.WriteCoordinatorMetadata((read, write) =>
    {
        var view = journal.Proof.Observation;
        if (CoordinatorPartitionState.Load(db)?.Observation.Id == view.Id) return false;
        var old = Parse(read(AuthorKey));
        var saved = old.FirstOrDefault(item => item.Proof.Observation.Id == view.Id);
        if (saved is null || Digest(saved) != Digest(journal)) return false;
        write(AuthorKey, old.Where(item => item != saved).ToArray());
        return true;
    });

    internal static Dictionary<(string, string), CoordinatorSetting> Settings(CoordinatorPartitionProof proof,
        IEnumerable<CoordinatorPartitionSettingRequest> requests)
    {
        var values = CoordinatorClusterSettings.Materialize(proof.Baseline).ToDictionary(CoordinatorClusterSettings.Key);
        foreach (var request in requests)
            if (!CoordinatorClusterSettings.Fold(new(request.Request, request.Sender, null, request.Edits), values))
                throw new InvalidDataException("Повреждена история временных настроек PNT.");
        return values;
    }

    internal static string Digest(CoordinatorPartitionSettingsJournal journal) =>
        CoordinatorClusterSettings.Digest(new { Scope = CoordinatorPartitionEdits.ScopeDigest(journal.Proof),
            Scopes = journal.Scopes.Select(scope => ScopeDigest(scope, journal.Proof.Baseline)), journal.Requests });

    internal static bool ValidRequest(CoordinatorPartitionObservation view, CoordinatorPartitionSettingRequest? request) =>
        request is { Request: var id, Scope.Length: 64, Edits.Length: > 0 } && id != Guid.Empty &&
        view.Reachable.Contains(request.Sender, StringComparer.Ordinal) && CoordinatorClusterSettings.ValidEdits(request.Edits);

    internal static bool SameView(CoordinatorPartitionObservation left, CoordinatorPartitionObservation right) =>
        left.Cluster == right.Cluster && left.Revision == right.Revision && left.Candidate == right.Candidate && left.Reachable.SequenceEqual(right.Reachable);

    static CoordinatorPartitionProof ScopeProof(CoordinatorPartitionSettingsScope scope, SignedCoordinatorConfiguration baseline) =>
        new(scope.Observation, baseline, scope.Certificate, scope.Signature);

    static string ScopeDigest(CoordinatorPartitionSettingsScope scope, SignedCoordinatorConfiguration baseline) =>
        CoordinatorPartitionEdits.ScopeDigest(ScopeProof(scope, baseline));

    static byte[] Bytes(CoordinatorPartitionProof proof, CoordinatorPartitionSettingsScope[] scopes, CoordinatorPartitionSettingRequest[] requests) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-settings-journal-v1", Scope = CoordinatorPartitionEdits.ScopeDigest(proof),
            Scopes = scopes.Select(scope => ScopeDigest(scope, proof.Baseline)), Requests = requests }, App.Json);
}
