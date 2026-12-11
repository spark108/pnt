using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorPartitionRankOperation(Guid Id, long Sequence, string Previous, CoordinatorPriorityMove Move);
internal sealed record SignedCoordinatorPartitionRankOperation(CoordinatorPartitionRankOperation Operation, byte[] Signature);
internal sealed record CoordinatorPartitionRankSlice(CoordinatorPartitionObservation Observation, byte[] Certificate, byte[] Signature,
    SignedCoordinatorPartitionRankOperation[] Operations);
internal sealed record CoordinatorPartitionRankBundle(SignedCoordinatorConfiguration Baseline, CoordinatorPartitionRankSlice[] Scopes);

internal static class CoordinatorPartitionRankState
{
    internal const string JournalKey = "coordinator:partition-rank";
    internal const string ReplicaKey = "coordinator:partition-rank-replica";
    const int MaxEpisodes = 8;
    const int MaxScopes = 8;
    const int MaxOperations = 64;
    sealed record Replica(Guid LocalSnapshot, CoordinatorPartitionRankBundle Bundle);

    internal static CoordinatorPartitionRankBundle Append(Store db, X509Certificate2 identity, Guid snapshot, Guid revision,
        Guid operation, string expectedScope, CoordinatorPriorityMove move)
    {
        if (operation == Guid.Empty || move is null) throw new ArgumentException("Укажите изменение приоритета узла PNT.");
        CoordinatorPartitionRankBundle? result = null;
        db.ChangeCoordinatorPartitionRank(false, old =>
        {
            var own = Certificate.Id(identity);
            if (CoordinatorPartitionEdits.LocalView(db, requireRelay: false) is not { Observation: { } view } proof ||
                view.Id != snapshot || view.Revision != revision || view.Observer != own || view.Candidate != own ||
                expectedScope != CoordinatorPartitionEdits.ScopeDigest(proof) || db.Self() is not { Removed: false } local ||
                local.Id != own || local.Cert != Certificate.Fingerprint(identity))
                throw new UnauthorizedAccessException("Изменять приоритеты может только текущий координатор связной части PNT.");
            if (!AllowedMove(proof, move) || new[] { move.Node, move.After, move.Before }.Any(node =>
                CoordinatorRevocations.Contains(db, node, proof.Baseline.Configuration.Members.First(member => member.Node == node).Fingerprint)))
                throw new ArgumentException("Изменение требует трёх разных подтверждённо доступных участников этой части PNT.");

            var saved = ReadEpisodes(old);
            var episode = Array.FindIndex(saved, bundle => Observation(bundle).Id == snapshot);
            var existing = episode < 0 ? new CoordinatorPartitionRankBundle(proof.Baseline, []) : saved[episode];
            var operations = Operations(existing).ToArray();
            if (operations.FirstOrDefault(entry => entry.Id == operation) is { } duplicate)
            {
                if (duplicate.Move != move) throw new UnauthorizedAccessException("Операция уже закреплена за другим изменением приоритета PNT.");
                result = existing;
                return null;
            }

            var scope = Array.FindIndex(existing.Scopes, value => ScopeDigest(existing.Baseline, value) == expectedScope);
            if ((episode < 0 && saved.Length >= MaxEpisodes) || (scope < 0 && existing.Scopes.Length >= MaxScopes) || operations.Length >= MaxOperations)
                throw new IOException("Журнал приоритетов PNT заполнен. Дождитесь сверки с действующим координатором.");
            var ordered = ProjectBundle(existing);
            if (ordered is null || !TryScopedMove(ordered, view.Reachable, move, out _))
                throw new ArgumentException("Укажите соседние позиции, сохраняющие приоритет родительских узлов PNT.");

            var slice = scope < 0 ? new CoordinatorPartitionRankSlice(view, proof.Certificate, proof.Signature, []) : existing.Scopes[scope];
            var previous = slice.Operations.Length == 0 ? expectedScope : Hash(OperationBytes(expectedScope, slice.Operations[^1].Operation));
            var record = new CoordinatorPartitionRankOperation(operation, operations.Length + 1L, previous, move);
            var signed = new SignedCoordinatorPartitionRankOperation(record, CoordinatorMigration.Sign(OperationBytes(expectedScope, record), identity));
            slice = slice with { Operations = [.. slice.Operations, signed] };
            var scopes = scope < 0 ? [.. existing.Scopes, slice] : existing.Scopes.Select((value, index) => index == scope ? slice : value).ToArray();
            result = existing with { Scopes = scopes.OrderBy(value => ScopeDigest(existing.Baseline, value), StringComparer.Ordinal).ToArray() };
            if (episode < 0) saved = [.. saved, result];
            else saved[episode] = result;
            return JsonSerializer.Serialize(saved, App.Json);
        });
        return result!;
    }

    internal static CoordinatorPartitionRankBundle? Active(Store db)
    {
        if (CoordinatorPartitionEdits.LocalView(db, requireRelay: false) is not { Observation: { } view }) return null;
        if (view.Observer == view.Candidate)
            return ReadEpisodes(db.Get(JournalKey)).FirstOrDefault(bundle => Observation(bundle).Id == view.Id);
        return ReadReplica(db.Get(ReplicaKey)) is { } saved && saved.LocalSnapshot == view.Id &&
            saved.Bundle.Scopes.Any(slice => CoordinatorPartitionEdits.SameView(view, slice.Observation)) ? saved.Bundle : null;
    }

    internal static CoordinatorMember[]? Project(Store db) => Active(db) is { } bundle ? ProjectBundle(bundle) : null;

    internal static CoordinatorPartitionRankBundle? Pending(Store db)
    {
        var open = CoordinatorPartitionState.Load(db)?.Observation.Id;
        return ReadEpisodes(db.Get(JournalKey)).FirstOrDefault(bundle => Observation(bundle).Id != open);
    }

    internal static bool AcceptReplica(Store db, CoordinatorPartitionRankBundle incoming)
    {
        if (!Verify(db, incoming)) return false;
        var accepted = false;
        db.ChangeCoordinatorPartitionRank(true, old =>
        {
            var proposed = Observation(incoming);
            if (CoordinatorPartitionEdits.LocalView(db, requireRelay: false) is not { Observation: { } view } || view.Observer == view.Candidate ||
                !incoming.Scopes.Any(slice => CoordinatorPartitionEdits.SameView(view, slice.Observation))) return null;
            if (ReadReplica(old) is { } saved)
            {
                var prior = Observation(saved.Bundle);
                if (prior.Id == proposed.Id && saved.LocalSnapshot != view.Id) return null;
                if (prior.Candidate == proposed.Candidate && prior.Revision == proposed.Revision &&
                    (prior.Started > proposed.Started || prior.Started == proposed.Started && prior.Id != proposed.Id)) return null;
                if (prior.Id == proposed.Id)
                {
                    var known = Entries(saved.Bundle).ToArray();
                    var next = Entries(incoming).ToArray();
                    var common = Math.Min(known.Length, next.Length);
                    if (!known.Take(common).Select(entry => (entry.Operation, entry.Scope))
                        .SequenceEqual(next.Take(common).Select(entry => (entry.Operation, entry.Scope)))) return null;
                    if (known.Length >= next.Length)
                    {
                        accepted = true;
                        return null;
                    }
                }
            }
            accepted = true;
            return JsonSerializer.Serialize(new Replica(view.Id, incoming), App.Json);
        });
        return accepted;
    }

    internal static bool Verify(Store db, CoordinatorPartitionRankBundle? bundle)
    {
        if (!ValidShape(bundle)) return false;
        var initial = Observation(bundle!);
        string? previousScope = null;
        foreach (var slice in bundle!.Scopes)
        {
            var proof = Proof(bundle.Baseline, slice);
            var view = slice.Observation;
            if (view.Id != initial.Id || view.Observer != initial.Observer || view.Started != initial.Started ||
                view.StorageSnapshot != initial.StorageSnapshot || !CoordinatorPartitionState.Verify(db, proof) ||
                CoordinatorPartitionEdits.IssuerRevoked(db, proof)) return false;
            var scope = CoordinatorPartitionEdits.ScopeDigest(proof);
            if (previousScope is not null && string.CompareOrdinal(previousScope, scope) >= 0) return false;
            previousScope = scope;
            var previous = scope;
            var sequence = 0L;
            try
            {
                using var cert = X509CertificateLoader.LoadCertificate(slice.Certificate);
                using var key = cert.GetECDsaPublicKey();
                if (key is null) return false;
                foreach (var entry in slice.Operations)
                {
                    var operation = entry.Operation;
                    if (operation.Previous != previous || operation.Sequence <= sequence || !AllowedMove(proof, operation.Move)) return false;
                    var bytes = OperationBytes(scope, operation);
                    if (!key.VerifyData(bytes, entry.Signature, HashAlgorithmName.SHA256)) return false;
                    previous = Hash(bytes);
                    sequence = operation.Sequence;
                }
            }
            catch (CryptographicException) { return false; }
        }
        var operations = Operations(bundle).ToArray();
        return operations.Length <= MaxOperations && operations.Select(entry => entry.Id).Distinct().Count() == operations.Length &&
            operations.Select(entry => entry.Sequence).SequenceEqual(Enumerable.Range(1, operations.Length).Select(index => (long)index)) &&
            ProjectBundle(bundle) is not null;
    }

    internal static string Digest(CoordinatorPartitionRankBundle bundle) => Hash(JsonSerializer.SerializeToUtf8Bytes(new
    {
        Purpose = "pnt-partition-rank-bundle-v1", Scopes = bundle.Scopes.Select(slice =>
            Hash(OperationBytes(ScopeDigest(bundle.Baseline, slice), slice.Operations[^1].Operation))).ToArray()
    }, App.Json));

    internal static bool Acknowledge(Store db, CoordinatorPartitionRankBundle bundle)
    {
        if (!ValidShape(bundle)) return false;
        var id = Observation(bundle).Id;
        var digest = Digest(bundle);
        return db.ChangeCoordinatorPartitionRank(false, old =>
        {
            var episodes = ReadEpisodes(old);
            if (CoordinatorPartitionState.Load(db)?.Observation.Id == id ||
                episodes.FirstOrDefault(value => Observation(value).Id == id) is not { } exact || Digest(exact) != digest) return null;
            return JsonSerializer.Serialize(episodes.Where(value => Observation(value).Id != id), App.Json);
        });
    }

    internal static CoordinatorPartitionObservation Observation(CoordinatorPartitionRankBundle bundle) => bundle.Scopes[0].Observation;

    internal static IEnumerable<CoordinatorPartitionRankOperation> Operations(CoordinatorPartitionRankBundle bundle) =>
        Entries(bundle).Select(value => value.Operation);

    static IEnumerable<(CoordinatorPartitionRankOperation Operation, string Scope, string[] Reachable)> Entries(CoordinatorPartitionRankBundle bundle) =>
        bundle.Scopes.SelectMany(slice =>
        {
            var scope = ScopeDigest(bundle.Baseline, slice);
            return slice.Operations.Select(value => (value.Operation, scope, slice.Observation.Reachable));
        }).OrderBy(value => value.Operation.Sequence);

    static CoordinatorMember[]? ProjectBundle(CoordinatorPartitionRankBundle bundle)
    {
        var members = bundle.Baseline.Configuration.Members.OrderByDescending(member => member.Priority).ToArray();
        foreach (var entry in Entries(bundle))
        {
            if (!TryScopedMove(members, entry.Reachable, entry.Operation.Move, out var reordered)) return null;
            members = reordered;
        }
        return members;
    }

    static bool TryScopedMove(CoordinatorMember[] members, string[] reachable, CoordinatorPriorityMove move, out CoordinatorMember[] reordered)
    {
        var scope = reachable.ToHashSet(StringComparer.Ordinal);
        var selection = members.Where(member => scope.Contains(member.Node)).ToList();
        reordered = members;
        var source = selection.FindIndex(member => member.Node == move.Node);
        if (source < 0) return false;
        var moving = selection[source];
        selection.RemoveAt(source);
        var after = selection.FindIndex(member => member.Node == move.After);
        if (after < 0 || after + 1 >= selection.Count || selection[after + 1].Node != move.Before) return false;
        selection.Insert(after + 1, moving);

        var next = new CoordinatorMember[members.Length];
        var slot = 0;
        for (var i = 0; i < members.Length; i++)
            next[i] = scope.Contains(members[i].Node) ? selection[slot++] with { Priority = members[i].Priority } : members[i];
        var priorities = next.ToDictionary(member => member.Node, member => member.Priority, StringComparer.Ordinal);
        if (next.Any(member => member.Parent is { } parent && priorities[parent] <= member.Priority)) return false;
        reordered = next;
        return true;
    }

    static bool AllowedMove(CoordinatorPartitionProof proof, CoordinatorPriorityMove move)
    {
        var reachable = proof.Observation.Reachable;
        return move.Node != move.After && move.Node != move.Before && move.After != move.Before &&
            reachable.Contains(move.Node, StringComparer.Ordinal) && reachable.Contains(move.After, StringComparer.Ordinal) &&
            reachable.Contains(move.Before, StringComparer.Ordinal);
    }

    static CoordinatorPartitionProof Proof(SignedCoordinatorConfiguration baseline, CoordinatorPartitionRankSlice slice) =>
        new(slice.Observation, baseline, slice.Certificate, slice.Signature);

    static string ScopeDigest(SignedCoordinatorConfiguration baseline, CoordinatorPartitionRankSlice slice) =>
        CoordinatorPartitionEdits.ScopeDigest(Proof(baseline, slice));

    static byte[] OperationBytes(string scope, CoordinatorPartitionRankOperation operation) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-rank-edit-v1", Scope = scope, Operation = operation }, App.Json);

    static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    static bool ValidShape(CoordinatorPartitionRankBundle? bundle) =>
        bundle is { Baseline.Configuration: not null, Scopes: { Length: > 0 and <= MaxScopes } scopes } && scopes.All(slice =>
            slice is { Observation: { Id: var id, Observer: { } observer, Candidate: { } candidate, Reachable: not null },
                Certificate: not null, Signature: not null, Operations: { Length: > 0 and <= MaxOperations } operations } &&
            id != Guid.Empty && observer == candidate && operations.All(entry =>
                entry is { Operation: { Id: var operation, Sequence: > 0, Previous.Length: 64, Move: not null }, Signature.Length: > 0 and <= 256 } && operation != Guid.Empty));

    static CoordinatorPartitionRankBundle[] ReadEpisodes(string? value) => value is null ? [] :
        JsonSerializer.Deserialize<CoordinatorPartitionRankBundle[]>(value, App.Json) is { Length: <= MaxEpisodes } bundles && bundles.All(ValidShape)
            ? bundles : throw new InvalidDataException("Сохранённый журнал приоритетов части PNT повреждён.");

    static Replica? ReadReplica(string? value) => value is null ? null :
        JsonSerializer.Deserialize<Replica>(value, App.Json) is { LocalSnapshot: var snapshot } replica && snapshot != Guid.Empty && ValidShape(replica.Bundle)
            ? replica : throw new InvalidDataException("Сохранённая копия журнала приоритетов части PNT повреждена.");
}

sealed partial class Store
{
    internal bool ChangeCoordinatorPartitionRank(bool replica, Func<string?, string?> change) =>
        ChangeMeta(replica ? CoordinatorPartitionRankState.ReplicaKey : CoordinatorPartitionRankState.JournalKey, change);
}
