using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorTicketEvidence(string Kind, string Scope, string Subject, string Code,
    string? Previous = null, string? Proposed = null, string? Outcome = null);

internal sealed record CoordinatorTicket(Guid Id, string Cluster, Guid Authority, long AuthoritySequence, string Coordinator,
    long Version, CoordinatorTicketEvidence Evidence, long Created, long Updated, string? ClosedBy = null, string? Note = null);

internal sealed record SignedCoordinatorTicket(CoordinatorTicket Ticket, byte[] Certificate, byte[] Signature);

internal static partial class CoordinatorTickets
{
    internal const int PageSize = 64;
    internal const string Prefix = "coordinator:ticket:";
    internal const string Rollout = "rollout";
    internal const string Cold = "cold-migration";
    internal const string Tap = "tap";

    internal static CoordinatorTicket[] List(Store db)
    {
        string? cursor = null;
        var records = new List<CoordinatorTicket>();
        while (true)
        {
            var page = db.ReadCoordinatorTicketPage(cursor);
            records.AddRange(page.Select(row => row.Ticket));
            if (page.Length < PageSize) break;
            cursor = page[^1].Ticket.Id.ToString("N");
        }
        return records.OrderBy(row => row.ClosedBy is not null).ThenByDescending(row => row.Updated).ThenBy(row => row.Id).ToArray();
    }

    internal static SignedCoordinatorTicket[]? Published(Store db) =>
        db.ReadRecentCoordinatorTickets() is { Length: > 0 } records ? records : null;

    internal static void Accept(Store db, SignedCoordinatorTicket[]? incoming)
    {
        if (incoming is not { Length: > 0 and <= PageSize } || CoordinatorState.StoredTicketHistory(db) is not { } history) return;
        var candidates = incoming.Where(record => Valid(db, history, record)).ToArray();
        if (candidates.Length == 0) return;
        db.WriteCoordinatorMetadata((read, write) =>
        {
            // The authority can advance, but a concurrent revocation must also fence this write.
            if (CoordinatorState.StoredTicketHistory(db) is not { } currentHistory) return false;
            foreach (var record in candidates.Where(record => Valid(db, currentHistory, record)))
            {
                var ticket = record.Ticket;
                var key = Key(ticket.Id);
                var stored = Read(read(key))?.Ticket;
                if (stored is null || Advances(stored, ticket)) write(key, record);
            }
            return true;
        });
    }

    internal static void RecordAll(Func<string, string?> read, Action<string, object?> write, Store db,
        X509Certificate2 identity, CoordinatorConfiguration authority,
        IEnumerable<(CoordinatorTicketEvidence Evidence, bool Closed)> entries)
    {
        if (CoordinatorState.LocalTicketAuthority(db, identity, read(CoordinatorState.Key))?.Revision != authority.Revision)
            throw new UnauthorizedAccessException("Тикеты публикует только действующий координатор PNT.");
        foreach (var entry in entries)
        {
            var evidence = Canonical(entry.Evidence);
            var id = TicketId(authority.Cluster, evidence);
            var key = Key(id);
            var existing = Read(read(key))?.Ticket;
            if (existing is { ClosedBy: not null } || existing?.Evidence == evidence && !entry.Closed) continue;
            var ticket = New(authority, id, evidence, existing, entry.Closed ? authority.Coordinator : null, null);
            write(key, Sign(ticket, identity));
        }
    }

    internal static void RecordPartition(Func<string, string?> read, Action<string, object?> write, Store db,
        X509Certificate2 identity, CoordinatorConfiguration authority, CoordinatorPartitionRelayResult result,
        CoordinatorConfiguration? baseline = null) => RecordAll(read, write, db, identity, authority,
        result.Entries.Select(entry =>
        {
            var before = baseline?.Members.FirstOrDefault(member => member.Node == entry.Node)?.RelayEnabled;
            return (new CoordinatorTicketEvidence("partition-relay", $"{result.Candidate}/{result.Snapshot:N}", entry.Node,
                entry.Status, Flag(before), Flag(entry.Requested), Flag(entry.Current)),
                !entry.Status.EndsWith("-conflict", StringComparison.Ordinal));
        }));

    internal static void RecordTap(Func<string, string?> read, Action<string, object?> write, Store db,
        X509Certificate2 identity, CoordinatorTapMap map)
    {
        if (CoordinatorState.LocalTicketAuthority(db, identity, read(CoordinatorState.Key)) is not { } authority ||
            authority.Revision != map.Authority) throw new UnauthorizedAccessException("Карта TAP относится к другой ревизии координатора.");
        var open = db.ReadOpenCoordinatorTickets().Where(row => row.Ticket.Evidence.Kind == Tap).ToArray();
        RecordAll(read, write, db, identity, authority, TapEvidence(map, open));
        foreach (var row in open.Where(row => SourceCleared(row.Ticket, null, null, map)))
        {
            var ticket = row.Ticket;
            write(Key(ticket.Id), Sign(New(authority, ticket.Id, ticket.Evidence, ticket, authority.Coordinator,
                "Координатор подтвердил новую карту TAP."), identity));
        }
    }

    internal static void Refresh(Store db, X509Certificate2 identity)
    {
        var authority = CoordinatorState.Load(db)?.Configuration;
        if (authority is null || authority.Coordinator != Certificate.Id(identity)) return;
        db.WriteCoordinatorMetadata((read, write) =>
        {
            if (CoordinatorState.LocalTicketAuthority(db, identity, read(CoordinatorState.Key)) is not { } current) return false;
            var rollout = CoordinatorRolloutState.Load(db);
            var cold = CoordinatorColdMigration.Load(db);
            var map = CoordinatorTap.Published(db, current)?.Map;
            var open = db.ReadOpenCoordinatorTickets();
            var candidates = new List<(CoordinatorTicketEvidence Evidence, bool Closed)>();
            if (rollout is not null)
            {
                foreach (var member in rollout.Members.Where(member => member.Status == CoordinatorRolloutState.Skipped))
                    candidates.Add((new(Rollout, rollout.Id.ToString("N"), member.Node, "update-rollback",
                        Proposed: rollout.Release, Outcome: "Узел требует подтверждённого восстановления."), false));
            }
            if (cold is not null)
            {
                foreach (var member in cold.Members.Where(member => member.Phase == "failed"))
                    candidates.Add((new(Cold, cold.Id.ToString("N"), member.Entry.Node, "cold-install-failed",
                        Proposed: cold.Release, Outcome: "Координатор ждёт подтверждения запуска новой службы."), false));
            }
            if (map is not null) candidates.AddRange(TapEvidence(map, open));
            RecordAll(read, write, db, identity, current, candidates);
            foreach (var row in open.Where(row => row.Ticket.Evidence.Kind is Rollout or Cold or Tap))
            {
                var ticket = row.Ticket;
                if (!SourceCleared(ticket, rollout, cold, map)) continue;
                write(Key(ticket.Id), Sign(New(current, ticket.Id, ticket.Evidence, ticket, current.Coordinator,
                    "Координатор подтвердил устранение ограничения."), identity));
            }
            return true;
        });
    }

    static IEnumerable<(CoordinatorTicketEvidence Evidence, bool Closed)> TapEvidence(CoordinatorTapMap map, SignedCoordinatorTicket[] open)
    {
        var prefix = $"{map.Config.Id}/{map.Authority:N}/{map.Generation}";
        foreach (var node in map.Unassigned)
        {
            if (open.Any(row => row.Ticket.Evidence is { Kind: Tap } evidence && evidence.Subject == node)) continue;
            var previous = map.Changes.FirstOrDefault(change => change.Node == node)?.Previous;
            yield return (new(Tap, prefix, node, "tap-address-exhausted", Previous: Address(map.Config.Subnet, previous),
                Outcome: "Нет свободного адреса в настроенной подсети TAP."), false);
        }
        foreach (var change in map.Changes.Where(change => change.Current.HasValue))
            yield return (new(Tap, prefix, change.Node, "tap-address-reassigned", Address(map.Config.Subnet, change.Previous),
                Outcome: Address(map.Config.Subnet, change.Current)), true);
    }

    static bool SourceCleared(CoordinatorTicket ticket, CoordinatorRolloutPlan? rollout, ColdMigrationPlan? cold, CoordinatorTapMap? map) =>
        ticket.Evidence.Kind switch
        {
            Rollout => rollout?.Id.ToString("N") == ticket.Evidence.Scope && rollout.Members.Any(member =>
                member.Node == ticket.Evidence.Subject && member.Status == CoordinatorRolloutState.Updated),
            Cold => cold?.Id.ToString("N") == ticket.Evidence.Scope && cold.Members.Any(member =>
                member.Entry.Node == ticket.Evidence.Subject && member.Phase == "verified"),
            Tap => map is not null && (!map.Config.Enabled || !map.Unassigned.Contains(ticket.Evidence.Subject, StringComparer.Ordinal)),
            _ => true
        };

    static SignedCoordinatorTicket Resolve(Store db, X509Certificate2 identity, CoordinatorTicketIntent intent) =>
        db.WriteCoordinatorMetadata((read, write) =>
        {
            if (CoordinatorState.LocalTicketAuthority(db, identity, read(CoordinatorState.Key)) is not { } current ||
                current.Revision != intent.Authority || current.Cluster != intent.Cluster || current.Coordinator != intent.Coordinator ||
                current.Members.FirstOrDefault(member => member.Node == intent.Administrator) is not { } administrator ||
                db.Resolve(administrator.Node)?.Cert != administrator.Fingerprint)
                throw new UnauthorizedAccessException("Действующая ревизия координатора изменилась.");
            if (Read(read(Key(intent.Ticket))) is not { Ticket: { } ticket } previous)
                throw new IOException("Тикет координатора PNT не найден.");
            if (ticket.ClosedBy == intent.Administrator && ticket.Version == intent.Expected + 1 && ticket.Note == intent.Note)
                return previous;
            if (ticket.Version != intent.Expected || ticket.ClosedBy is not null)
                throw new InvalidOperationException("Тикет уже изменился. Получите его актуальное состояние.");
            if (!SourceCleared(ticket, CoordinatorRolloutState.Load(db), CoordinatorColdMigration.Load(db), CoordinatorTap.Published(db, current)?.Map))
                throw new IOException("Устраните причину через соответствующее управление обновлением или TAP. Координатор закроет тикет после проверки.");

            var result = Sign(New(current, ticket.Id, ticket.Evidence, ticket, intent.Administrator, intent.Note), identity);
            write(Key(ticket.Id), result);
            return result;
        });

    static CoordinatorTicket New(CoordinatorConfiguration authority, Guid id, CoordinatorTicketEvidence evidence,
        CoordinatorTicket? previous, string? closedBy, string? note)
    {
        var now = Math.Max(App.Now, previous?.Updated ?? 0);
        return new(id, authority.Cluster, authority.Revision, authority.Sequence, authority.Coordinator,
            checked((previous?.Version ?? 0) + 1), evidence, previous?.Created ?? now, now, closedBy, note);
    }

    static SignedCoordinatorTicket Sign(CoordinatorTicket ticket, X509Certificate2 identity) =>
        new(ticket, identity.RawData, CoordinatorMigration.Sign(TicketBytes(ticket), identity));

    static bool Valid(Store db, IReadOnlyDictionary<Guid, CoordinatorConfiguration> history, SignedCoordinatorTicket? row,
        bool knownByCurrentCoordinator = false)
    {
        if (row is not { Ticket: { Evidence: { } evidence } ticket } || ticket.Id == Guid.Empty || ticket.Version is <= 0 or long.MaxValue ||
            ticket.Created <= 0 || ticket.Updated < ticket.Created || !ValidEvidence(evidence) ||
            ticket.Id != TicketId(ticket.Cluster, evidence) || ticket.Note is { Length: > 500 } ||
            !history.TryGetValue(ticket.Authority, out var authority) || authority.Sequence != ticket.AuthoritySequence ||
            authority.Cluster != ticket.Cluster || authority.Coordinator != ticket.Coordinator ||
            ticket.ClosedBy is not null && !authority.Members.Any(member => member.Node == ticket.ClosedBy)) return false;
        var signer = authority.Members.Single(member => member.Node == authority.Coordinator);
        return (knownByCurrentCoordinator || !CoordinatorRevocations.Contains(db, signer.Node, signer.Fingerprint)) &&
            CoordinatorMigration.Verify(TicketBytes(ticket), signer.Node, signer.Fingerprint, row.Certificate, row.Signature);
    }

    static bool Advances(CoordinatorTicket previous, CoordinatorTicket next) =>
        previous.Id == next.Id && previous.Cluster == next.Cluster &&
        (previous.ClosedBy is null || next.ClosedBy is not null) &&
        (next.AuthoritySequence > previous.AuthoritySequence ||
            next.AuthoritySequence == previous.AuthoritySequence && next.Version > previous.Version);

    internal static bool ValidCursor(string? value) => value is null || value is { Length: 32 } && value.All(char.IsAsciiHexDigitLower);

    static string Key(Guid id) => Prefix + id.ToString("N");
    static SignedCoordinatorTicket? Read(string? value) => value is null ? null : JsonSerializer.Deserialize<SignedCoordinatorTicket>(value, App.Json);
    static string? Flag(bool? enabled) => enabled is null ? null : enabled.Value ? "enabled" : "disabled";
    static string? Address(string subnet, int? octet) => octet is null ? null : $"{subnet[..(subnet.LastIndexOf('.') + 1)]}{octet}";

    static CoordinatorTicketEvidence Canonical(CoordinatorTicketEvidence evidence)
    {
        evidence = evidence with { Previous = Limit(evidence.Previous), Proposed = Limit(evidence.Proposed), Outcome = Limit(evidence.Outcome) };
        if (!ValidEvidence(evidence)) throw new ArgumentException("Некорректное описание расхождения PNT.");
        return evidence;
    }

    static string? Limit(string? value) => value is { Length: > 500 } ? value[..500] : value;

    static bool ValidEvidence(CoordinatorTicketEvidence evidence) =>
        Label(evidence.Kind, 48) && Label(evidence.Scope, 160) && Label(evidence.Subject, 160) && Label(evidence.Code, 64) &&
        evidence.Previous is not { Length: > 500 } && evidence.Proposed is not { Length: > 500 } && evidence.Outcome is not { Length: > 500 };

    static bool Label(string? value, int limit) => value is { Length: > 0 } && value.Length <= limit && !value.Any(char.IsControl);

    static Guid TicketId(string cluster, CoordinatorTicketEvidence evidence) => new(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
        new { Cluster = cluster, evidence.Kind, evidence.Scope, evidence.Subject }, App.Json)).AsSpan(0, 16));

    static byte[] TicketBytes(CoordinatorTicket ticket) => JsonSerializer.SerializeToUtf8Bytes(
        new { Purpose = "pnt-coordinator-ticket-v1", Ticket = ticket }, App.Json);
}

internal static partial class CoordinatorState
{
    internal static bool TicketHistory(SignedCoordinatorConfiguration authority, out IReadOnlyDictionary<Guid, CoordinatorConfiguration> result)
    {
        result = new Dictionary<Guid, CoordinatorConfiguration>();
        if (!Verify(authority, out var history)) return false;
        result = TicketHistory(history);
        return true;
    }

    internal static IReadOnlyDictionary<Guid, CoordinatorConfiguration>? StoredTicketHistory(Store db) =>
        verified.Read(db, db.Get(Key)) is { History: { } history } ? TicketHistory(history.Select(CopyConfiguration).ToArray()) : null;

    static IReadOnlyDictionary<Guid, CoordinatorConfiguration> TicketHistory(CoordinatorConfiguration[] history)
    {
        var records = history.ToDictionary(value => value.Revision);
        if (history[0] is { Sequence: 2, Mode: Ready, Previous: { } audit } ready)
            records.Add(audit, ready with { Sequence = 1, Mode = Audit, Revision = audit, Previous = null });
        return records;
    }

    internal static CoordinatorConfiguration? LocalTicketAuthority(Store db, X509Certificate2 identity, string? saved)
    {
        if (verified.Read(db, saved)?.Local is not { Activated: true, State.Configuration: { } current } || current.Cluster != db.Get("cluster") ||
            current.Coordinator != Certificate.Id(identity) || db.Get("left") == "1" ||
            db.Resolve(current.Coordinator) is not { } own || db.Get("self") != own.Id || Certificate.Fingerprint(identity) != own.Cert)
            return null;
        return current.Members.Any(member => member.Node == own.Id && member.Fingerprint == own.Cert) ? CopyConfiguration(current) : null;
    }
}

sealed partial class Store
{
    internal SignedCoordinatorTicket[] ReadCoordinatorTicketPage(string? after)
    {
        if (!CoordinatorTickets.ValidCursor(after)) throw new ArgumentException("Некорректная позиция списка тикетов.");
        if (remote is not null) return remote.Call<SignedCoordinatorTicket[]>(nameof(ReadCoordinatorTicketPage), after);
        return TicketRows("ORDER BY k LIMIT $limit", after);
    }

    internal SignedCoordinatorTicket[] ReadRecentCoordinatorTickets() =>
        TicketRows("ORDER BY json_extract(v, '$.ticket.updated') DESC, k LIMIT $limit");

    internal SignedCoordinatorTicket[] ReadOpenCoordinatorTickets() =>
        TicketRows("AND json_extract(v, '$.ticket.closedBy') IS NULL ORDER BY k");

    SignedCoordinatorTicket[] TicketRows(string tail, string? after = null)
    {
        using var connection = OpenRead();
        using var query = connection.CreateCommand();
        query.CommandText = "SELECT v FROM meta WHERE k > $after AND k < $end " + tail;
        query.Parameters.AddWithValue("$after", CoordinatorTickets.Prefix + after);
        query.Parameters.AddWithValue("$end", "coordinator:ticket;");
        if (tail.Contains("$limit", StringComparison.Ordinal)) query.Parameters.AddWithValue("$limit", CoordinatorTickets.PageSize);
        using var reader = query.ExecuteReader();
        var rows = new List<SignedCoordinatorTicket>();
        while (reader.Read())
            if (JsonSerializer.Deserialize<SignedCoordinatorTicket>(reader.GetString(0), App.Json) is { } ticket) rows.Add(ticket);
        return [.. rows];
    }
}
