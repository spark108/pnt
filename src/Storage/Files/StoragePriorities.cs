using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Transport;
using Pnt.Web;

namespace Pnt.Storage;

internal enum StoragePriority { Low, Medium, High, System }

internal record StoragePriorityChange(Guid Area, StorageJournalCursor Cursor, long Clock, StoragePriority Priority, Guid[] Entries);
internal record StoragePriorityOperation(StoragePriorityChange Change, byte[] Proof)
{
    internal const int BatchSize = 64;

    static byte[] Payload(StoragePriorityChange change) =>
        JsonSerializer.SerializeToUtf8Bytes(change, App.Json);

    internal static StoragePriorityOperation Sign(StoragePriorityChange change, X509Certificate2 identity)
    {
        using var signer = identity.GetECDsaPrivateKey() ?? throw new CryptographicException("Сертификат PNT не поддерживает подпись Storage.");
        return new(change, signer.SignData(Payload(change), HashAlgorithmName.SHA256));
    }

    internal bool Verify(Node member, byte[] certificate)
    {
        if (Change?.Cursor?.Author != member.Id || Proof is not { Length: > 0 and <= 256 } ||
            certificate is not { Length: > 0 and <= 4096 }) return false;
        using var identity = X509CertificateLoader.LoadCertificate(certificate);
        using var signer = identity.GetECDsaPublicKey();
        return Certificate.Id(identity) == member.Id && Certificate.Fingerprint(identity) == member.Cert &&
            signer?.VerifyData(Payload(Change!), Proof, HashAlgorithmName.SHA256) == true;
    }
}

internal record StoragePriorityPage(StoragePriorityOperation[] Records, byte[]? Certificate);

internal sealed partial class StorageMetadata
{
    internal void InitializePriorities() => Execute("""
        CREATE TABLE IF NOT EXISTS vfs_entry_priorities(
          area TEXT NOT NULL REFERENCES vfs_areas(id) ON DELETE CASCADE,
          entry TEXT NOT NULL, priority INTEGER NOT NULL CHECK(priority BETWEEN 0 AND 3),
          clock INTEGER NOT NULL, author TEXT NOT NULL, PRIMARY KEY(area,entry)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS vfs_entry_priorities_clock ON vfs_entry_priorities(area,clock);
        CREATE TABLE IF NOT EXISTS vfs_priority_journal(
          area TEXT NOT NULL REFERENCES vfs_areas(id) ON DELETE CASCADE, author TEXT NOT NULL, epoch TEXT NOT NULL,
          sequence INTEGER NOT NULL, clock INTEGER NOT NULL, body TEXT NOT NULL, proof BLOB NOT NULL,
          PRIMARY KEY(area,author,epoch,sequence)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS vfs_priority_journal_clock ON vfs_priority_journal(area,clock);
        """);

    internal StoragePriority Priority(Guid area, Guid entry)
    {
        using var command = Query("SELECT priority FROM vfs_entry_priorities WHERE area=$area AND entry=$entry",
            ("$area", Id(area)), ("$entry", Id(entry)));
        return command.ExecuteScalar() is long value ? (StoragePriority)value : StoragePriority.Medium;
    }

    internal StoragePriority BlockPriority(StorageBlockId block)
    {
        using var command = Query("""
            SELECT max(coalesce(p.priority,$medium)) FROM vfs_parts b
              JOIN vfs_versions v ON v.id=b.version JOIN vfs_entries e ON e.id=v.entry
              LEFT JOIN vfs_entry_priorities p ON p.area=e.area AND p.entry=e.id
            WHERE b.hash=$hash AND e.area=$area
            """, ("$hash", block.Hash), ("$area", Id(block.Domain)), ("$medium", (int)StoragePriority.Medium));
        return command.ExecuteScalar() is long value ? (StoragePriority)value : StoragePriority.Low;
    }

    internal bool HasDraftReference(StorageBlockId block)
    {
        using var command = Query("""
            SELECT 1 FROM vfs_draft_parts p JOIN vfs_drafts d ON d.id=p.draft
            WHERE d.area=$area AND p.hash=$hash LIMIT 1
            """, ("$area", Id(block.Domain)), ("$hash", block.Hash));
        return command.ExecuteScalar() is not null;
    }

    internal void MarkSystemPriority(StorageEntry entry)
    {
        if (entry.Area != SystemArea || entry.Directory || entry.Deleted) throw new ArgumentException("Указан неверный системный файл.");
        ApplyPriority(entry.Area, entry.Id, StoragePriority.System, 1, "system");
    }

    internal void MarkPublishedDistributionPriorities()
    {
        var paths = Read("SELECT name,path FROM vfs_distribution ORDER BY path", row => (Name: row.GetString(0), Path: row.GetString(1)))
            .Where(file => StorageFileSystem.SystemPriorityComponent(file.Name)).Select(file => file.Path).Distinct();
        foreach (var path in paths)
        {
            try
            {
                var entry = Resolve(SystemArea, StoragePath.Parse(path));
                if (!entry.Directory) MarkSystemPriority(entry);
            }
            catch (Exception error) when (error is ArgumentException or FileNotFoundException) { }
        }
    }

    internal void RecordCreatedPriority(StorageEntry entry, X509Certificate2? identity)
    {
        if (entry.Area == SystemArea || entry.Parent is not { } parent) return;
        var priority = Priority(entry.Area, parent);
        // An absent row means Medium permanently. It is never read through the parent after creation.
        if (priority != StoragePriority.Medium) RecordPriority(entry.Area, [entry.Id], priority, identity);
    }

    internal void SetPriority(StorageEntry entry, StoragePriority priority, bool recursive, X509Certificate2? identity)
    {
        if (entry.Area == SystemArea || entry.Parent is null)
            throw new UnauthorizedAccessException("Изменение приоритета зарезервировано за службой PNT.");
        if (entry.Deleted) throw new FileNotFoundException("Объект PNT Storage удалён.");
        if (priority is not (StoragePriority.Low or StoragePriority.Medium or StoragePriority.High))
            throw new ArgumentException("Укажите High, Medium или Low.");
        if (recursive && !entry.Directory) throw new ArgumentException("Вложенные объекты есть только у каталога.");

        var entries = recursive ? Subtree(entry).Select(item => item.Id).Distinct().Order().ToArray() : [entry.Id];
        foreach (var batch in entries.Chunk(StoragePriorityOperation.BatchSize))
            RecordPriority(entry.Area, batch, priority, identity);
    }

    void RecordPriority(Guid area, Guid[] entries, StoragePriority priority, X509Certificate2? identity)
    {
        using var current = Query("""
            SELECT max(coalesce((SELECT max(clock) FROM vfs_priority_journal WHERE area=$area),0),
                       coalesce((SELECT max(clock) FROM vfs_entry_priorities WHERE area=$area),0))
            """, ("$area", Id(area)));
        var clock = checked((long)current.ExecuteScalar()! + 1);
        var writer = "local";
        if (identity is not null)
        {
            var author = Certificate.Id(identity);
            var cursor = new StorageJournalCursor(author, JournalEpoch(author), 0);
            cursor = cursor with { Sequence = checked(PriorityFrontier(area, cursor) + 1) };
            var change = new StoragePriorityChange(area, cursor, clock, priority, entries);
            SavePriorityOperation(StoragePriorityOperation.Sign(change, identity), identity.RawData);
            writer = PriorityWriter(cursor);
        }

        foreach (var entry in entries) ApplyPriority(area, entry, priority, clock, writer);
    }

    static string PriorityWriter(StorageJournalCursor cursor) => cursor.Author + ":" + Id(cursor.Epoch);

    void ApplyPriority(Guid area, Guid entry, StoragePriority priority, long clock, string author) => Execute("""
        INSERT INTO vfs_entry_priorities(area,entry,priority,clock,author) VALUES($area,$entry,$priority,$clock,$author)
        ON CONFLICT(area,entry) DO UPDATE SET priority=excluded.priority,clock=excluded.clock,author=excluded.author
          WHERE (excluded.clock,excluded.author)>(vfs_entry_priorities.clock,vfs_entry_priorities.author)
        """, ("$area", Id(area)), ("$entry", Id(entry)), ("$priority", (int)priority), ("$clock", clock), ("$author", author));

    internal StorageJournalCursor[] PriorityStreams(Guid area) => Read("""
        SELECT author,epoch,max(sequence) FROM vfs_priority_journal WHERE area=$area GROUP BY author,epoch
        """, row => new StorageJournalCursor(row.GetString(0), Id(row, 1), row.GetInt64(2)), ("$area", Id(area))).ToArray();

    long PriorityFrontier(Guid area, StorageJournalCursor cursor)
    {
        using var command = Query("SELECT coalesce(max(sequence),0) FROM vfs_priority_journal WHERE area=$area AND author=$author AND epoch=$epoch",
            ("$area", Id(area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)));
        return (long)command.ExecuteScalar()!;
    }

    internal StoragePriorityPage PriorityPage(Guid area, StorageJournalCursor cursor)
    {
        var records = Read("""
            SELECT body,proof FROM vfs_priority_journal WHERE area=$area AND author=$author AND epoch=$epoch AND sequence>$after
            ORDER BY sequence LIMIT $limit
            """, row => new StoragePriorityOperation(JsonSerializer.Deserialize<StoragePriorityChange>(row.GetString(0), App.Json)!,
                (byte[])row.GetValue(1)), ("$area", Id(area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)),
            ("$after", cursor.Sequence), ("$limit", StorageJournal.Page)).ToArray();
        using var key = Query("SELECT certificate FROM vfs_journal_keys WHERE author=$author", ("$author", cursor.Author));
        return new(records, records.Length == 0 ? null : (byte[]?)key.ExecuteScalar());
    }

    void SavePriorityOperation(StoragePriorityOperation operation, byte[] certificate)
    {
        var change = operation.Change;
        var cursor = change.Cursor;
        Execute("""
            INSERT OR IGNORE INTO vfs_journal_keys(author,certificate) VALUES($author,$certificate);
            INSERT INTO vfs_priority_journal(area,author,epoch,sequence,clock,body,proof)
              VALUES($area,$author,$epoch,$seq,$clock,$body,$proof);
            """, ("$area", Id(change.Area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)), ("$seq", cursor.Sequence),
            ("$clock", change.Clock), ("$body", JsonSerializer.Serialize(change, App.Json)), ("$proof", operation.Proof), ("$certificate", certificate));
    }

    internal int ImportPriorities(Guid area, StoragePriorityOperation[] operations, byte[] key)
    {
        var imported = 0;
        foreach (var operation in operations)
        {
            var change = operation.Change;
            var cursor = change.Cursor;
            if (change.Area != area || area == SystemArea || cursor.Epoch == Guid.Empty || cursor.Sequence <= 0 ||
                change.Clock is <= 0 or > 1_000_000_000_000_000 ||
                change.Priority is not (StoragePriority.Low or StoragePriority.Medium or StoragePriority.High) ||
                change.Entries is not { Length: > 0 and <= StoragePriorityOperation.BatchSize } ||
                change.Entries.Any(entry => entry == Guid.Empty || entry == area) ||
                change.Entries.Distinct().Count() != change.Entries.Length)
                throw new InvalidDataException("Недопустимая операция журнала приоритетов PNT Storage.");

            var frontier = PriorityFrontier(area, cursor);
            if (cursor.Sequence <= frontier)
            {
                using var existing = Query("SELECT body FROM vfs_priority_journal WHERE area=$area AND author=$author AND epoch=$epoch AND sequence=$seq",
                    ("$area", Id(area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)), ("$seq", cursor.Sequence));
                if ((string?)existing.ExecuteScalar() != JsonSerializer.Serialize(change, App.Json))
                    throw new InvalidDataException("Различные операции используют одну позицию журнала приоритетов PNT Storage.");
                continue;
            }
            if (cursor.Sequence != frontier + 1) throw new InvalidDataException("Пропуск в журнале приоритетов PNT Storage.");

            // Priority updates can arrive from another author before the corresponding file manifest.
            foreach (var entry in change.Entries) ApplyPriority(area, entry, change.Priority, change.Clock, PriorityWriter(cursor));
            SavePriorityOperation(operation, key);
            imported++;
        }
        return imported;
    }
}

internal sealed partial class StorageFileSystem
{
    internal static bool SystemPriorityComponent(string name) => !WebBundle.IsName(name);

    internal StoragePriority Priority(string area, string path) => ReadMetadata(meta =>
    {
        var id = meta.Area(area).Id;
        return meta.Priority(id, meta.Resolve(id, StoragePath.Parse(path)).Id);
    });

    internal StoragePriority Priority(Guid area, Guid id) => ReadMetadata(meta =>
    {
        if (meta.Entry(id).Area != area) throw new UnauthorizedAccessException("Объект принадлежит другой области PNT Storage.");
        return meta.Priority(area, id);
    });

    internal StoragePriority SetPriority(string area, string path, StoragePriority priority, bool recursive = false) => Change(meta =>
    {
        var id = Writable(meta, area).Id;
        meta.SetPriority(meta.Resolve(id, StoragePath.Parse(path)), priority, recursive, identity);
        return priority;
    });

    internal StoragePriority SetPriority(Guid area, Guid id, StoragePriority priority, bool recursive = false) => Change(meta =>
    {
        var entry = meta.Entry(id);
        if (entry.Area != area) throw new UnauthorizedAccessException("Объект принадлежит другой области PNT Storage.");
        meta.SetPriority(entry, priority, recursive, identity);
        return priority;
    });

    internal StoragePriority BlockPriority(StorageBlockId block) => ReadMetadata(meta => meta.BlockPriority(block));

    internal StorageJournalCursor[] PriorityStreams(Guid area, string peer) => ReadMetadata(meta =>
    {
        RequireSync(meta, peer, area);
        return meta.PriorityStreams(area);
    });

    internal StoragePriorityPage PriorityPage(Guid area, string peer, StorageJournalCursor cursor) => ReadMetadata(meta =>
    {
        RequireSync(meta, peer, area);
        return meta.PriorityPage(area, cursor);
    });

    internal int ImportPriorities(Guid area, string relay, string author, StoragePriorityOperation[] operations, byte[] key) => Change(meta =>
    {
        RequireSync(meta, relay, area);
        RequireSync(meta, author, area);
        if (author == node || operations.Any(record => record.Change.Cursor.Author != author))
            throw new UnauthorizedAccessException("Чужой узел не может восстановить собственный журнал приоритетов PNT Storage.");
        return meta.ImportPriorities(area, operations, key);
    });
}
