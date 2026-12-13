using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Transport;

namespace Pnt.Storage;

internal sealed partial class StorageMetadata
{
    void InitializeJournal() => Execute("""
        CREATE TABLE IF NOT EXISTS vfs_journal_identity(author TEXT PRIMARY KEY, epoch TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS vfs_journal_keys(author TEXT PRIMARY KEY, certificate BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS vfs_journal(
          area TEXT NOT NULL, author TEXT NOT NULL, epoch TEXT NOT NULL, sequence INTEGER NOT NULL,
          clock INTEGER NOT NULL, body TEXT NOT NULL, proof BLOB NOT NULL,
          PRIMARY KEY(area,author,epoch,sequence)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS vfs_journal_clock ON vfs_journal(area,clock);
        CREATE TABLE IF NOT EXISTS vfs_journal_deletions(
          area TEXT NOT NULL, author TEXT NOT NULL, epoch TEXT NOT NULL, sequence INTEGER NOT NULL, context TEXT NOT NULL,
          PRIMARY KEY(area,author,epoch,sequence),
          FOREIGN KEY(area,author,epoch,sequence) REFERENCES vfs_journal(area,author,epoch,sequence) ON DELETE CASCADE) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS vfs_peer_sync(
          node TEXT NOT NULL, area TEXT NOT NULL REFERENCES vfs_areas(id) ON DELETE CASCADE,
          PRIMARY KEY(node,area)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS vfs_general_access(
          node TEXT PRIMARY KEY, read_allowed INTEGER NOT NULL, sync_allowed INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS vfs_entry_intents(
          id TEXT PRIMARY KEY REFERENCES vfs_entries(id), parent TEXT NOT NULL, name TEXT NOT NULL,
          clock INTEGER NOT NULL, author TEXT NOT NULL, deleted INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS vfs_incoming_manifests(
          id TEXT PRIMARY KEY, area TEXT NOT NULL, author TEXT NOT NULL, body TEXT);
        CREATE TABLE IF NOT EXISTS vfs_owned_placements(
          area TEXT NOT NULL, hash TEXT NOT NULL, author TEXT NOT NULL, PRIMARY KEY(area,hash,author)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS vfs_remote_placements(
          area TEXT NOT NULL, hash TEXT NOT NULL, node TEXT NOT NULL, receipt TEXT NOT NULL,
          PRIMARY KEY(area,hash,node)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS vfs_replication_cursors(
          area TEXT PRIMARY KEY, version TEXT NOT NULL, offset INTEGER NOT NULL) WITHOUT ROWID;
        """);

    string[] DefaultGeneralPeers(bool sync)
    {
        if (members is null) return [];
        var blocked = Read("""
            SELECT node FROM vfs_general_access WHERE CASE WHEN $sync THEN sync_allowed ELSE read_allowed END=0
            UNION SELECT p.node FROM vfs_peer_read p WHERE p.area=$general AND $sync AND NOT EXISTS
              (SELECT 1 FROM vfs_peer_sync s WHERE s.area=p.area AND s.node=p.node)
            """, row => row.GetString(0), ("$sync", sync), ("$general", Id(General))).ToHashSet(StringComparer.Ordinal);
        return members().Where(node => !blocked.Contains(node)).Distinct().ToArray();
    }

    internal StorageSyncTarget[] SyncTargets() => Read("SELECT node,area FROM vfs_peer_sync ORDER BY node,area",
        row => new StorageSyncTarget(row.GetString(0), Id(row, 1)))
        .Union(DefaultGeneralPeers(sync: true).Select(node => new StorageSyncTarget(node, General))).ToArray();

    internal bool SyncAllowed(string peer, Guid area)
    {
        using var command = Query("SELECT 1 FROM vfs_peer_sync WHERE area=$area AND node=$peer",
            ("$area", Id(area)), ("$peer", peer));
        return command.ExecuteScalar() is not null || area == General && DefaultGeneralPeers(sync: true).Contains(peer);
    }

    internal StorageJournalCursor[] Streams(Guid area) => Read("""
        SELECT author,epoch,max(sequence) FROM vfs_journal WHERE area=$area GROUP BY author,epoch ORDER BY author,epoch
        """, row => new StorageJournalCursor(row.GetString(0), Id(row, 1), row.GetInt64(2)), ("$area", Id(area))).ToArray();

    internal long Frontier(Guid area, StorageJournalCursor cursor)
    {
        using var command = Query("""
            SELECT coalesce(max(sequence),0) FROM vfs_journal WHERE area=$area AND author=$author AND epoch=$epoch
            """, ("$area", Id(area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)));
        return (long)command.ExecuteScalar()!;
    }

    internal StorageJournalPage JournalPage(Guid area, StorageJournalCursor cursor)
    {
        var records = Read("""
            SELECT j.body,j.proof,d.context,t.context FROM vfs_journal j
            LEFT JOIN vfs_journal_deletions d USING(area,author,epoch,sequence)
            LEFT JOIN vfs_journal_trash t USING(area,author,epoch,sequence)
            WHERE j.area=$area AND j.author=$author AND j.epoch=$epoch AND j.sequence>$after ORDER BY j.sequence LIMIT $limit
            """, row => new StorageJournalOperation(JsonSerializer.Deserialize<StorageJournalChange>(row.GetString(0), App.Json)!,
                (byte[])row.GetValue(1), row.IsDBNull(2) ? null : JsonSerializer.Deserialize<StorageJournalDeletion>(row.GetString(2), App.Json),
                row.IsDBNull(3) ? null : JsonSerializer.Deserialize<StorageJournalTrash>(row.GetString(3), App.Json)),
            ("$area", Id(area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)),
            ("$after", cursor.Sequence), ("$limit", StorageJournal.Page)).ToArray();
        var keys = new Dictionary<string, byte[]>();
        if (records.Length != 0)
        {
            using var command = Query("SELECT certificate FROM vfs_journal_keys WHERE author=$author", ("$author", cursor.Author));
            keys.Add(cursor.Author, (byte[])command.ExecuteScalar()!);
        }
        return new(records, keys);
    }

    void JournalInsert(StorageJournalOperation operation, byte[] certificate)
    {
        var change = operation.Change;
        var cursor = change.Cursor;
        Execute("""
            INSERT OR IGNORE INTO vfs_journal_keys(author,certificate) VALUES($author,$certificate);
            INSERT INTO vfs_journal(area,author,epoch,sequence,clock,body,proof)
              VALUES($area,$author,$epoch,$seq,$clock,$body,$proof);
            """, ("$area", Id(change.Area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)), ("$seq", cursor.Sequence),
            ("$clock", change.Clock), ("$body", JsonSerializer.Serialize(change, App.Json)), ("$proof", operation.Proof),
            ("$certificate", certificate));
    }

    StorageJournalChange Append(Guid area, X509Certificate2 certificate, StorageEntry? entry = null,
        StorageVersion? version = null, Guid? partsVersion = null, StorageExtent[]? parts = null, StorageJournalCursor[]? seen = null,
        StorageTrashChange? trash = null)
    {
        var author = Certificate.Id(certificate);
        var cursor = new StorageJournalCursor(author, JournalEpoch(author), 0);
        using var clock = Query("SELECT coalesce(max(clock),0) FROM vfs_journal WHERE area=$area", ("$area", Id(area)));
        var change = new StorageJournalChange(area, cursor with { Sequence = checked(Frontier(area, cursor) + 1) },
            checked((long)clock.ExecuteScalar()! + 1), entry, version, partsVersion, parts);
        var operation = StorageJournal.Sign(change, certificate, seen, trash);
        JournalInsert(operation, certificate.RawData);
        if (operation.Deletion is not null) InsertDeletionContext(operation);
        if (operation.Trash is not null) AddJournalTrash(operation);
        return change;
    }

    Guid JournalEpoch(string author)
    {
        using var epochCommand = Query("""
            INSERT OR IGNORE INTO vfs_journal_identity(author,epoch) VALUES($author,$new);
            SELECT epoch FROM vfs_journal_identity WHERE author=$author;
            """, ("$author", author), ("$new", Id(Guid.NewGuid())));
        return Guid.ParseExact((string)epochCommand.ExecuteScalar()!, "N");
    }

    internal void RecordEntry(StorageEntry entry, X509Certificate2? certificate, StorageJournalCursor[]? seen = null,
        StorageTrashChange? trash = null)
    {
        if (certificate is null || entry.Parent is null || entry.Area == SystemArea) return;
        var change = Append(entry.Area, certificate, entry: entry, seen: seen, trash: trash);
        if (trash?.Closed != true) SetIntent(entry, change);
    }

    internal void RecordDeletion(Guid area, StorageEntry[] entries, X509Certificate2? certificate)
    {
        if (certificate is null || area == SystemArea || entries.Length == 0) return;
        var streams = entries.Any(entry => !entry.Directory) ? Streams(area) : [];
        var seen = streams.Length <= StorageJournal.DeletionStreamLimit ? streams : null;
        foreach (var entry in entries)
            RecordEntry(entry with { Deleted = true }, certificate, entry.Directory ? null : seen);
    }

    void InsertDeletionContext(StorageJournalOperation operation)
    {
        var change = operation.Change;
        var cursor = change.Cursor;
        Execute("INSERT OR IGNORE INTO vfs_journal_deletions(area,author,epoch,sequence,context) VALUES($area,$author,$epoch,$seq,$context)",
            ("$area", Id(change.Area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)), ("$seq", cursor.Sequence),
            ("$context", JsonSerializer.Serialize(operation.Deletion, App.Json)));
    }

    internal void BootstrapJournal(X509Certificate2? identity)
    {
        if (identity is null) return;
        var author = Certificate.Id(identity);
        using var existing = Query("SELECT 1 FROM vfs_journal_identity WHERE author=$author", ("$author", author));
        if (existing.ExecuteScalar() is not null) return;
        foreach (var entry in Read(Entries + " WHERE parent IS NOT NULL AND area!=$system ORDER BY id", EntryRow,
            ("$system", Id(SystemArea))))
        {
            RecordEntry(entry, identity);
            foreach (var version in Versions(entry.Id).Where(version => version.Author == author))
                RecordVersion(entry.Area, version, identity);
        }
        Execute("INSERT OR IGNORE INTO vfs_journal_identity(author,epoch) VALUES($author,$epoch)",
            ("$author", author), ("$epoch", Id(Guid.NewGuid())));
    }

    internal void ReconcileIfShared(Guid area, X509Certificate2? identity)
    {
        if (identity is null || area == SystemArea) return;
        using var peers = Query("SELECT 1 FROM vfs_journal WHERE area=$area AND author!=$self LIMIT 1",
            ("$area", Id(area)), ("$self", Certificate.Id(identity)));
        if (peers.ExecuteScalar() is not null) ReconcileTree(area);
    }

    internal void RecordVersion(Guid area, StorageVersion version, X509Certificate2? certificate)
    {
        if (certificate is null || area == SystemArea) return;
        if (version.Parents.Length > StorageJournal.ParentLimit) throw new IOException("Слишком много родителей версии Storage.");
        var offset = 0L;
        while (offset < version.Size)
        {
            var parts = Read("""
                SELECT offset,length,hash FROM vfs_parts WHERE version=$version AND offset >= $offset ORDER BY offset LIMIT $limit
                """, row => new StorageExtent(row.GetInt64(0), row.GetInt32(1), row.GetString(2)), ("$version", Id(version.Id)),
                ("$offset", offset), ("$limit", StorageJournal.PartBatch)).ToArray();
            if (parts.Length == 0) throw new InvalidDataException("Манифест версии содержит пропуск.");
            Append(area, certificate, partsVersion: version.Id, parts: parts);
            offset = checked(parts[^1].Offset + parts[^1].Length);
        }
        Append(area, certificate, version: version);
    }

    internal StorageEntry[] Subtree(StorageEntry entry) => Read("""
        WITH RECURSIVE subtree(id) AS (
          SELECT $id UNION ALL SELECT e.id FROM vfs_entries e JOIN subtree s ON e.parent=s.id WHERE e.deleted=0)
        SELECT e.id,e.area,e.parent,e.name,e.directory,e.deleted FROM vfs_entries e JOIN subtree s ON e.id=s.id
        """, EntryRow, ("$id", Id(entry.Id))).ToArray();

    internal int Import(Guid area, StorageJournalOperation[] records, byte[] key)
    {
        var treeChanged = false;
        var imported = 0;
        foreach (var record in records)
        {
            var change = record.Change;
            var cursor = change.Cursor;
            var sequence = Frontier(area, cursor);
            if (change.Area != area || area == SystemArea || cursor.Epoch == Guid.Empty || cursor.Sequence <= 0 ||
                change.Clock is <= 0 or > 1_000_000_000_000_000)
                throw new InvalidDataException("Недопустимая операция журнала Storage.");
            if (cursor.Sequence <= sequence)
            {
                using var existing = Query("SELECT body FROM vfs_journal WHERE area=$area AND author=$author AND epoch=$epoch AND sequence=$seq",
                    ("$area", Id(area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)), ("$seq", cursor.Sequence));
                if ((string?)existing.ExecuteScalar() != JsonSerializer.Serialize(change, App.Json))
                    throw new InvalidDataException("Различные операции используют одну позицию журнала Storage.");
                if (StorageJournal.VerifyDeletion(record, key)) InsertDeletionContext(record);
                if (StorageJournal.VerifyTrash(record, key)) AddJournalTrash(record);
                continue;
            }
            if (cursor.Sequence != sequence + 1) throw new InvalidDataException("Пропуск в журнале Storage.");
            var validTrash = record.Trash is not null && StorageJournal.VerifyTrash(record, key);
            switch (change)
            {
                case { Entry: { } entry, Version: null, Parts: null, PartsVersion: null }:
                    if (!validTrash || !record.Trash!.Change.Closed)
                    {
                        AcceptEntry(entry, change);
                        treeChanged = true;
                    }
                    break;
                case { Entry: null, Version: null, PartsVersion: { } id, Parts: { Length: > 0 and <= StorageJournal.PartBatch } parts }:
                    PrepareManifest(area, id, cursor.Author);
                    if (parts.Any(part => part.Offset < 0 || part.Length is < 1 or > StorageChunker.Maximum ||
                        part.Offset > long.MaxValue - part.Length || !StorageBlockFile.Valid(new(area, part.Hash))))
                        throw new InvalidDataException("Некорректные блоки манифеста Storage.");
                    Stage(id, parts);
                    break;
                case { Entry: null, Version: { } version, Parts: null, PartsVersion: null }:
                    AcceptManifest(area, version, cursor.Author);
                    break;
                default: throw new InvalidDataException("Неизвестный формат операции журнала Storage.");
            }
            JournalInsert(record, key);
            if (StorageJournal.VerifyDeletion(record, key)) InsertDeletionContext(record);
            if (validTrash) AddJournalTrash(record);
            imported++;
        }
        if (treeChanged) ReconcileTree(area);
        if (imported != 0) InstallManifests(area);
        return imported;
    }

    void AcceptEntry(StorageEntry entry, StorageJournalChange change)
    {
        if (entry.Area != change.Area || entry.Id == Guid.Empty || entry.Id == entry.Area ||
            entry.Parent is null || entry.Parent == Guid.Empty || entry.Parent == entry.Id || StoragePath.Name(entry.Name) != entry.Name)
            throw new InvalidDataException("Некорректная запись дерева Storage.");
        Execute("""
            INSERT OR IGNORE INTO vfs_entries(id,area,parent,name,name_key,directory,deleted)
              VALUES($id,$area,$area,$name,$key,$dir,1)
            """, ("$id", Id(entry.Id)), ("$area", Id(entry.Area)), ("$name", entry.Name),
            ("$key", StoragePath.Key(entry.Name)), ("$dir", entry.Directory));
        var stored = Entry(entry.Id);
        if (stored.Area != entry.Area || stored.Directory != entry.Directory)
            throw new InvalidDataException("Несовместимое изменение идентификатора объекта Storage.");
        RecordBirth(entry.Id);
        SetIntent(entry, change);
    }

    void SetIntent(StorageEntry entry, StorageJournalChange change) => Execute("""
        INSERT INTO vfs_entry_intents(id,parent,name,clock,author,deleted) VALUES($id,$parent,$name,$clock,$author,$deleted)
        ON CONFLICT(id) DO UPDATE SET parent=excluded.parent,name=excluded.name,clock=excluded.clock,author=excluded.author,
          deleted=max(vfs_entry_intents.deleted,excluded.deleted)
          WHERE (excluded.clock,excluded.author)>(vfs_entry_intents.clock,vfs_entry_intents.author);
        UPDATE vfs_entry_intents SET deleted=1 WHERE id=$id AND $deleted;
        """, ("$id", Id(entry.Id)), ("$parent", Id(entry.Parent!.Value)), ("$name", entry.Name),
        ("$clock", change.Clock), ("$author", change.Cursor.Author + Id(change.Cursor.Epoch)), ("$deleted", entry.Deleted));

    void ReconcileTree(Guid area)
    {
        // Recompute from the desired links. The same sort order on all nodes breaks cycles and name collisions.
        var entries = Read("""
            SELECT e.id,e.area,coalesce(i.parent,e.parent),coalesce(i.name,e.name),e.directory,coalesce(i.deleted,e.deleted)
            FROM vfs_entries e LEFT JOIN vfs_entry_intents i ON i.id=e.id WHERE e.area=$area AND e.id!=$area
            ORDER BY coalesce(i.clock,0) DESC,coalesce(i.author,'') DESC,e.id
            """, EntryRow, ("$area", Id(area)));
        var directories = entries.Where(e => e.Directory && !e.Deleted).Select(e => e.Id).ToHashSet();
        var links = new Dictionary<Guid, Guid>();
        var names = new HashSet<(Guid Parent, string Name)>();
        var live = entries.Where(e => !e.Deleted).ToArray();
        Execute("UPDATE vfs_entries SET deleted=1 WHERE area=$area AND id!=$area", ("$area", Id(area)));
        foreach (var entry in live)
        {
            var desired = entry.Parent ?? area;
            var parent = directories.Contains(desired) ? desired : area;
            for (var ancestor = parent; ancestor != area;)
            {
                if (ancestor == entry.Id) { parent = area; break; }
                if (!links.TryGetValue(ancestor, out ancestor)) break;
            }
            links.Add(entry.Id, parent);
            var name = entry.Name;
            if (parent != desired || !names.Add((parent, StoragePath.Key(name))))
            {
                name = "~pnt-" + Id(entry.Id);
                while (!names.Add((parent, StoragePath.Key(name)))) name = "_" + name;
            }
            Move(entry, parent, name);
            Execute("UPDATE vfs_entries SET deleted=0 WHERE id=$id", ("$id", Id(entry.Id)));
        }
    }

    void PrepareManifest(Guid area, Guid version, string author)
    {
        if (version == Guid.Empty) throw new InvalidDataException("Некорректный идентификатор манифеста Storage.");
        Execute("INSERT OR IGNORE INTO vfs_incoming_manifests(id,area,author) VALUES($id,$area,$author)",
            ("$id", Id(version)), ("$area", Id(area)), ("$author", author));
        using var owner = Query("SELECT 1 FROM vfs_incoming_manifests WHERE id=$id AND area=$area AND author=$author AND body IS NULL",
            ("$id", Id(version)), ("$area", Id(area)), ("$author", author));
        if (owner.ExecuteScalar() is null) throw new InvalidDataException("Несовместимое изменение манифеста Storage.");
        Execute("INSERT OR IGNORE INTO vfs_drafts(id,area,created) VALUES($id,$area,$time)",
            ("$id", Id(version)), ("$area", Id(area)), ("$time", App.Now));
    }

    void AcceptManifest(Guid area, StorageVersion version, string author)
    {
        if (version.File == Guid.Empty || version.File == area || version.Author != author || version.Size < 0 ||
            version.Profile != StorageChunker.Profile || version.Parents is null || version.Parents.Length > StorageJournal.ParentLimit ||
            version.Parents.Contains(version.Id) || version.Parents.Distinct().Count() != version.Parents.Length ||
            !StorageBlockFile.Valid(new(area, version.Hash))) throw new InvalidDataException("Некорректный манифест Storage.");
        PrepareManifest(area, version.Id, author);
        if (Digest(area, version.File, version.Id, version.Size, author, version.Parents, version.Id) != version.Hash)
            throw new InvalidDataException("Контрольная сумма входящего манифеста Storage не совпадает.");
        Execute("UPDATE vfs_incoming_manifests SET body=$body WHERE id=$id", ("$id", Id(version.Id)),
            ("$body", JsonSerializer.Serialize(version, App.Json)));
    }

    void InstallManifests(Guid area)
    {
        var pending = Read("SELECT body FROM vfs_incoming_manifests WHERE area=$area AND body IS NOT NULL",
            row => JsonSerializer.Deserialize<StorageVersion>(row.GetString(0), App.Json)!, ("$area", Id(area)));
        // Versions can arrive before their parents. A later publication marks every known parent as superseded.
        foreach (var version in pending)
        {
            using var file = Query("SELECT 1 FROM vfs_entries WHERE id=$id AND area=$area AND directory=0",
                ("$id", Id(version.File)), ("$area", Id(area)));
            if (file.ExecuteScalar() is null) continue;
            Execute("""
                INSERT INTO vfs_versions(id,entry,size,digest,author,created,profile,parents,head)
                VALUES($id,$file,$size,$hash,$author,$time,$profile,$parents,
                  NOT EXISTS(SELECT 1 FROM vfs_versions v,json_each(v.parents) p WHERE v.entry=$file AND p.value=$parent));
                INSERT INTO vfs_parts(version,offset,length,hash)
                  SELECT $id,offset,length,hash FROM vfs_draft_parts WHERE draft=$id;
                DELETE FROM vfs_incoming_manifests WHERE id=$id;
                """, ("$id", Id(version.Id)), ("$file", Id(version.File)), ("$size", version.Size), ("$hash", version.Hash),
                ("$author", version.Author), ("$time", version.Created), ("$profile", version.Profile),
                ("$parents", JsonSerializer.Serialize(version.Parents)), ("$parent", version.Id.ToString()));
            foreach (var parent in version.Parents)
                Execute("UPDATE vfs_versions SET head=0 WHERE id=$id AND entry=$file", ("$id", Id(parent)), ("$file", Id(version.File)));
            UpdateBasicInfoForNewVersion(version.File, version.Id);
            Abandon(version.Id);
        }
    }
}
