using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt.Storage;

internal sealed record StorageTrashItem(Guid Id, string Path, bool Directory, long DeletedAt, long Size, string Node,
    string? WindowsOwner = null, string? WindowsName = null);

internal sealed record StorageTrashChange(Guid Id, Guid Root, StorageTrashItem? Item = null, bool Closed = false)
{
    internal bool Valid(string author, StorageEntry entry)
    {
        if (Id == Guid.Empty || Root == Guid.Empty || entry.Id == Guid.Empty || entry.Id == entry.Area ||
            entry.Parent is null || entry.Parent == Guid.Empty || entry.Parent == entry.Id) return false;
        if (Closed) return Root == entry.Id && Item is null;
        if (Root != entry.Id) return Item is null;
        if (Item is not { } item || item.Id != Id || item.Directory != entry.Directory || item.Node != author ||
            item.DeletedAt is <= 0 or > 253402300799999 || item.Size < 0 || item.Path is null) return false;
        try
        {
            var parts = StoragePath.Parse(item.Path);
            return parts.Length > 0 && parts[^1] == entry.Name && item.Path == "/" + string.Join('/', parts) &&
                (item.WindowsOwner is null && item.WindowsName is null || ValidWindowsName(item.WindowsOwner, item.WindowsName));
        }
        catch (ArgumentException) { return false; }
    }

    internal static bool ValidWindowsName(string? owner, string? name) => owner is { Length: > 4 and <= 184 } &&
        owner.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) &&
        owner.Split('-').Skip(1).All(part => part.Length > 0 && part.All(char.IsAsciiDigit)) &&
        name is { Length: > 2 } && name.StartsWith("$R", StringComparison.OrdinalIgnoreCase) && StoragePath.Name(name) == name;
}

internal sealed record StorageJournalTrash(StorageTrashChange Change, byte[] Proof);

internal sealed partial class StorageMetadata
{
    void InitializeTrash() => Execute("""
        CREATE TABLE IF NOT EXISTS vfs_journal_trash(
          area TEXT NOT NULL, author TEXT NOT NULL, epoch TEXT NOT NULL, sequence INTEGER NOT NULL,
          closed INTEGER NOT NULL, context TEXT NOT NULL, PRIMARY KEY(area,author,epoch,sequence));
        CREATE TABLE IF NOT EXISTS vfs_trash_items(
          area TEXT NOT NULL, id TEXT NOT NULL, root TEXT NOT NULL, deleted_at INTEGER NOT NULL, body TEXT NOT NULL,
          PRIMARY KEY(area,id));
        CREATE INDEX IF NOT EXISTS vfs_trash_order ON vfs_trash_items(area,deleted_at DESC,id);
        CREATE TABLE IF NOT EXISTS vfs_trash_members(
          area TEXT NOT NULL, id TEXT NOT NULL, root TEXT NOT NULL, entry TEXT NOT NULL, parent TEXT NOT NULL,
          name TEXT NOT NULL, name_key TEXT NOT NULL, directory INTEGER NOT NULL, PRIMARY KEY(area,id,entry));
        CREATE INDEX IF NOT EXISTS vfs_trash_children ON vfs_trash_members(area,id,root,parent,name_key);
        CREATE TABLE IF NOT EXISTS vfs_trash_closed(area TEXT NOT NULL,id TEXT NOT NULL,PRIMARY KEY(area,id));
        """);

    void AddJournalTrash(StorageJournalOperation operation)
    {
        var change = operation.Change;
        var cursor = change.Cursor;
        var trash = operation.Trash!;
        using var insert = Query("""
            INSERT INTO vfs_journal_trash(area,author,epoch,sequence,closed,context)
              VALUES($area,$author,$epoch,$seq,$closed,$body) ON CONFLICT DO NOTHING RETURNING 1
            """,
            ("$area", Id(change.Area)), ("$author", cursor.Author), ("$epoch", Id(cursor.Epoch)), ("$seq", cursor.Sequence),
            ("$closed", trash.Change.Closed), ("$body", JsonSerializer.Serialize(trash, App.Json)));
        if (insert.ExecuteScalar() is not null) ApplyTrash(change.Entry!, trash.Change);
    }

    void ApplyTrash(StorageEntry entry, StorageTrashChange change)
    {
        var area = Id(entry.Area);
        var id = Id(change.Id);
        if (change.Closed)
        {
            Execute("""
                INSERT OR IGNORE INTO vfs_trash_closed(area,id) VALUES($area,$id);
                DELETE FROM vfs_trash_members WHERE area=$area AND id=$id;
                DELETE FROM vfs_trash_items WHERE area=$area AND id=$id;
                """, ("$area", area), ("$id", id));
            return;
        }
        Execute("""
            INSERT OR IGNORE INTO vfs_trash_members(area,id,root,entry,parent,name,name_key,directory)
              SELECT $area,$id,$root,$entry,$parent,$name,$key,$dir WHERE NOT EXISTS(
                SELECT 1 FROM vfs_trash_closed WHERE area=$area AND id=$id);
            """, ("$area", area), ("$id", id), ("$root", Id(change.Root)), ("$entry", Id(entry.Id)),
            ("$parent", Id(entry.Parent!.Value)), ("$name", entry.Name), ("$key", StoragePath.Key(entry.Name)), ("$dir", entry.Directory));
        if (change.Item is { } item)
            Execute("""
                INSERT OR IGNORE INTO vfs_trash_items(area,id,root,deleted_at,body)
                  SELECT $area,$id,$root,$deleted,$body WHERE NOT EXISTS(
                    SELECT 1 FROM vfs_trash_closed WHERE area=$area AND id=$id);
                """, ("$area", area), ("$id", id), ("$root", Id(change.Root)), ("$deleted", item.DeletedAt),
                ("$body", JsonSerializer.Serialize(item, App.Json)));
    }

    internal void RecordTrashDeletion(StorageEntry root, StorageEntry[] entries, StorageTrashItem item, X509Certificate2? certificate)
    {
        var streams = certificate is not null && entries.Any(entry => !entry.Directory) ? Streams(root.Area) : [];
        var seen = streams.Length <= StorageJournal.DeletionStreamLimit ? streams : null;
        // Publish the basket item after all of its descendants in the same author stream.
        foreach (var entry in entries.Where(entry => entry.Id != root.Id).Append(root))
        {
            var deleted = entry with { Deleted = true };
            var change = new StorageTrashChange(item.Id, root.Id, entry.Id == root.Id ? item : null);
            if (certificate is null) ApplyTrash(deleted, change);
            else RecordEntry(deleted, certificate, entry.Directory ? null : seen, change);
        }
    }

    internal void CloseTrash(StorageEntry root, Guid id, X509Certificate2? certificate)
    {
        var change = new StorageTrashChange(id, root.Id, Closed: true);
        if (certificate is null) ApplyTrash(root, change);
        else RecordEntry(root with { Deleted = true, BasicInfo = null }, certificate, trash: change);
    }

    internal StorageTrashItem[] TrashItems(Guid area) => Read("""
        SELECT body FROM vfs_trash_items WHERE area=$area ORDER BY deleted_at DESC,id
        """, row => JsonSerializer.Deserialize<StorageTrashItem>(row.GetString(0), App.Json)!, ("$area", Id(area))).ToArray();

    internal (StorageTrashItem Item, Guid Root) TrashItem(Guid area, Guid id)
    {
        var record = Read("SELECT body,root FROM vfs_trash_items WHERE area=$area AND id=$id",
            row => (Item: JsonSerializer.Deserialize<StorageTrashItem>(row.GetString(0), App.Json)!, Root: Id(row, 1)),
            ("$area", Id(area)), ("$id", Id(id))).SingleOrDefault();
        if (record.Item is null) throw new FileNotFoundException("Объект в корзине PNT Storage не найден.");
        return record;
    }

    internal StorageEntry[] TrashMembers(Guid area, Guid id, Guid root) => Read("""
        SELECT entry,area,parent,name,directory,1 FROM vfs_trash_members
          WHERE area=$area AND id=$id AND root=$root ORDER BY name,entry
        """, EntryRow, ("$area", Id(area)), ("$id", Id(id)), ("$root", Id(root))).ToArray();

    internal StorageEntry[] TrashChildren(Guid area, Guid id, Guid root, Guid parent, string? name = null) => Read("""
        SELECT entry,area,parent,name,directory,1 FROM vfs_trash_members
          WHERE area=$area AND id=$id AND root=$root AND parent=$parent AND ($name IS NULL OR name_key=$name)
          ORDER BY name_key,entry
        """, EntryRow, ("$area", Id(area)), ("$id", Id(id)), ("$root", Id(root)), ("$parent", Id(parent)),
        ("$name", name is null ? DBNull.Value : StoragePath.Key(name))).ToArray();
}
