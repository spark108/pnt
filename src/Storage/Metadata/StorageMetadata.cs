using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;

namespace Pnt.Storage;

internal record StorageArea(Guid Id, string Name, string Policy, bool Fixed);
internal record StorageEntry(Guid Id, Guid Area, Guid? Parent, string Name, bool Directory, bool Deleted)
{
    // Local compatibility metadata stays outside the signed Storage journal.
    [JsonIgnore]
    public StorageBasicInfo? BasicInfo { get; init; }
}
internal record StorageVersion(Guid Id, Guid File, long Size, string Hash, string Author, long Created, string Profile, Guid[] Parents, bool Head);
internal record StorageExtent(long Offset, int Length, string Hash);
internal record StorageDraft(Guid Id, Guid Area, Guid Parent, Guid? File, string Name, Guid? Base);

// All transactions run on the owner's connection, shared with the local block index.
internal sealed partial class StorageMetadata(StorageIndex index, SqliteTransaction? transaction = null, Func<string[]>? members = null)
{
    internal static readonly Guid General = Guid.Parse("3505e65d-8f95-4bc7-89df-83f5c63b4911");
    internal static readonly Guid SystemArea = Guid.Parse("f862fe65-caef-4aca-84c9-dd5f1bb95753");

    internal void Initialize()
    {
        Execute("""
            CREATE TABLE IF NOT EXISTS vfs_areas(
              id TEXT PRIMARY KEY, name TEXT NOT NULL, name_key TEXT NOT NULL UNIQUE, policy TEXT NOT NULL, fixed INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS vfs_entries(
              id TEXT PRIMARY KEY, area TEXT NOT NULL REFERENCES vfs_areas(id),
              parent TEXT REFERENCES vfs_entries(id), name TEXT NOT NULL, name_key TEXT NOT NULL,
              directory INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0);
            CREATE UNIQUE INDEX IF NOT EXISTS vfs_live_path ON vfs_entries(area,parent,name_key) WHERE deleted=0;
            CREATE INDEX IF NOT EXISTS vfs_entries_parent ON vfs_entries(area,parent,name_key,deleted);
            CREATE TABLE IF NOT EXISTS vfs_entry_births(
              entry TEXT PRIMARY KEY REFERENCES vfs_entries(id) ON DELETE CASCADE, created INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS vfs_entry_basic_info(
              entry TEXT PRIMARY KEY REFERENCES vfs_entries(id) ON DELETE CASCADE,
              attributes INTEGER, creation_time INTEGER, access_time INTEGER, write_time INTEGER, change_time INTEGER);
            CREATE TABLE IF NOT EXISTS vfs_mount_disabled(
              area TEXT PRIMARY KEY REFERENCES vfs_areas(id) ON DELETE CASCADE);
            CREATE TABLE IF NOT EXISTS vfs_versions(
              id TEXT PRIMARY KEY, entry TEXT NOT NULL REFERENCES vfs_entries(id),
              size INTEGER NOT NULL, digest TEXT NOT NULL, author TEXT NOT NULL, created INTEGER NOT NULL,
              profile TEXT NOT NULL, parents TEXT NOT NULL, head INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS vfs_versions_entry ON vfs_versions(entry,head,created);
            CREATE TABLE IF NOT EXISTS vfs_parts(
              version TEXT NOT NULL REFERENCES vfs_versions(id), offset INTEGER NOT NULL,
              length INTEGER NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(version,offset)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS vfs_parts_hash ON vfs_parts(hash);
            CREATE TABLE IF NOT EXISTS vfs_drafts(
              id TEXT PRIMARY KEY, area TEXT NOT NULL REFERENCES vfs_areas(id), created INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS vfs_draft_parts(
              draft TEXT NOT NULL REFERENCES vfs_drafts(id) ON DELETE CASCADE, offset INTEGER NOT NULL,
              length INTEGER NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(draft,offset)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS vfs_peer_read(
              node TEXT NOT NULL, area TEXT NOT NULL REFERENCES vfs_areas(id) ON DELETE CASCADE,
              PRIMARY KEY(node,area)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS vfs_policies(
              entry TEXT PRIMARY KEY REFERENCES vfs_entries(id) ON DELETE CASCADE,
              mode TEXT NOT NULL, minimum INTEGER NOT NULL, target INTEGER NOT NULL);
            """);
        AddArea(new(SystemArea, "system", "protected", true));
        AddArea(new(General, "general", "balanced", true));
        Execute("""
            INSERT OR IGNORE INTO vfs_entry_births(entry,created)
              SELECT e.id,coalesce((SELECT min(v.created) FROM vfs_versions v WHERE v.entry=e.id),$created)
              FROM vfs_entries e WHERE NOT EXISTS(SELECT 1 FROM vfs_entry_births b WHERE b.entry=e.id)
            """, ("$created", App.Now));
        InitializeJournal();
        InitializeTrash();
        InitializePriorities();
        InitializeDistribution();
        Execute("DELETE FROM vfs_drafts WHERE NOT EXISTS(SELECT 1 FROM vfs_incoming_manifests m WHERE m.id=vfs_drafts.id)");
    }

    internal void RecordBirth(Guid entry) => Execute("INSERT OR IGNORE INTO vfs_entry_births(entry,created) VALUES($id,$created)",
        ("$id", Id(entry)), ("$created", App.Now));

    internal long Birth(Guid entry)
    {
        using var command = Query("SELECT created FROM vfs_entry_births WHERE entry=$id", ("$id", Id(entry)));
        return command.ExecuteScalar() is long time ? time : 0;
    }

    internal void SetBasicInfo(Guid entry, StorageBasicInfo value) => Execute("""
        INSERT INTO vfs_entry_basic_info(entry,attributes,creation_time,access_time,write_time,change_time)
        VALUES($entry,$attributes,$creation,$access,$write,$change)
        ON CONFLICT(entry) DO UPDATE SET attributes=excluded.attributes,creation_time=excluded.creation_time,
          access_time=excluded.access_time,write_time=excluded.write_time,change_time=excluded.change_time;
        """, ("$entry", Id(entry)), ("$attributes", (object?)(long?)value.Attributes ?? DBNull.Value),
        ("$creation", (object?)value.CreationTime ?? DBNull.Value), ("$access", (object?)value.LastAccessTime ?? DBNull.Value),
        ("$write", (object?)value.LastWriteTime ?? DBNull.Value), ("$change", (object?)value.ChangeTime ?? DBNull.Value));

    void UpdateBasicInfoForNewVersion(Guid file, Guid version) => Execute("""
        UPDATE vfs_entry_basic_info SET write_time=NULL,change_time=NULL,attributes=attributes | $archive
        WHERE entry=$file AND (write_time IS NOT NULL OR change_time IS NOT NULL OR (attributes & $archive)=0)
          AND EXISTS(SELECT 1 FROM vfs_versions WHERE id=$version AND head=1);
        """, ("$file", Id(file)), ("$version", Id(version)), ("$archive", (long)FileAttributes.Archive));

    SqliteCommand Query(string sql, params (string Name, object Value)[] parameters)
    {
        var cmd = index.Command(sql, parameters);
        cmd.Transaction = transaction;
        return cmd;
    }

    void Execute(string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = Query(sql, parameters);
        cmd.ExecuteNonQuery();
    }

    List<T> Read<T>(string sql, Func<SqliteDataReader, T> map, params (string Name, object Value)[] parameters)
    {
        using var cmd = Query(sql, parameters);
        using var rows = cmd.ExecuteReader();
        var result = new List<T>();
        while (rows.Read()) result.Add(map(rows));
        return result;
    }

    static string Id(Guid id) => id.ToString("N");
    static Guid Id(SqliteDataReader rows, int column) => Guid.ParseExact(rows.GetString(column), "N");
    static StorageArea AreaRow(SqliteDataReader rows) => new(Id(rows, 0), rows.GetString(1), rows.GetString(2), rows.GetBoolean(3));
    static StorageEntry EntryRow(SqliteDataReader rows) => new(Id(rows, 0), Id(rows, 1),
        rows.IsDBNull(2) ? null : Id(rows, 2), rows.GetString(3), rows.GetBoolean(4), rows.GetBoolean(5));
    static StorageEntry EntryWithBasicInfoRow(SqliteDataReader rows) => rows.IsDBNull(6) ? EntryRow(rows) :
        EntryRow(rows) with { BasicInfo = new((uint?)NullableTime(rows, 7), NullableTime(rows, 8), NullableTime(rows, 9),
            NullableTime(rows, 10), NullableTime(rows, 11)) };
    static long? NullableTime(SqliteDataReader rows, int column) => rows.IsDBNull(column) ? null : rows.GetInt64(column);
    static StorageVersion VersionRow(SqliteDataReader rows) => new(Id(rows, 0), Id(rows, 1), rows.GetInt64(2),
        rows.GetString(3), rows.GetString(4), rows.GetInt64(5), rows.GetString(6),
        JsonSerializer.Deserialize<Guid[]>(rows.GetString(7))!, rows.GetBoolean(8));

    const string Entries = "SELECT id,area,parent,name,directory,deleted FROM vfs_entries";
    const string EntriesWithBasicInfo = """
        SELECT id,area,parent,name,directory,deleted,b.entry,b.attributes,b.creation_time,b.access_time,b.write_time,b.change_time
        FROM vfs_entries LEFT JOIN vfs_entry_basic_info b ON b.entry=id
        """;
    const string VersionsSql = "SELECT id,entry,size,digest,author,created,profile,parents,head FROM vfs_versions";

    internal StorageArea[] Areas() => Read("SELECT id,name,policy,fixed FROM vfs_areas ORDER BY name_key", AreaRow).ToArray();

    internal HashSet<Guid> DisabledMounts() => Read("SELECT area FROM vfs_mount_disabled", row => Id(row, 0)).ToHashSet();

    internal void SetMount(Guid area, bool enabled) => Execute(enabled
        ? "DELETE FROM vfs_mount_disabled WHERE area=$area"
        : "INSERT OR IGNORE INTO vfs_mount_disabled(area) VALUES($area)", ("$area", Id(area)));

    internal StorageArea Area(string name) => Read("SELECT id,name,policy,fixed FROM vfs_areas WHERE name_key=$name",
        AreaRow, ("$name", StoragePath.Key(StoragePath.Name(name)))).SingleOrDefault() ??
        throw new DirectoryNotFoundException("Логическая область PNT Storage не найдена.");

    internal void AddArea(StorageArea area)
    {
        Execute("""
            INSERT INTO vfs_areas(id,name,name_key,policy,fixed) VALUES($id,$name,$key,$policy,$fixed) ON CONFLICT(id) DO NOTHING;
            INSERT INTO vfs_entries(id,area,parent,name,name_key,directory) VALUES($id,$id,NULL,$name,$key,1) ON CONFLICT(id) DO NOTHING;
            """, ("$id", Id(area.Id)), ("$name", area.Name), ("$key", StoragePath.Key(area.Name)),
            ("$policy", area.Policy), ("$fixed", area.Fixed));
        RecordBirth(area.Id);
    }

    internal bool AreaEmpty(Guid id)
    {
        using var check = Query("""
            SELECT (SELECT count(*) FROM vfs_entries WHERE area=$id AND id!=$id) +
                   (SELECT count(*) FROM vfs_drafts WHERE area=$id)
            """, ("$id", Id(id)));
        return (long)check.ExecuteScalar()! == 0;
    }

    internal void RemoveArea(StorageArea area)
    {
        if (area.Fixed) throw new IOException("Встроенную область PNT Storage нельзя удалить.");
        if (!AreaEmpty(area.Id)) throw new IOException("В области хранятся файлы, история или незавершённые записи.");
        Execute("DELETE FROM vfs_entries WHERE id=$id; DELETE FROM vfs_areas WHERE id=$id", ("$id", Id(area.Id)));
    }

    internal StorageEntry Entry(Guid id) => Read(EntriesWithBasicInfo + " WHERE id=$id", EntryWithBasicInfoRow, ("$id", Id(id))).SingleOrDefault() ??
        throw new FileNotFoundException("Объект PNT Storage не найден.");

    internal StorageEntry? Child(Guid parent, string name, bool includeDeleted = false) =>
        Read(EntriesWithBasicInfo + """
             WHERE parent=$parent AND name_key=$key AND (deleted=0 OR $history=1)
             ORDER BY deleted,id LIMIT 1
            """, EntryWithBasicInfoRow, ("$parent", Id(parent)), ("$key", StoragePath.Key(name)), ("$history", includeDeleted)).SingleOrDefault();

    internal StorageEntry[] Children(Guid parent) =>
        Read(EntriesWithBasicInfo + " WHERE parent=$id AND deleted=0 ORDER BY name_key", EntryWithBasicInfoRow, ("$id", Id(parent))).ToArray();

    internal StorageEntry Resolve(Guid area, string[] parts, bool includeDeleted = false)
    {
        var current = Entry(area);
        foreach (var part in parts)
            current = Child(current.Id, part, includeDeleted) ?? throw new FileNotFoundException("Путь в PNT Storage не найден.");
        return current;
    }

    internal StorageEntry Insert(Guid area, Guid parent, string name, bool directory)
    {
        var value = new StorageEntry(Guid.NewGuid(), area, parent, name, directory, false);
        Execute("INSERT INTO vfs_entries(id,area,parent,name,name_key,directory) VALUES($id,$area,$parent,$name,$key,$directory)",
            ("$id", Id(value.Id)), ("$area", Id(area)), ("$parent", Id(parent)), ("$name", name),
            ("$key", StoragePath.Key(name)), ("$directory", directory));
        RecordBirth(value.Id);
        return value;
    }

    internal void Move(StorageEntry entry, Guid parent, string name) =>
        Execute("UPDATE vfs_entries SET parent=$parent,name=$name,name_key=$key WHERE id=$id",
            ("$parent", Id(parent)), ("$name", name), ("$key", StoragePath.Key(name)), ("$id", Id(entry.Id)));

    internal void Delete(StorageEntry entry, bool recursive)
    {
        if (!recursive && Children(entry.Id).Length != 0) throw new IOException("Каталог не пуст.");
        Execute("""
            WITH RECURSIVE subtree(id) AS (
              SELECT $id UNION ALL SELECT e.id FROM vfs_entries e JOIN subtree s ON e.parent=s.id WHERE e.deleted=0)
            UPDATE vfs_entries SET deleted=1 WHERE id IN subtree
            """, ("$id", Id(entry.Id)));
    }

    internal StorageVersion[] Versions(Guid file) => Read(VersionsSql + " WHERE entry=$id ORDER BY created DESC,id",
        VersionRow, ("$id", Id(file))).ToArray();
    internal StorageVersion[] Versions(Guid file, int offset, int count) => Read(
        VersionsSql + " WHERE entry=$id ORDER BY created DESC,id LIMIT $count OFFSET $offset", VersionRow,
        ("$id", Id(file)), ("$count", count), ("$offset", offset)).ToArray();
    internal StorageVersion Version(Guid id) => Read(VersionsSql + " WHERE id=$id", VersionRow, ("$id", Id(id))).SingleOrDefault() ??
        throw new FileNotFoundException("Версия файла PNT Storage не найдена.");

    internal void AllowPeer(string peer, Guid area, bool allowed, bool sync)
    {
        if (area == General)
            Execute("""
                INSERT INTO vfs_general_access(node,read_allowed,sync_allowed) VALUES($node,$read,$sync)
                ON CONFLICT(node) DO UPDATE SET read_allowed=excluded.read_allowed,sync_allowed=excluded.sync_allowed
                """, ("$node", peer), ("$read", allowed), ("$sync", allowed && sync));
        Execute(allowed
        ? """
          INSERT OR IGNORE INTO vfs_peer_read(node,area) VALUES($node,$area);
          INSERT INTO vfs_peer_sync(node,area) SELECT $node,$area WHERE $sync ON CONFLICT DO NOTHING;
          DELETE FROM vfs_peer_sync WHERE node=$node AND area=$area AND NOT $sync;
          """
        : "DELETE FROM vfs_peer_sync WHERE node=$node AND area=$area; DELETE FROM vfs_peer_read WHERE node=$node AND area=$area",
            ("$node", peer), ("$area", Id(area)), ("$sync", sync));
    }

    internal string[] Peers(string? area)
    {
        if (area is null)
            return Read("SELECT DISTINCT node FROM vfs_peer_read ORDER BY node", row => row.GetString(0))
                .Union(DefaultGeneralPeers(sync: false)).Order(StringComparer.Ordinal).ToArray();
        return Peers(Area(area).Id);
    }

    internal string[] Peers(Guid area) => Read("SELECT node FROM vfs_peer_read WHERE area=$area ORDER BY node",
        row => row.GetString(0), ("$area", Id(area))).Union(area == General ? DefaultGeneralPeers(sync: false) : [])
        .Order(StringComparer.Ordinal).ToArray();

    internal StorageArea[] AreasFor(string peer) => Read("""
        SELECT a.id,a.name,a.policy,a.fixed FROM vfs_areas a
        JOIN vfs_peer_read p ON p.area=a.id WHERE p.node=$node ORDER BY a.name_key
        """, AreaRow, ("$node", peer)).Concat(DefaultGeneralPeers(sync: false).Contains(peer) ? [Area("general")] : [])
        .DistinctBy(area => area.Id).OrderBy(area => area.Name, StringComparer.OrdinalIgnoreCase).ToArray();

    internal int ReferencedLength(Guid area, Guid version, string hash)
    {
        using var command = Query("""
            SELECT p.length FROM vfs_parts p JOIN vfs_versions v ON v.id=p.version
            JOIN vfs_entries e ON e.id=v.entry
            WHERE p.version=$version AND e.area=$area AND p.hash=$hash LIMIT 1
            """, ("$version", Id(version)), ("$area", Id(area)), ("$hash", hash));
        return command.ExecuteScalar() is long bytes ? checked((int)bytes) : 0;
    }

    internal void Start(StorageDraft draft) =>
        Execute("INSERT INTO vfs_drafts(id,area,created) VALUES($id,$area,$time)",
            ("$id", Id(draft.Id)), ("$area", Id(draft.Area)), ("$time", App.Now));

    internal void Stage(Guid draft, IReadOnlyList<StorageExtent> parts)
    {
        using var command = Query("INSERT INTO vfs_draft_parts(draft,offset,length,hash) VALUES($id,$offset,$length,$hash)", ("$id", Id(draft)));
        var offset = command.Parameters.Add("$offset", SqliteType.Integer);
        var length = command.Parameters.Add("$length", SqliteType.Integer);
        var hash = command.Parameters.Add("$hash", SqliteType.Text);
        foreach (var part in parts)
        {
            offset.Value = part.Offset;
            length.Value = part.Length;
            hash.Value = part.Hash;
            command.ExecuteNonQuery();
        }
    }

    internal void Abandon(Guid draft) => Execute("DELETE FROM vfs_drafts WHERE id=$id", ("$id", Id(draft)));

    internal StorageVersion Publish(Guid file, Guid area, Guid draft, long size, string node, Guid[] parents, bool current = true)
    {
        var version = Guid.NewGuid();
        var digest = Digest(area, file, version, size, node, parents, draft);
        var value = new StorageVersion(version, file, size, digest, node, App.Now, StorageChunker.Profile, parents, current);
        Execute("""
            INSERT INTO vfs_versions(id,entry,size,digest,author,created,profile,parents,head)
            VALUES($id,$file,$size,$hash,$author,$time,$profile,$parents,$head);
            INSERT INTO vfs_parts(version,offset,length,hash)
            SELECT $id,offset,length,hash FROM vfs_draft_parts WHERE draft=$draft;
            """, ("$id", Id(version)), ("$file", Id(file)), ("$size", size), ("$hash", digest), ("$author", node),
            ("$time", value.Created), ("$profile", value.Profile), ("$parents", JsonSerializer.Serialize(parents)), ("$draft", Id(draft)),
            ("$head", current));
        if (current)
        {
            foreach (var parent in parents)
                Execute("UPDATE vfs_versions SET head=0 WHERE id=$id AND entry=$file", ("$id", Id(parent)), ("$file", Id(file)));
            UpdateBasicInfoForNewVersion(file, version);
        }
        Abandon(draft);
        return value;
    }

    internal StorageVersion PublishCopy(StorageEntry target, StorageVersion source, string node, Guid[] parents)
    {
        var draft = new StorageDraft(Guid.NewGuid(), target.Area, target.Parent!.Value, target.Id, target.Name, null);
        Start(draft);
        Execute("""
            INSERT INTO vfs_draft_parts(draft,offset,length,hash)
            SELECT $draft,offset,length,hash FROM vfs_parts WHERE version=$version
            """, ("$draft", Id(draft.Id)), ("$version", Id(source.Id)));
        return Publish(target.Id, target.Area, draft.Id, source.Size, node, parents);
    }

    internal void Verify(Guid area, StorageVersion version)
    {
        if (version.Profile != StorageChunker.Profile ||
            Digest(area, version.File, version.Id, version.Size, version.Author, version.Parents, version.Id, false) != version.Hash)
            throw new InvalidDataException("Контрольная сумма манифеста PNT Storage не совпадает.");
    }

    string Digest(Guid area, Guid file, Guid version, long size, string node, Guid[] parents, Guid source, bool staged = true)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var header = FormattableString.Invariant($"pnt-storage-manifest-v1\n{area:N}\n{file:N}\n{version:N}\n{size}\n{node}\n{StorageChunker.Profile}\n");
        digest.AppendData(Encoding.UTF8.GetBytes(header));
        Span<byte> encoded = stackalloc byte[16];
        BinaryPrimitives.WriteInt32BigEndian(encoded, parents.Length);
        digest.AppendData(encoded[..4]);
        foreach (var parent in parents)
        {
            parent.TryWriteBytes(encoded, true, out _);
            digest.AppendData(encoded);
        }
        using var cmd = Query(staged
            ? "SELECT offset,length,hash FROM vfs_draft_parts WHERE draft=$source ORDER BY offset"
            : "SELECT offset,length,hash FROM vfs_parts WHERE version=$source ORDER BY offset", ("$source", Id(source)));
        using var rows = cmd.ExecuteReader();
        var expected = 0L;
        while (rows.Read())
        {
            var length = rows.GetInt32(1);
            if (rows.GetInt64(0) != expected || length is < 1 or > StorageChunker.Maximum)
                throw new InvalidDataException("Некорректные смещения манифеста.");
            BinaryPrimitives.WriteInt64BigEndian(encoded, expected);
            BinaryPrimitives.WriteInt32BigEndian(encoded[8..], length);
            digest.AppendData(encoded[..12]);
            digest.AppendData(Convert.FromHexString(rows.GetString(2)));
            expected = checked(expected + length);
        }
        if (expected != size) throw new InvalidDataException("Размер манифеста не совпадает с опубликованными блоками.");
        return Convert.ToHexStringLower(digest.GetHashAndReset());
    }

    internal StorageExtent[] ReadExtents(Guid version, long offset, long end)
    {
        return Read("""
            SELECT offset,length,hash FROM vfs_parts
            WHERE version=$version AND offset >= coalesce(
                (SELECT max(offset) FROM vfs_parts WHERE version=$version AND offset<=$offset),0)
                AND offset<$end ORDER BY offset LIMIT 32
            """, row => new StorageExtent(row.GetInt64(0), row.GetInt32(1), row.GetString(2)),
            ("$version", Id(version)), ("$offset", offset), ("$end", end)).ToArray();
    }
}
