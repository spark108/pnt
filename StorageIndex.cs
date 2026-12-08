using Microsoft.Data.Sqlite;

namespace Pnt;

internal enum StorageVolumeMode { ReadWrite, ReadOnly, Draining, Offline, Error }

internal sealed record StorageVolume(Guid Id, string Path, string Disk, string Location, long Limit, long Reserve, int Priority,
    StorageVolumeMode Mode, long SystemReserve = 0);
internal readonly record struct StorageBlockId(Guid Domain, string Hash);
internal sealed record StorageBlockLocation(StorageBlockId Block, Guid Volume, int Length, long Allocated);

// Calls are serialized by the block store. This connection lives only inside the PNT core.
internal sealed class StorageIndex : IDisposable
{
    readonly SqliteConnection connection;

    internal StorageIndex(string path)
    {
        connection = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = path, Pooling = false, DefaultTimeout = 5 }.ToString());
        try
        {
            connection.Open();
            using (var wal = Command("PRAGMA journal_mode=WAL"))
                if ((string?)wal.ExecuteScalar() != "wal") throw new IOException("Не удалось включить WAL для PNT Storage.");
            using var schema = Command("""
                PRAGMA synchronous=FULL;
                PRAGMA foreign_keys=ON;
                CREATE TABLE IF NOT EXISTS local_volumes(
                  id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, disk TEXT NOT NULL, location TEXT NOT NULL,
                  quota INTEGER NOT NULL, reserve INTEGER NOT NULL, priority INTEGER NOT NULL, mode INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS local_blocks(
                  volume TEXT NOT NULL REFERENCES local_volumes(id), domain TEXT NOT NULL, hash TEXT NOT NULL,
                  length INTEGER NOT NULL, allocated INTEGER NOT NULL, PRIMARY KEY(volume,domain,hash));
                CREATE INDEX IF NOT EXISTS local_blocks_by_hash ON local_blocks(domain,hash);
                CREATE TABLE IF NOT EXISTS local_system_reserves(
                  volume TEXT PRIMARY KEY REFERENCES local_volumes(id) ON DELETE CASCADE, bytes INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS local_default_volume(
                  singleton INTEGER PRIMARY KEY CHECK(singleton=1));
                """);
            schema.ExecuteNonQuery();
        }
        catch { connection.Dispose(); throw; }
    }

    internal SqliteCommand Command(string sql, params (string Name, object Value)[] values)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value);
        return command;
    }

    internal SqliteTransaction Begin() => connection.BeginTransaction();

    internal StorageVolume[] Volumes()
    {
        using var command = Command("""
            SELECT v.id,v.path,v.disk,v.location,v.quota,v.reserve,v.priority,v.mode,coalesce(s.bytes,0)
            FROM local_volumes v LEFT JOIN local_system_reserves s ON s.volume=v.id ORDER BY v.path
            """);
        using var rows = command.ExecuteReader();
        var volumes = new List<StorageVolume>();
        while (rows.Read())
            volumes.Add(new(Guid.ParseExact(rows.GetString(0), "N"), rows.GetString(1), rows.GetString(2), rows.GetString(3),
                rows.GetInt64(4), rows.GetInt64(5), rows.GetInt32(6), (StorageVolumeMode)rows.GetInt32(7), rows.GetInt64(8)));
        return volumes.ToArray();
    }

    internal bool DefaultVolumeInitialized()
    {
        using var command = Command("SELECT 1 FROM local_default_volume WHERE singleton=1");
        return command.ExecuteScalar() is not null;
    }

    internal void RememberDefaultVolume(SqliteTransaction? transaction = null)
    {
        using var command = Command("INSERT OR IGNORE INTO local_default_volume(singleton) VALUES(1)");
        command.Transaction = transaction;
        command.ExecuteNonQuery();
    }

    internal void Save(StorageVolume volume, bool initializeDefault = false)
    {
        using var transaction = Begin();
        using var command = Command("""
            INSERT INTO local_volumes(id,path,disk,location,quota,reserve,priority,mode)
            VALUES($id,$path,$disk,$location,$quota,$reserve,$priority,$mode)
            ON CONFLICT(id) DO UPDATE SET quota=$quota,reserve=$reserve,priority=$priority,mode=$mode;
            INSERT INTO local_system_reserves(volume,bytes) VALUES($id,$system)
            ON CONFLICT(volume) DO UPDATE SET bytes=excluded.bytes;
            """, ("$id", volume.Id.ToString("N")), ("$path", volume.Path), ("$disk", volume.Disk), ("$location", volume.Location),
            ("$quota", volume.Limit), ("$reserve", volume.Reserve), ("$priority", volume.Priority), ("$mode", (int)volume.Mode),
            ("$system", volume.SystemReserve));
        command.Transaction = transaction;
        command.ExecuteNonQuery();
        if (initializeDefault) RememberDefaultVolume(transaction);
        transaction.Commit();
    }

    internal void RemoveVolume(Guid id)
    {
        using var command = Command("DELETE FROM local_volumes WHERE id=$id", ("$id", id.ToString("N")));
        command.ExecuteNonQuery();
    }

    internal StorageBlockLocation[] Locations(StorageBlockId id)
    {
        using var command = Command("SELECT volume,length,allocated FROM local_blocks WHERE domain=$domain AND hash=$hash",
            ("$domain", id.Domain.ToString("N")), ("$hash", id.Hash));
        using var rows = command.ExecuteReader();
        var result = new List<StorageBlockLocation>();
        while (rows.Read()) result.Add(new(id, Guid.ParseExact(rows.GetString(0), "N"), rows.GetInt32(1), rows.GetInt64(2)));
        return result.ToArray();
    }

    internal Dictionary<StorageBlockId, StorageBlockLocation> Blocks(Guid volume)
    {
        using var command = Command("SELECT domain,hash,length,allocated FROM local_blocks WHERE volume=$id", ("$id", volume.ToString("N")));
        using var rows = command.ExecuteReader();
        var result = new Dictionary<StorageBlockId, StorageBlockLocation>();
        while (rows.Read())
        {
            var id = new StorageBlockId(Guid.ParseExact(rows.GetString(0), "N"), rows.GetString(1));
            result.Add(id, new(id, volume, rows.GetInt32(2), rows.GetInt64(3)));
        }
        return result;
    }

    internal long Allocated(Guid id)
    {
        using var command = Command("SELECT coalesce(sum(allocated),0) FROM local_blocks WHERE volume=$id", ("$id", id.ToString("N")));
        return (long)command.ExecuteScalar()!;
    }

    internal long SystemAllocated(Guid id)
    {
        using var command = Command("SELECT coalesce(sum(allocated),0) FROM local_blocks WHERE volume=$id AND domain=$domain",
            ("$id", id.ToString("N")), ("$domain", StorageMetadata.SystemArea.ToString("N")));
        return (long)command.ExecuteScalar()!;
    }

    internal void SaveBlock(StorageBlockLocation block, SqliteTransaction? transaction = null)
    {
        using var command = Command("""
            INSERT INTO local_blocks(volume,domain,hash,length,allocated) VALUES($volume,$domain,$hash,$length,$allocated)
            ON CONFLICT(volume,domain,hash) DO UPDATE SET length=$length,allocated=$allocated
            """, ("$volume", block.Volume.ToString("N")), ("$domain", block.Block.Domain.ToString("N")),
            ("$hash", block.Block.Hash), ("$length", block.Length), ("$allocated", block.Allocated));
        command.Transaction = transaction;
        command.ExecuteNonQuery();
    }

    internal void RemoveBlock(StorageBlockLocation block)
    {
        using var command = Command("DELETE FROM local_blocks WHERE volume=$volume AND domain=$domain AND hash=$hash",
            ("$volume", block.Volume.ToString("N")), ("$domain", block.Block.Domain.ToString("N")), ("$hash", block.Block.Hash));
        command.ExecuteNonQuery();
    }

    internal void Reconcile(Guid volume, IReadOnlyCollection<StorageBlockLocation> present)
    {
        using var transaction = connection.BeginTransaction();
        using var delete = Command("DELETE FROM local_blocks WHERE volume=$volume", ("$volume", volume.ToString("N")));
        delete.Transaction = transaction;
        delete.ExecuteNonQuery();
        foreach (var block in present) SaveBlock(block, transaction);
        transaction.Commit();
    }

    public void Dispose() => connection.Dispose();
}
