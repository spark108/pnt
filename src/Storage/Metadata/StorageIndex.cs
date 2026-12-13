using Microsoft.Data.Sqlite;

namespace Pnt.Storage;

internal enum StorageVolumeMode { ReadWrite, ReadOnly, Draining, Offline, Error }

internal sealed record StorageVolume(Guid Id, string Path, string Disk, string Location, long Limit, long Reserve, int Priority,
    StorageVolumeMode Mode, long SystemReserve = 0, bool DetachRequested = false);
internal readonly record struct StorageBlockId(Guid Domain, string Hash);
internal sealed record StorageBlockLocation(StorageBlockId Block, Guid Volume, int Length, long Allocated);
internal sealed record StorageCachedReplica(StorageBlockLocation Block, string Source, Guid Version);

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
                CREATE TABLE IF NOT EXISTS local_default_volume_identity(
                  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                  volume TEXT NOT NULL REFERENCES local_volumes(id));
                CREATE TABLE IF NOT EXISTS local_volume_detach(
                  volume TEXT PRIMARY KEY REFERENCES local_volumes(id) ON DELETE CASCADE);
                CREATE TABLE IF NOT EXISTS local_volume_pressure(
                  singleton INTEGER PRIMARY KEY CHECK(singleton=1), node INTEGER NOT NULL, disks TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS local_block_pins(
                  domain TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(domain,hash));
                CREATE TABLE IF NOT EXISTS local_pool_reserve(
                  singleton INTEGER PRIMARY KEY CHECK(singleton=1), percent INTEGER NOT NULL CHECK(percent BETWEEN 0 AND 100));
                CREATE TABLE IF NOT EXISTS local_volume_balance(
                  singleton INTEGER PRIMARY KEY CHECK(singleton=1), mode TEXT NOT NULL CHECK(mode IN ('same-volume','most-free','priority')));
                CREATE TABLE IF NOT EXISTS local_replica_cache(
                  volume TEXT NOT NULL, domain TEXT NOT NULL, hash TEXT NOT NULL, source TEXT NOT NULL, version TEXT NOT NULL,
                  PRIMARY KEY(volume,domain,hash), FOREIGN KEY(volume,domain,hash) REFERENCES local_blocks(volume,domain,hash) ON DELETE CASCADE);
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

    internal int PoolReserve(int? percent = null)
    {
        if (percent is { } value)
        {
            using var save = Command("""
                INSERT INTO local_pool_reserve(singleton,percent) VALUES(1,$percent)
                ON CONFLICT(singleton) DO UPDATE SET percent=excluded.percent
                """, ("$percent", value));
            save.ExecuteNonQuery();
            return value;
        }
        using var read = Command("SELECT percent FROM local_pool_reserve WHERE singleton=1");
        return read.ExecuteScalar() is long stored ? (int)stored : 10;
    }

    internal string BalanceMode(string? mode = null)
    {
        if (mode is not null)
        {
            using var save = Command("""
                INSERT INTO local_volume_balance(singleton,mode) VALUES(1,$mode)
                ON CONFLICT(singleton) DO UPDATE SET mode=excluded.mode
                """, ("$mode", mode));
            save.ExecuteNonQuery();
            return mode;
        }
        using var read = Command("SELECT mode FROM local_volume_balance WHERE singleton=1");
        return (string?)read.ExecuteScalar() ?? StorageBlockStore.SameVolume;
    }

    internal StorageVolume[] Volumes()
    {
        using var command = Command("""
            SELECT v.id,v.path,v.disk,v.location,v.quota,v.reserve,v.priority,v.mode,coalesce(s.bytes,0),d.volume IS NOT NULL
            FROM local_volumes v LEFT JOIN local_system_reserves s ON s.volume=v.id
            LEFT JOIN local_volume_detach d ON d.volume=v.id ORDER BY v.path
            """);
        using var rows = command.ExecuteReader();
        var volumes = new List<StorageVolume>();
        while (rows.Read())
            volumes.Add(new(Guid.ParseExact(rows.GetString(0), "N"), rows.GetString(1), rows.GetString(2), rows.GetString(3),
                rows.GetInt64(4), rows.GetInt64(5), rows.GetInt32(6), (StorageVolumeMode)rows.GetInt32(7), rows.GetInt64(8), rows.GetBoolean(9)));
        return volumes.ToArray();
    }

    internal Guid DefaultVolume()
    {
        using var command = Command("SELECT volume FROM local_default_volume_identity WHERE singleton=1");
        return command.ExecuteScalar() is string id ? Guid.ParseExact(id, "N") : Guid.Empty;
    }

    internal bool HasLegacyDefaultVolume()
    {
        using var command = Command("SELECT 1 FROM local_default_volume WHERE singleton=1");
        return command.ExecuteScalar() is not null;
    }

    internal void RememberDefaultVolume(Guid id, SqliteTransaction? transaction = null)
    {
        using var command = Command("""
            INSERT OR IGNORE INTO local_default_volume(singleton) VALUES(1);
            INSERT INTO local_default_volume_identity(singleton,volume) VALUES(1,$volume)
            ON CONFLICT(singleton) DO UPDATE SET volume=excluded.volume;
            """, ("$volume", id.ToString("N")));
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
        using var detach = Command(volume.DetachRequested
            ? "INSERT OR IGNORE INTO local_volume_detach(volume) VALUES($id)"
            : "DELETE FROM local_volume_detach WHERE volume=$id", ("$id", volume.Id.ToString("N")));
        detach.Transaction = transaction;
        detach.ExecuteNonQuery();
        if (initializeDefault) RememberDefaultVolume(volume.Id, transaction);
        transaction.Commit();
    }

    internal StoragePressure PreviousPressure()
    {
        using var command = Command("SELECT node,disks FROM local_volume_pressure WHERE singleton=1");
        using var row = command.ExecuteReader();
        return row.Read()
            ? new(row.GetBoolean(0), System.Text.Json.JsonSerializer.Deserialize<HashSet<string>>(row.GetString(1)) ?? [], null)
            : new(false, [], null);
    }

    internal void RememberPressure(StoragePressure pressure)
    {
        using var command = Command("""
            INSERT INTO local_volume_pressure(singleton,node,disks) VALUES(1,$node,$disks)
            ON CONFLICT(singleton) DO UPDATE SET node=excluded.node,disks=excluded.disks;
            """, ("$node", pressure.Node), ("$disks", System.Text.Json.JsonSerializer.Serialize(pressure.Disks)));
        command.ExecuteNonQuery();
    }

    internal bool IsPinned(StorageBlockId block)
    {
        using var command = Command("SELECT 1 FROM local_block_pins WHERE domain=$domain AND hash=$hash",
            ("$domain", block.Domain.ToString("N")), ("$hash", block.Hash));
        return command.ExecuteScalar() is not null;
    }

    internal void Pin(StorageBlockId block)
    {
        using var command = Command("INSERT OR IGNORE INTO local_block_pins(domain,hash) VALUES($domain,$hash)",
            ("$domain", block.Domain.ToString("N")), ("$hash", block.Hash));
        command.ExecuteNonQuery();
    }

    internal int PendingBlocks(Guid volume, bool keepSystem)
    {
        using var command = Command("SELECT count(*) FROM local_blocks WHERE volume=$volume AND ($all OR domain<>$system)",
            ("$volume", volume.ToString("N")), ("$all", !keepSystem), ("$system", StorageMetadata.SystemArea.ToString("N")));
        return checked((int)(long)command.ExecuteScalar()!);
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

    internal StorageBlockLocation[] DrainLocations(Guid volume, bool keepSystem, StorageBlockId? after, int limit)
    {
        using var command = Command("""
            SELECT domain,hash,length,allocated FROM local_blocks
            WHERE volume=$volume AND ($all OR domain<>$system)
              AND (domain>$afterDomain OR (domain=$afterDomain AND hash>$afterHash))
            ORDER BY domain,hash LIMIT $limit
            """, ("$volume", volume.ToString("N")), ("$all", !keepSystem), ("$system", StorageMetadata.SystemArea.ToString("N")),
            ("$afterDomain", after?.Domain.ToString("N") ?? ""), ("$afterHash", after?.Hash ?? ""), ("$limit", limit));
        using var rows = command.ExecuteReader();
        var result = new List<StorageBlockLocation>();
        while (rows.Read())
            result.Add(new(new(Guid.ParseExact(rows.GetString(0), "N"), rows.GetString(1)), volume, rows.GetInt32(2), rows.GetInt64(3)));
        return result.ToArray();
    }

    internal const int ReclaimPage = 1024;

    internal StorageBlockLocation[] ReclaimLocations(Guid[] volumes, bool includeSystem = true, int offset = 0)
    {
        if (volumes.Length == 0) return [];
        var bindings = volumes.Select((id, number) => ("$volume" + number, (object)id.ToString("N"))).ToArray();
        var names = string.Join(',', bindings.Select(binding => binding.Item1));
        using var command = Command($"""
            SELECT b.domain,b.hash,b.volume,b.length,b.allocated FROM local_blocks b
            LEFT JOIN local_replica_cache c USING(volume,domain,hash)
            WHERE b.volume IN ({names})
              AND ($system='' OR b.domain<>$system)
              AND NOT EXISTS(SELECT 1 FROM local_block_pins p WHERE p.domain=b.domain AND p.hash=b.hash)
            ORDER BY c.source IS NULL,b.allocated DESC,b.domain,b.hash,b.volume LIMIT $limit OFFSET $offset
            """, [.. bindings, ("$system", includeSystem ? "" : StorageMetadata.SystemArea.ToString("N")),
                ("$limit", ReclaimPage), ("$offset", offset)]);
        using var rows = command.ExecuteReader();
        var result = new List<StorageBlockLocation>();
        while (rows.Read())
            result.Add(new(new(Guid.ParseExact(rows.GetString(0), "N"), rows.GetString(1)),
                Guid.ParseExact(rows.GetString(2), "N"), rows.GetInt32(3), rows.GetInt64(4)));
        return result.ToArray();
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

    internal long CachedBytes(Guid id)
    {
        using var command = Command("""
            SELECT coalesce(sum(b.allocated),0) FROM local_blocks b
            JOIN local_replica_cache c USING(volume,domain,hash) WHERE b.volume=$id
            """, ("$id", id.ToString("N")));
        return (long)command.ExecuteScalar()!;
    }

    internal StorageCachedReplica[] CachedReplicas(Guid? volume = null, int limit = 64)
    {
        using var command = Command("""
            SELECT c.domain,c.hash,c.volume,b.length,b.allocated,c.source,c.version FROM local_replica_cache c
            JOIN local_blocks b USING(volume,domain,hash) WHERE $volume='' OR c.volume=$volume
            ORDER BY b.allocated DESC,c.hash LIMIT $limit
            """, ("$volume", volume?.ToString("N") ?? ""), ("$limit", limit));
        using var rows = command.ExecuteReader();
        var replicas = new List<StorageCachedReplica>();
        while (rows.Read()) replicas.Add(new(new(new(Guid.ParseExact(rows.GetString(0), "N"), rows.GetString(1)),
            Guid.ParseExact(rows.GetString(2), "N"), rows.GetInt32(3), rows.GetInt64(4)), rows.GetString(5), Guid.ParseExact(rows.GetString(6), "N")));
        return replicas.ToArray();
    }

    internal bool IsCached(StorageBlockLocation block)
    {
        using var command = ReplicaCommand("SELECT 1 FROM local_replica_cache WHERE volume=$volume AND domain=$domain AND hash=$hash", block);
        return command.ExecuteScalar() is not null;
    }

    internal void Promote(StorageBlockLocation block)
    {
        using var command = ReplicaCommand("DELETE FROM local_replica_cache WHERE volume=$volume AND domain=$domain AND hash=$hash", block);
        command.ExecuteNonQuery();
    }

    internal void Cache(StorageCachedReplica replica, SqliteTransaction transaction)
    {
        using var command = ReplicaCommand("""
            INSERT OR IGNORE INTO local_replica_cache(volume,domain,hash,source,version) VALUES($volume,$domain,$hash,$source,$version)
            """, replica.Block, ("$source", replica.Source), ("$version", replica.Version.ToString("N")));
        command.Transaction = transaction;
        command.ExecuteNonQuery();
    }

    SqliteCommand ReplicaCommand(string sql, StorageBlockLocation block, params (string Name, object Value)[] values) => Command(sql,
        [("$volume", block.Volume.ToString("N")), ("$domain", block.Block.Domain.ToString("N")), ("$hash", block.Block.Hash), .. values]);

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

    internal void RemoveBlock(StorageBlockLocation block, bool transferPin = false)
    {
        using var command = Command("DELETE FROM local_blocks WHERE volume=$volume AND domain=$domain AND hash=$hash",
            ("$volume", block.Volume.ToString("N")), ("$domain", block.Block.Domain.ToString("N")), ("$hash", block.Block.Hash));
        using var transaction = transferPin ? Begin() : null;
        command.Transaction = transaction;
        command.ExecuteNonQuery();
        if (transaction is null) return;
        using var release = Command("""
            DELETE FROM local_block_pins WHERE domain=$domain AND hash=$hash
              AND NOT EXISTS(SELECT 1 FROM local_blocks WHERE domain=$domain AND hash=$hash)
            """, ("$domain", block.Block.Domain.ToString("N")), ("$hash", block.Block.Hash));
        release.Transaction = transaction;
        release.ExecuteNonQuery();
        transaction.Commit();
    }

    internal void Reconcile(Guid volume, IReadOnlyCollection<StorageBlockLocation> present)
    {
        var cached = CachedReplicas(volume, limit: -1).ToDictionary(replica => replica.Block.Block);
        using var transaction = connection.BeginTransaction();
        using var delete = Command("DELETE FROM local_blocks WHERE volume=$volume", ("$volume", volume.ToString("N")));
        delete.Transaction = transaction;
        delete.ExecuteNonQuery();
        foreach (var block in present)
        {
            SaveBlock(block, transaction);
            if (cached.TryGetValue(block.Block, out var replica)) Cache(replica with { Block = block }, transaction);
        }
        transaction.Commit();
    }

    public void Dispose() => connection.Dispose();
}
