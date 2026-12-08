using System.Text.Json;

namespace Pnt;

internal sealed partial class StorageMetadata
{
    internal void NotePlacement(string peer, StorageBlockId block) => Execute("""
        INSERT OR IGNORE INTO vfs_owned_placements(area,hash,author) VALUES($area,$hash,$peer)
        """, ("$area", Id(block.Domain)), ("$hash", block.Hash), ("$peer", peer));

    internal bool OwnsPlacement(string peer, StorageBlockId block)
    {
        using var command = Query("SELECT 1 FROM vfs_owned_placements WHERE area=$area AND hash=$hash AND author=$peer",
            ("$area", Id(block.Domain)), ("$hash", block.Hash), ("$peer", peer));
        return command.ExecuteScalar() is not null;
    }

    internal void NotePlacement(StoragePlacementProof proof)
    {
        var call = proof.Placement.Request;
        Execute("""
            INSERT INTO vfs_remote_placements(area,hash,node,receipt) VALUES($area,$hash,$node,$receipt)
            ON CONFLICT(area,hash,node) DO UPDATE SET receipt=excluded.receipt
            """, ("$area", Id(call.Area)), ("$hash", call.Hashes.Single()), ("$node", call.Target),
            ("$receipt", JsonSerializer.Serialize(proof, App.Json)));
    }

    internal string[] PlacementHolders(StorageBlockId block) => Read(
        "SELECT node FROM vfs_remote_placements WHERE area=$area AND hash=$hash ORDER BY node", row => row.GetString(0),
        ("$area", Id(block.Domain)), ("$hash", block.Hash)).ToArray();

    internal StorageReplicaItem[] ReplicaBatch(Guid area, Guid? file)
    {
        return Read("""
            SELECT p.version,p.offset,p.length,p.hash FROM vfs_parts p
            JOIN vfs_versions v ON v.id=p.version JOIN vfs_entries e ON e.id=v.entry
            LEFT JOIN vfs_replication_cursors c ON c.area=e.area AND $file=''
            WHERE e.area=$area AND ($file='' OR e.id=$file) AND (c.version IS NULL OR (p.version,p.offset)>(c.version,c.offset))
            ORDER BY p.version,p.offset LIMIT 16
            """, row => new StorageReplicaItem(Id(row, 0), new(row.GetInt64(1), row.GetInt32(2), row.GetString(3))),
            ("$area", Id(area)), ("$file", file is { } id ? Id(id) : "")).ToArray();
    }

    internal void ReplicaCursor(Guid area, StorageReplicaItem? item)
    {
        if (item is null) Execute("DELETE FROM vfs_replication_cursors WHERE area=$area", ("$area", Id(area)));
        else Execute("""
            INSERT INTO vfs_replication_cursors(area,version,offset) VALUES($area,$version,$offset)
            ON CONFLICT(area) DO UPDATE SET version=excluded.version,offset=excluded.offset
            """, ("$area", Id(area)), ("$version", Id(item.Version)), ("$offset", item.Extent.Offset));
    }
}
