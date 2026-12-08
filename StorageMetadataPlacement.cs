using System.Text.Json;

namespace Pnt;

internal record StorageGcArea(Guid Area, string? Name, long PhysicalBlocks, long ReferencedCopies, long PendingCopies,
    long CopiesWithoutKnownReference, long UnreferencedBytes);

internal sealed partial class StorageMetadata
{
    internal long UniqueBytes()
    {
        using var query = Query("""
            SELECT coalesce(sum(length),0) FROM (
              SELECT max(p.length) AS length FROM vfs_parts p
              JOIN vfs_versions v ON v.id=p.version JOIN vfs_entries e ON e.id=v.entry
              GROUP BY e.area,p.hash
            )
            """);
        return (long)query.ExecuteScalar()!;
    }

    internal bool MayCache(StorageBlockId block)
    {
        if (block.Domain == SystemArea) return false;
        var area = Areas().Single(value => value.Id == block.Domain);
        var files = Read("""
            SELECT DISTINCT e.id FROM vfs_parts p JOIN vfs_versions v ON v.id=p.version
            JOIN vfs_entries e ON e.id=v.entry WHERE e.area=$area AND p.hash=$hash
            """, row => Id(row, 0), ("$area", Id(block.Domain)), ("$hash", block.Hash));
        return files.Count != 0 && files.All(file => Policy(area, file).Minimum == 1);
    }
    internal StorageGcArea[] GcPlan(Guid? area)
    {
        return Read("""
            WITH marked AS (
              SELECT b.domain,b.allocated,
                EXISTS(SELECT 1 FROM vfs_parts p JOIN vfs_versions v ON v.id=p.version JOIN vfs_entries e ON e.id=v.entry
                       WHERE e.area=b.domain AND p.hash=b.hash) AS used,
                EXISTS(SELECT 1 FROM vfs_draft_parts p JOIN vfs_drafts d ON d.id=p.draft WHERE d.area=b.domain AND p.hash=b.hash)
                  OR EXISTS(SELECT 1 FROM vfs_owned_placements o WHERE o.area=b.domain AND o.hash=b.hash) AS pending
              FROM local_blocks b WHERE $area='' OR b.domain=$area)
            SELECT m.domain,a.name,count(*),sum(m.used),sum(NOT m.used AND m.pending),sum(NOT m.used AND NOT m.pending),
                   sum(CASE WHEN NOT m.used AND NOT m.pending THEN m.allocated ELSE 0 END)
            FROM marked m LEFT JOIN vfs_areas a ON a.id=m.domain GROUP BY m.domain,a.name ORDER BY a.name
            """, row => new StorageGcArea(Id(row, 0), row.IsDBNull(1) ? null : row.GetString(1), row.GetInt64(2), row.GetInt64(3),
                row.GetInt64(4), row.GetInt64(5), row.GetInt64(6)), ("$area", area is { } id ? Id(id) : "")).ToArray();
    }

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
            SELECT p.version,p.offset,p.length,p.hash,v.entry FROM vfs_parts p
            JOIN vfs_versions v ON v.id=p.version JOIN vfs_entries e ON e.id=v.entry
            LEFT JOIN vfs_replication_cursors c ON c.area=e.area AND $file=''
            WHERE e.area=$area AND ($file='' OR e.id=$file) AND (c.version IS NULL OR (p.version,p.offset)>(c.version,c.offset))
            ORDER BY p.version,p.offset LIMIT 16
            """, row => new StorageReplicaItem(Id(row, 0), new(row.GetInt64(1), row.GetInt32(2), row.GetString(3)), Id(row, 4)),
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
