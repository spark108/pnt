using System.Text.Json;

namespace Pnt.Storage;

internal record StorageGcArea(Guid Area, string? Name, long PhysicalBlocks, long ReferencedCopies, long PendingCopies,
    long CopiesWithoutKnownReference, long UnreferencedBytes);
internal record StorageAreaStatus(string Name, long LogicalBytes, long UniqueBytes, long Blocks, long UnderReplicatedBlocks);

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

    internal StorageAreaStatus[] AreaStatus(string self, Guid[] readableVolumes)
    {
        var defaults = Areas().Select(area =>
        {
            var policy = StoragePolicy.Default(area);
            return new { area = Id(area.Id), target = policy.Target, minimum = policy.Minimum };
        });
        var peers = SyncTargets().Where(peer => peer.Node != self).Select(peer => new { area = Id(peer.Area), node = peer.Node });
        return Read("""
            WITH RECURSIVE
            readable AS (SELECT value FROM json_each($volumes)),
            eligible AS (SELECT value->>'area', value->>'node' FROM json_each($peers)),
            entry_targets(id,area,target,minimum) AS (
              SELECT r.id,r.area,coalesce(p.target,d.value->>'target'),coalesce(p.minimum,d.value->>'minimum')
              FROM json_each($defaults) d JOIN vfs_entries r ON r.id=d.value->>'area'
              LEFT JOIN vfs_policies p ON p.entry=r.id
              UNION ALL
              SELECT e.id,e.area,coalesce(p.target,t.target),coalesce(p.minimum,t.minimum)
              FROM entry_targets t JOIN vfs_entries e ON e.area=t.area AND e.parent=t.id
              LEFT JOIN vfs_policies p ON p.entry=e.id
            ),
            blocks AS (
              SELECT t.area,p.hash,sum(p.length) AS logical_bytes,max(p.length) AS unique_bytes,
                max(CASE level.priority WHEN 0 THEN t.minimum WHEN 2 THEN max(2,t.target) ELSE t.target END) AS target
              FROM entry_targets t JOIN vfs_versions v ON v.entry=t.id JOIN vfs_parts p ON p.version=v.id
              LEFT JOIN vfs_entry_priorities level ON level.area=t.area AND level.entry=t.id
              GROUP BY t.area,p.hash
            ),
            totals AS (
              SELECT b.area,sum(b.logical_bytes) AS logical_bytes,sum(b.unique_bytes) AS unique_bytes,count(*) AS blocks,
                sum(b.target > (
                  EXISTS(SELECT 1 FROM local_blocks l JOIN local_volumes v ON v.id=l.volume
                         WHERE l.domain=b.area AND l.hash=b.hash AND l.volume IN readable
                           AND v.mode IN ($readWrite,$readOnly)
                           AND NOT EXISTS(SELECT 1 FROM local_replica_cache c
                             WHERE c.volume=l.volume AND c.domain=l.domain AND c.hash=l.hash))
                  + (SELECT count(*) FILTER (WHERE (p.area,p.node) IN eligible) FROM vfs_remote_placements p
                     WHERE p.area=b.area AND p.hash=b.hash)
                )) AS under_replicated
              FROM blocks b GROUP BY b.area
            )
            SELECT a.name,coalesce(t.logical_bytes,0),coalesce(t.unique_bytes,0),coalesce(t.blocks,0),coalesce(t.under_replicated,0)
            FROM vfs_areas a LEFT JOIN totals t ON t.area=a.id ORDER BY a.name_key
            """, row => new StorageAreaStatus(row.GetString(0), row.GetInt64(1), row.GetInt64(2), row.GetInt64(3), row.GetInt64(4)),
            ("$defaults", JsonSerializer.Serialize(defaults)), ("$peers", JsonSerializer.Serialize(peers)),
            ("$volumes", JsonSerializer.Serialize(readableVolumes.Select(Id))),
            ("$readWrite", (int)StorageVolumeMode.ReadWrite), ("$readOnly", (int)StorageVolumeMode.ReadOnly)).ToArray();
    }

    internal StorageFileCoverage FileCoverage(Guid area, Guid version, string self, Guid[] readableVolumes,
        IReadOnlyDictionary<string, string> domains)
    {
        var peers = SyncTargets().Where(target => target.Area == area && target.Node != self)
            .Select(target => new { node = target.Node, domain = domains.GetValueOrDefault(target.Node, target.Node) });
        var localDomain = domains.GetValueOrDefault(self, self);
        using var query = Query("""
            WITH readable AS (SELECT value FROM json_each($volumes)),
            eligible AS (SELECT value->>'node' AS node, value->>'domain' AS domain FROM json_each($peers)),
            extents AS (SELECT hash, sum(length) AS bytes FROM vfs_parts WHERE version=$version GROUP BY hash),
            local_copies AS (
              SELECT extents.hash, extents.bytes,
                EXISTS(SELECT 1 FROM local_blocks b WHERE b.domain=$area AND b.hash=extents.hash
                       AND b.volume IN readable) AS local,
                EXISTS(SELECT 1 FROM local_blocks b JOIN local_volumes v ON v.id=b.volume
                       WHERE b.domain=$area AND b.hash=extents.hash AND b.volume IN readable
                         AND v.mode IN ($readWrite,$readOnly)
                         AND NOT EXISTS(SELECT 1 FROM local_replica_cache c
                           WHERE c.volume=b.volume AND c.domain=b.domain AND c.hash=b.hash)) AS stable
              FROM extents
            ),
            known AS (
              SELECT bytes, local, stable + (
                SELECT count(DISTINCT e.domain) FROM vfs_remote_placements p JOIN eligible e ON e.node=p.node
                WHERE p.area=$area AND p.hash=local_copies.hash AND (local_copies.stable=0 OR e.domain<>$localDomain)
              ) AS copies FROM local_copies
            ),
            coverage AS (
              SELECT coalesce(sum(bytes*local),0) AS local_bytes, min(copies) AS minimum, count(*) AS blocks FROM known
            )
            SELECT local_bytes, minimum, blocks, (SELECT count(*) FROM known WHERE copies>coverage.minimum)
            FROM coverage
            """, ("$area", Id(area)), ("$version", Id(version)), ("$peers", JsonSerializer.Serialize(peers)),
            ("$volumes", JsonSerializer.Serialize(readableVolumes.Select(Id))), ("$localDomain", localDomain),
            ("$readWrite", (int)StorageVolumeMode.ReadWrite), ("$readOnly", (int)StorageVolumeMode.ReadOnly));
        using var row = query.ExecuteReader();
        row.Read();
        var minimum = row.IsDBNull(1) ? 0 : row.GetInt32(1);
        return new(row.GetInt64(0), minimum == 0 ? null : minimum - 1 + row.GetInt64(3) / (decimal)row.GetInt64(2));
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

    internal StorageReplicaItem[] ReplicaBatch(Guid area, Guid? file, StoragePriority priority)
    {
        return Read("""
            SELECT p.version,p.offset,p.length,p.hash,v.entry FROM vfs_parts p
            JOIN vfs_versions v ON v.id=p.version JOIN vfs_entries e ON e.id=v.entry
            LEFT JOIN vfs_replication_cursors c ON c.area=$cursor AND $file=''
            WHERE e.area=$area AND ($file='' OR e.id=$file)
              AND (c.version IS NULL OR (p.version,p.offset)>(c.version,c.offset))
              AND $priority = (SELECT max(coalesce(level.priority,1))
                FROM vfs_parts refs JOIN vfs_versions ver ON ver.id=refs.version
                JOIN vfs_entries entry ON entry.id=ver.entry
                LEFT JOIN vfs_entry_priorities level ON level.area=entry.area AND level.entry=entry.id
                WHERE refs.hash=p.hash AND entry.area=e.area)
            ORDER BY p.version,p.offset LIMIT 16
            """, row => new StorageReplicaItem(Id(row, 0), new(row.GetInt64(1), row.GetInt32(2), row.GetString(3)), Id(row, 4), priority),
            ("$area", Id(area)), ("$file", file is { } id ? Id(id) : ""), ("$priority", (int)priority),
            ("$cursor", ReplicaCursorKey(area, priority))).ToArray();
    }

    static string ReplicaCursorKey(Guid area, StoragePriority priority) => $"{Id(area)}:{(int)priority}";

    internal void ReplicaCursor(Guid area, StoragePriority priority, StorageReplicaItem? item)
    {
        var key = ReplicaCursorKey(area, priority);
        if (item is null) Execute("DELETE FROM vfs_replication_cursors WHERE area=$area", ("$area", key));
        else Execute("""
            INSERT INTO vfs_replication_cursors(area,version,offset) VALUES($area,$version,$offset)
            ON CONFLICT(area) DO UPDATE SET version=excluded.version,offset=excluded.offset
            """, ("$area", key), ("$version", Id(item.Version)), ("$offset", item.Extent.Offset));
    }
}
