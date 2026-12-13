using System.Text.Json;

namespace Pnt.Storage;

internal sealed record StorageCoordinatorArea(Guid Area, StorageJournalCursor[] Journal, StorageJournalCursor[] Priorities);
internal sealed record StorageFileConflict(string Area, Guid File, string Name, string Kind, Guid[] Versions,
    int HeadCount, bool SameContent);
internal sealed record StorageConflictReport(StorageFileConflict[] Files, bool More);

internal sealed partial class StorageMetadata
{
    const int ReviewLimit = 128;

    // A legacy deletion can only disprove observation if the edit's clock is at least as high.
    const string UnresolvedDeletions = """
            WITH deletions AS (
              SELECT j.area,replace(json_extract(j.body,'$.entry.id'),'-','') AS entry,j.clock,j.author,d.context,
                row_number() OVER(PARTITION BY j.area,json_extract(j.body,'$.entry.id')
                  ORDER BY j.clock DESC,j.author DESC,j.epoch DESC,j.sequence DESC) AS rank
              FROM vfs_journal j LEFT JOIN vfs_journal_deletions d USING(area,author,epoch,sequence)
              LEFT JOIN vfs_journal_trash t USING(area,author,epoch,sequence)
              WHERE json_extract(j.body,'$.entry.deleted')=1 AND
                coalesce(t.closed,0)=0 AND
                ($file IS NULL OR replace(json_extract(j.body,'$.entry.id'),'-','')=$file)
            ), unobserved_edits AS (
              SELECT DISTINCT e.id FROM deletions d
              JOIN vfs_entries e ON e.area=d.area AND e.id=d.entry AND e.deleted=1
              JOIN vfs_versions v ON v.entry=e.id AND v.head=1
              JOIN vfs_journal j ON j.area=d.area AND
                replace(json_extract(j.body,'$.version.id'),'-','')=v.id
              WHERE d.rank=1 AND NOT EXISTS(
                SELECT 1 FROM vfs_entries replacement JOIN vfs_versions resolution ON resolution.entry=replacement.id,
                  json_each(resolution.parents) parent
                WHERE replacement.area=e.area AND replacement.id<>e.id AND replace(parent.value,'-','')=v.id
              ) AND (
                (d.context IS NULL AND j.clock>=d.clock AND NOT EXISTS(
                  SELECT 1 FROM deletions t WHERE t.area=d.area AND t.entry=d.entry AND t.clock=d.clock AND t.author=j.author)) OR
                (d.context IS NOT NULL AND NOT EXISTS(
                  SELECT 1 FROM json_each(d.context,'$.seen') stream
                  WHERE json_extract(stream.value,'$.author')=j.author AND
                    replace(json_extract(stream.value,'$.epoch'),'-','')=j.epoch AND
                    json_extract(stream.value,'$.sequence')>=j.sequence)))
            )
            """;

    internal bool HasDeletionConflict(Guid file)
    {
        using var query = Query(UnresolvedDeletions + " SELECT EXISTS(SELECT 1 FROM unobserved_edits)", ("$file", Id(file)));
        return (long)query.ExecuteScalar()! != 0;
    }

    internal StorageVersion[] VersionHistory(Guid area, Guid file) => Read("""
        WITH RECURSIVE history(id) AS (
          SELECT id FROM vfs_versions WHERE entry=$file
          UNION
          SELECT parent.id FROM history h JOIN vfs_versions child ON child.id=h.id
          JOIN json_each(child.parents) link JOIN vfs_versions parent ON parent.id=replace(link.value,'-','')
          JOIN vfs_entries entry ON entry.id=parent.entry AND entry.area=$area
          WHERE parent.entry<>$file
        )
        SELECT v.id,v.entry,v.size,v.digest,v.author,v.created,v.profile,v.parents,(v.entry=$file AND v.head=1)
        FROM vfs_versions v JOIN history h ON h.id=v.id ORDER BY v.created DESC,v.id
        """, VersionRow, ("$area", Id(area)), ("$file", Id(file))).ToArray();

    internal StorageConflictReport ReviewConflicts()
    {
        var candidates = Read(UnresolvedDeletions + """

            SELECT a.name,e.id,e.name,e.deleted,count(v.id)
              FROM vfs_entries e JOIN vfs_areas a ON a.id=e.area JOIN vfs_versions v ON v.entry=e.id AND v.head=1
              WHERE e.area!=$system AND e.directory=0
              GROUP BY e.id
              HAVING (e.deleted=0 AND count(v.id)>1) OR e.id IN (SELECT id FROM unobserved_edits)
              ORDER BY a.name_key,e.name_key,e.id LIMIT $limit
            """, row => (Area: row.GetString(0), File: Id(row, 1), Name: row.GetString(2),
                Deleted: row.GetBoolean(3), Heads: row.GetInt32(4)),
            ("$file", DBNull.Value), ("$system", Id(SystemArea)), ("$limit", ReviewLimit + 1));
        var report = candidates.Take(ReviewLimit).Select(candidate =>
        {
            var heads = Read(VersionsSql + " WHERE entry=$file AND head=1 ORDER BY id", VersionRow, ("$file", Id(candidate.File)));
            var equal = SameVersionContents(heads);
            return new StorageFileConflict(candidate.Area, candidate.File, candidate.Name,
                candidate.Deleted ? "deleted-and-edited" : "divergent-versions",
                heads.Take(8).Select(head => head.Id).ToArray(), candidate.Heads, equal);
        }).ToArray();
        return new(report, candidates.Count > ReviewLimit);
    }

    internal bool SameVersionContents(IReadOnlyList<StorageVersion> versions) => versions.Count > 1 &&
        versions.Skip(1).All(version => SameVersionContent(versions[0], version));

    bool SameVersionContent(StorageVersion first, StorageVersion other)
    {
        if (first.Size != other.Size || first.Profile != other.Profile) return false;
        using var difference = Query("""
            SELECT EXISTS(
                SELECT offset,length,hash FROM vfs_parts WHERE version=$first
                EXCEPT SELECT offset,length,hash FROM vfs_parts WHERE version=$other
              ) OR EXISTS(
                SELECT offset,length,hash FROM vfs_parts WHERE version=$other
                EXCEPT SELECT offset,length,hash FROM vfs_parts WHERE version=$first
              );
            """, ("$first", Id(first.Id)), ("$other", Id(other.Id)));
        return (long)difference.ExecuteScalar()! == 0;
    }
}

internal sealed partial class StorageFileSystem
{
    internal StorageCoordinatorArea[] CoordinatorCheckpoint(CancellationToken token) => ReadMetadata(meta =>
        meta.Areas().Where(area => area.Id != StorageMetadata.SystemArea).OrderBy(area => area.Id).Select(area =>
        {
            token.ThrowIfCancellationRequested();
            return new StorageCoordinatorArea(area.Id, meta.Streams(area.Id), meta.PriorityStreams(area.Id));
        }).ToArray());

    internal StorageConflictReport ReviewConflicts() => ReadMetadata(meta => meta.ReviewConflicts());
}

internal sealed partial class StorageControl
{
    internal string CoordinatorCheckpoint(CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        if (!IsConfigured) throw new IOException("Хранилище PNT Storage недоступно для снимка координатора.");
        return JsonSerializer.Serialize(UseFiles(files => files.CoordinatorCheckpoint(token), token), App.Json);
    }
}
