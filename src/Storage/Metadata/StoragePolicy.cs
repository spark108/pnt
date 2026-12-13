namespace Pnt.Storage;

internal record StoragePolicy(string Mode, int Minimum, int Target, Guid? Root = null)
{
    internal static StoragePolicy Default(StorageArea area) => area.Id == StorageMetadata.SystemArea
        ? new("protected", 2, 3) : For(area.Policy);

    internal static StoragePolicy For(string mode, int? minimum = null, int? target = null)
    {
        var defaults = mode switch
        {
            "capacity" => new StoragePolicy(mode, 1, 1),
            "balanced" => new(mode, 1, 2),
            "protected" => new(mode, 1, 3),
            "strict" => new(mode, 2, 2),
            _ => throw new ArgumentException("Неизвестная политика PNT Storage.")
        };
        var result = defaults with { Minimum = minimum ?? defaults.Minimum, Target = target ?? (mode == "strict" && minimum.HasValue ? minimum.Value : defaults.Target) };
        if (result.Minimum < 1 || result.Target < result.Minimum || mode == "strict" && result.Minimum != result.Target)
            throw new ArgumentException("Укажите положительный минимум, цель не ниже минимума и равные значения для Strict.");
        return result;
    }
}

internal sealed partial class StorageMetadata
{
    internal StoragePolicy Policy(StorageArea area, Guid objectId) => Read("""
        WITH RECURSIVE ancestors(id,parent,depth) AS (
          SELECT id,parent,0 FROM vfs_entries WHERE id=$id
          UNION ALL SELECT e.id,e.parent,a.depth+1 FROM vfs_entries e JOIN ancestors a ON a.parent=e.id)
        SELECT p.mode,p.minimum,p.target,p.entry FROM ancestors a JOIN vfs_policies p ON p.entry=a.id ORDER BY a.depth LIMIT 1
        """, row => new StoragePolicy(row.GetString(0), row.GetInt32(1), row.GetInt32(2), Id(row, 3)), ("$id", Id(objectId)))
        .SingleOrDefault() ?? StoragePolicy.Default(area);

    internal void PolicySet(Guid objectId, StoragePolicy value) => Execute("""
        INSERT INTO vfs_policies(entry,mode,minimum,target) VALUES($id,$mode,$minimum,$target)
        ON CONFLICT(entry) DO UPDATE SET mode=excluded.mode,minimum=excluded.minimum,target=excluded.target
        """, ("$id", Id(objectId)), ("$mode", value.Mode), ("$minimum", value.Minimum), ("$target", value.Target));

    internal void PolicyClear(Guid objectId) => Execute("DELETE FROM vfs_policies WHERE entry=$id", ("$id", Id(objectId)));
}
