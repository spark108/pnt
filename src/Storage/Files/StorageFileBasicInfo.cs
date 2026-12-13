namespace Pnt.Storage;

internal sealed record StorageBasicInfo(uint? Attributes = null, long? CreationTime = null, long? LastAccessTime = null,
    long? LastWriteTime = null, long? ChangeTime = null)
{
    internal const uint AttributeMask = (uint)(FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System |
        FileAttributes.Archive | FileAttributes.NotContentIndexed | FileAttributes.Temporary | FileAttributes.Offline);
    internal const uint AcceptedAttributes = AttributeMask | (uint)(FileAttributes.Directory | FileAttributes.Normal);
    static readonly long MaxFileTime = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc();

    internal void Validate()
    {
        if ((Attributes.GetValueOrDefault() & ~AcceptedAttributes) != 0)
            throw new ArgumentException("PNT Storage не поддерживает заданные атрибуты файла.");
        if (!ValidTime(CreationTime) || !ValidTime(LastAccessTime) || !ValidTime(LastWriteTime) || !ValidTime(ChangeTime))
            throw new ArgumentException("Недопустимое время файла PNT Storage.");
    }

    static bool ValidTime(long? time) => time is null || time >= 0 && time <= MaxFileTime;

    internal StorageBasicInfo ApplyTo(StorageBasicInfo previous) => new(
        (Attributes & AttributeMask) ?? previous.Attributes,
        CreationTime ?? previous.CreationTime,
        LastAccessTime ?? previous.LastAccessTime,
        LastWriteTime ?? previous.LastWriteTime,
        ChangeTime ?? previous.ChangeTime);
}

internal sealed partial class StorageFileSystem
{
    internal StorageFileInfo Stat(string area, Guid id) => ReadMetadata(meta => Info(meta, EntryInArea(meta, meta.Area(area), id)));

    internal StorageFileInfo SetBasicInfo(string area, Guid id, StorageBasicInfo change)
    {
        change.Validate();
        return Change(meta =>
        {
            var entry = EntryInArea(meta, Writable(meta, area), id);
            if (entry.Parent is null) throw new UnauthorizedAccessException("Корень области PNT Storage защищён.");
            if (entry.Deleted) throw new FileNotFoundException("Объект PNT Storage удалён.");
            var previous = entry.BasicInfo ?? new StorageBasicInfo();
            var updated = change.ApplyTo(previous);
            const uint hidden = (uint)FileAttributes.Hidden;
            // Windows can return the name-derived bit when it updates another attribute.
            if (StoragePath.IsHiddenName(entry.Name) && (previous.Attributes.GetValueOrDefault() & hidden) == 0)
                updated = updated with { Attributes = updated.Attributes & ~hidden };
            if (updated == previous) return Info(meta, entry);
            meta.SetBasicInfo(id, updated);
            return Info(meta, entry with { BasicInfo = updated });
        });
    }

    static StorageEntry EntryInArea(StorageMetadata meta, StorageArea area, Guid id)
    {
        var entry = meta.Entry(id);
        if (entry.Area != area.Id) throw new UnauthorizedAccessException("Объект принадлежит другой области PNT Storage.");
        return entry;
    }
}
