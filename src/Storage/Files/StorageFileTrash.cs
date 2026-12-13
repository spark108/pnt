namespace Pnt.Storage;

internal sealed partial class StorageFileSystem
{
    internal StorageTrashItem[] ListTrash(string name) => ReadMetadata(meta => meta.TrashItems(meta.Area(name).Id));

    internal StorageTrashItem[] ListWindowsTrash(string name, string owner) => ListTrash(name)
        .Where(item => item.Node == node && StringComparer.OrdinalIgnoreCase.Equals(item.WindowsOwner, owner) && item.WindowsName is not null)
        .ToArray();

    internal StorageTrashItem MoveToTrash(string name, string path, bool recursive, bool? directory = null, Guid? file = null,
        string? windowsOwner = null, string? windowsName = null) => Change(meta =>
    {
        var entry = RemovableEntry(meta, name, path, directory, file);
        if (entry.Deleted) throw new FileNotFoundException("Объект уже удалён из дерева PNT Storage.");
        if ((windowsOwner is not null || windowsName is not null) && !StorageTrashChange.ValidWindowsName(windowsOwner, windowsName))
            throw new ArgumentException("Недопустимое имя объекта корзины Windows.");
        return Trash(meta, entry, recursive, windowsOwner, windowsName);
    });

    static StorageEntry RemovableEntry(StorageMetadata meta, string name, string path, bool? directory, Guid? file)
    {
        var area = Writable(meta, name);
        var entry = file is { } id ? meta.Entry(id) : meta.Resolve(area.Id, StoragePath.Parse(path));
        if (entry.Area != area.Id || entry.Parent is null) throw new UnauthorizedAccessException("Корень области PNT Storage защищён.");
        if (directory is { } required && entry.Directory != required)
            throw new IOException(required ? "Указанный путь не является каталогом." : "Указанный путь является каталогом.");
        return entry;
    }

    StorageTrashItem Trash(StorageMetadata meta, StorageEntry entry, bool recursive, string? windowsOwner, string? windowsName)
    {
        if (!recursive && entry.Directory && meta.Children(entry.Id).Length != 0) throw new StorageDirectoryNotEmptyException();
        var parts = new Stack<string>();
        var current = entry;
        var ancestors = new HashSet<Guid>();
        while (current.Parent is { } parent)
        {
            if (!ancestors.Add(current.Id)) throw new InvalidDataException("Цикл в пути объекта PNT Storage.");
            parts.Push(current.Name);
            current = meta.Entry(parent);
        }
        var path = "/" + string.Join('/', parts);
        StoragePath.Parse(path);
        var entries = meta.Subtree(entry);
        var size = entries.Where(item => !item.Directory)
            .Sum(item => meta.Versions(item.Id).Where(version => version.Head).Select(version => version.Size).DefaultIfEmpty().Max());
        var item = new StorageTrashItem(Guid.NewGuid(), path, entry.Directory, App.Now, size, node, windowsOwner, windowsName);
        meta.Delete(entry, recursive);
        meta.RecordTrashDeletion(entry, entries, item, identity);
        meta.ReconcileIfShared(entry.Area, identity);
        return item;
    }

    internal StorageEntry RestoreTrash(string name, Guid id, string? destination = null) => Change(meta =>
    {
        var area = Writable(meta, name);
        var (item, rootId) = meta.TrashItem(area.Id, id);
        var target = Target(meta, area.Id, destination ?? item.Path);
        if (meta.Child(target.Parent.Id, target.Name) is not null) throw new StoragePathOccupiedException();
        var members = meta.TrashMembers(area.Id, id, rootId);
        var root = members.Single(member => member.Id == rootId);
        var children = members.ToLookup(member => member.Parent);
        var restored = RestoreTrashEntry(meta, area, root, target.Parent.Id, target.Name);
        var pending = new Queue<(StorageEntry Old, StorageEntry New)>();
        pending.Enqueue((root, restored));
        var count = 1;
        while (pending.TryDequeue(out var parent))
        {
            foreach (var child in children[parent.Old.Id])
            {
                if (child.Id == rootId || !parent.Old.Directory || ++count > members.Length)
                    throw new InvalidDataException("Повреждено дерево объекта в корзине PNT Storage.");
                pending.Enqueue((child, RestoreTrashEntry(meta, area, child, parent.New.Id, child.Name)));
            }
        }
        if (count != members.Length) throw new InvalidDataException("В корзине отсутствует часть дерева объекта PNT Storage.");
        meta.CloseTrash(root, id, identity);
        meta.ReconcileIfShared(area.Id, identity);
        return meta.Entry(restored.Id);
    });

    StorageEntry RestoreTrashEntry(StorageMetadata meta, StorageArea area, StorageEntry source, Guid parent, string name)
    {
        if (meta.Child(parent, name) is not null) throw new StoragePathOccupiedException();
        var restored = meta.Insert(source.Area, parent, name, source.Directory);
        var priority = meta.Priority(source.Area, source.Id);
        if (priority != StoragePriority.Medium) meta.SetPriority(restored, priority, recursive: false, identity);
        if (meta.Policy(area, source.Id) is { } policy && policy.Root == source.Id) meta.PolicySet(restored.Id, policy);
        meta.RecordEntry(restored, identity);
        if (!source.Directory)
        {
            foreach (var version in meta.Versions(source.Id).Where(value => value.Head))
            {
                meta.Verify(source.Area, version);
                meta.RecordVersion(source.Area, meta.PublishCopy(restored, version, node, [version.Id]), identity);
            }
        }
        if (meta.Entry(source.Id).BasicInfo is { } basic) meta.SetBasicInfo(restored.Id, basic);
        return restored;
    }

    internal void PurgeTrash(string name, Guid id) => Change(meta =>
    {
        var area = Writable(meta, name).Id;
        meta.CloseTrash(meta.Entry(meta.TrashItem(area, id).Root), id, identity);
        return true;
    });

    internal int EmptyTrash(string name) => Change(meta =>
    {
        var area = Writable(meta, name).Id;
        var items = meta.TrashItems(area);
        foreach (var item in items) meta.CloseTrash(meta.Entry(meta.TrashItem(area, item.Id).Root), item.Id, identity);
        return items.Length;
    });

    static (Guid Root, StorageEntry Entry) TrashEntry(StorageMetadata meta, Guid area, Guid id, string relativePath)
    {
        var (_, root) = meta.TrashItem(area, id);
        var entry = meta.Entry(root);
        var parts = StoragePath.Parse(relativePath);
        foreach (var part in parts)
        {
            if (!entry.Directory) throw new DirectoryNotFoundException("Каталог в корзине PNT Storage не найден.");
            entry = meta.TrashChildren(area, id, root, entry.Id, part).SingleOrDefault() ??
                throw new FileNotFoundException("Путь в корзине PNT Storage не найден.");
        }
        return (root, entry);
    }

    static StorageFileInfo TrashInfo(StorageMetadata meta, StorageEntry entry) =>
        Info(meta, entry with { BasicInfo = meta.Entry(entry.Id).BasicInfo });

    internal StorageFileInfo TrashStat(string name, Guid id, string relativePath = "") => ReadMetadata(meta =>
        TrashInfo(meta, TrashEntry(meta, meta.Area(name).Id, id, relativePath).Entry));

    internal StorageFileInfo[] TrashChildren(string name, Guid id, string relativePath = "") => ReadMetadata(meta =>
    {
        var area = meta.Area(name).Id;
        var (root, entry) = TrashEntry(meta, area, id, relativePath);
        if (!entry.Directory) throw new DirectoryNotFoundException("Указан файл в корзине PNT Storage.");
        return meta.TrashChildren(area, id, root, entry.Id).Select(child => TrashInfo(meta, child)).ToArray();
    });

    internal StorageRead OpenTrash(string name, Guid id, string relativePath = "") => ReadMetadata(meta =>
    {
        var area = meta.Area(name).Id;
        var entry = FileEntry(TrashEntry(meta, area, id, relativePath).Entry);
        var version = Select(meta, entry.Id, null);
        meta.Verify(area, version);
        return new StorageRead(area, version);
    });
}
