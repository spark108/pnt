namespace Pnt;

internal sealed partial class StorageFileSystem
{
    static readonly string[] systemVirtualDirectories = ["/mnt"];

    static bool IsSystem(string area) => area.Equals("system", StringComparison.OrdinalIgnoreCase);

    static bool Named(string actual, string expected) => actual.Equals(expected, StringComparison.OrdinalIgnoreCase);

    static bool Within(string path, string root) => Named(path, root) || path.StartsWith(root + '/', StringComparison.OrdinalIgnoreCase);

    static string LogicalPath(string[] parts) => "/" + string.Join('/', parts);

    // A mount exposes the target area directly through its own namespace and permissions.
    // The system entry is a regular descriptor file, so directory walks have no return edge.
    static (string Area, string Path)? SystemMountTarget(string[] parts) =>
        parts is [var root, var area, .. var suffix] && Named(root, "mnt") && !IsSystem(area)
            ? (area, LogicalPath(suffix)) : null;

    StorageSystemView.Resource? ResolveSystemView(string[] parts, bool includeLocal)
    {
        var path = LogicalPath(parts);
        if (Within(path, StorageSystemView.Root)) return systemView.Resolve(path, includeLocal);
        if (Named(path, "/mnt/system")) return SystemMountDescriptor();
        if (Named(path, "/mnt")) return SystemDirectory("/mnt");
        if (Within(path, "/mnt")) throw new FileNotFoundException("Virtual PNT resource not found.");
        return null;
    }

    StorageSystemView.Resource SystemDirectory(string path) => systemView.Directory(path, StorageMetadata.SystemArea);

    StorageSystemView.Resource SystemMountDescriptor() => systemView.Json("/mnt/system", new { Area = "system", Path = "/" });

    StorageFileInfo[] SystemViewChildren(StorageSystemView.Resource folder, bool includeLocal)
    {
        Folder(folder.Info.Entry);
        return folder.Path switch
        {
            "/mnt" => [.. ReadMetadata(meta => meta.Areas().Where(area => area.Id != StorageMetadata.SystemArea)
                .Select(area => MountRootInfo(meta, area)).ToArray()), SystemMountDescriptor().Info],
            _ => systemView.Resources(includeLocal).Where(resource => resource.Info.Entry.Parent == folder.Info.Entry.Id)
                .Select(resource => resource.Info).ToArray()
        };
    }

    static StorageFileInfo MountRootInfo(StorageMetadata meta, StorageArea area)
    {
        var entry = meta.Entry(area.Id) with { Parent = StorageSystemView.Id("/mnt") };
        return Info(meta, entry);
    }

    StorageFileInfo[] DirectoryChildren(StorageMetadata meta, StorageEntry directory, bool includeLocal)
    {
        var children = meta.Children(Folder(directory).Id);
        if (directory.Id == StorageMetadata.SystemArea)
        {
            var entries = children.Where(child => !Named(child.Name, ".pnt") && !Named(child.Name, "mnt"));
            return [.. entries.Select(child => Info(meta, child)), systemView.Directory(StorageSystemView.Root, directory.Id).Info,
                systemView.Directory("/mnt", directory.Id).Info];
        }
        return children.Select(child => Info(meta, child)).ToArray();
    }
}
