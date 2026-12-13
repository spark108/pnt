namespace Pnt;

internal sealed partial class StorageFileSystem
{
    static readonly string[] systemVirtualDirectories = ["/bin", "/bin/pnt", "/mnt", "/etc/pnt/local", "/var/logs/local",
        DeviceRoot, ClusterDevices];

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
        if (ActiveWebPath(path) is { } webPath) return ResolveWebView(webPath);
        if (Named(path, "/mnt/system")) return SystemMountDescriptor();
        if (Within(path, DeviceRoot)) return ResolveDeviceView(parts, path, includeLocal);
        if (Within(path, "/bin") || Within(path, "/mnt") || Within(path, "/etc/pnt/local") || Within(path, "/var/logs/local"))
        {
            var directory = systemVirtualDirectories.SingleOrDefault(candidate => Named(path, candidate));
            if (directory is not null) return SystemDirectory(directory, includeLocal);
            var parent = path[..path.LastIndexOf('/')];
            var localParent = systemVirtualDirectories.SingleOrDefault(candidate => Named(parent, candidate));
            if (includeLocal && localParent is not null && SystemLocalDirectory(localParent))
            {
                var file = systemView.LocalChildren(localParent).SingleOrDefault(candidate => Named(path, candidate.Path));
                if (file is not null) return file;
            }
            throw new FileNotFoundException("Виртуальный ресурс PNT не найден.");
        }
        return null;
    }

    static bool SystemLocalDirectory(string path) => path is "/bin/pnt" or "/etc/pnt/local" or "/var/logs/local";

    StorageSystemView.Resource SystemDirectory(string path, bool includeLocal)
    {
        if (!includeLocal && path is "/etc/pnt/local" or "/var/logs/local")
            throw new FileNotFoundException("Виртуальный ресурс PNT не найден.");
        var parent = path switch
        {
            "/bin/pnt" => StorageSystemView.Id("/bin"),
            ClusterDevices => StorageSystemView.Id(DeviceRoot),
            "/etc/pnt/local" or "/var/logs/local" => ReadMetadata(meta => meta.Resolve(StorageMetadata.SystemArea,
                StoragePath.Parse(path[..path.LastIndexOf('/')])).Id),
            _ => StorageMetadata.SystemArea
        };
        return systemView.Directory(path, parent);
    }

    StorageSystemView.Resource SystemMountDescriptor() => systemView.Json("/mnt/system", new { Area = "system", Path = "/" });

    StorageFileInfo[] SystemViewChildren(StorageSystemView.Resource folder, bool includeLocal)
    {
        Folder(folder.Info.Entry);
        return folder.Path switch
        {
            var path when Within(path, ActiveWebRoot) => WebChildren(folder.Info.Entry.Id),
            var path when Within(path, DeviceRoot) => DeviceChildren(path, includeLocal),
            "/bin" => [SystemDirectory("/bin/pnt", includeLocal).Info],
            "/mnt" => [.. ReadMetadata(meta => meta.Areas().Where(area => area.Id != StorageMetadata.SystemArea)
                .Select(area => MountRootInfo(meta, area)).ToArray()), SystemMountDescriptor().Info],
            var path when SystemLocalDirectory(path) => includeLocal
                ? systemView.LocalChildren(path).Select(resource => resource.Info).ToArray() : [],
            _ => systemView.Resources(includeLocal).Where(resource => resource.Info.Entry.Parent == folder.Info.Entry.Id)
                .Select(resource => resource.Info).ToArray()
        };
    }

    static StorageFileInfo MountRootInfo(StorageMetadata meta, StorageArea area)
    {
        var entry = meta.Entry(area.Id) with { Parent = StorageSystemView.Id("/mnt") };
        return Info(meta, entry);
    }

    static StorageEntry ResolveStored(StorageMetadata meta, StorageArea area, string[] parts, bool includeDeleted = false)
    {
        string[]? moved = area.Id != StorageMetadata.SystemArea ? null : parts switch
        {
            [var pnt, var distribution, .. var suffix] when Named(pnt, "pnt") && Named(distribution, "distribution") => ["var", "dist", .. suffix],
            [var web, .. var suffix] when Named(web, "web") => ["var", "www", .. suffix],
            _ => null
        };
        if (moved is null) return meta.Resolve(area.Id, parts, includeDeleted);

        StorageEntry original;
        try { original = meta.Resolve(area.Id, parts, includeDeleted); }
        catch (FileNotFoundException) { return meta.Resolve(area.Id, moved, includeDeleted) with { Name = parts[^1] }; }
        if (!original.Directory || meta.Children(original.Id).Length != 0) return original;

        // The migration leaves the former directories in place. Empty directories can show the new
        // location while an old, colliding file stays independently addressable.
        try { return meta.Resolve(area.Id, moved, includeDeleted) with { Name = parts[^1] }; }
        catch (FileNotFoundException) { return original; }
    }

    StorageFileInfo[] DirectoryChildren(StorageMetadata meta, StorageEntry directory, bool includeLocal)
    {
        var children = meta.Children(Folder(directory).Id);
        if (directory.Id == StorageMetadata.SystemArea)
        {
            var entries = children.Where(child => !Named(child.Name, ".pnt") && !Named(child.Name, "bin") &&
                !Named(child.Name, "mnt") && !Named(child.Name, "dev"));
            return [.. entries.Select(child => Info(meta, child)), systemView.Directory(StorageSystemView.Root, directory.Id).Info,
                systemView.Directory("/bin", directory.Id).Info, systemView.Directory("/mnt", directory.Id).Info,
                systemView.Directory(DeviceRoot, directory.Id).Info];
        }
        if (directory.Area == StorageMetadata.SystemArea && directory.Parent is { } parentId &&
            (Named(directory.Name, "pnt") || Named(directory.Name, "logs") || Named(directory.Name, "www")))
        {
            var parent = meta.Entry(parentId);
            if (parent.Parent == StorageMetadata.SystemArea && Named(parent.Name, "var") && Named(directory.Name, "www"))
            {
                var entries = children.Where(child => !Named(child.Name, "html")).Select(child => Info(meta, child));
                return [.. entries, systemView.Directory(ActiveWebRoot, directory.Id).Info];
            }
            if (parent.Parent == StorageMetadata.SystemArea &&
                (Named(directory.Name, "pnt") && Named(parent.Name, "etc") || Named(directory.Name, "logs") && Named(parent.Name, "var")))
            {
                var entries = children.Where(child => !Named(child.Name, "local")).Select(child => Info(meta, child));
                var localPath = Named(parent.Name, "etc") ? "/etc/pnt/local" : "/var/logs/local";
                return includeLocal ? [.. entries, systemView.Directory(localPath, directory.Id).Info] : entries.ToArray();
            }
        }
        return children.Select(child => Info(meta, child)).ToArray();
    }
}
