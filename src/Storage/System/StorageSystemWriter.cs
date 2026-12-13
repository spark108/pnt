using System.Security.Cryptography;
using System.Text;
using Pnt.Web;

namespace Pnt.Storage;

internal enum StorageSystemWriter { Configuration, Logs }

internal sealed partial class StorageMetadata
{
    internal void InitializeSystemDirectories()
    {
        var etc = SystemDirectory(SystemArea, "etc", "/etc");
        SystemDirectory(etc.Id, "pnt", "/etc/pnt");
        var variable = SystemDirectory(SystemArea, "var", "/var");
        SystemDirectory(variable.Id, "logs", "/var/logs");
        var distribution = SystemDirectory(variable.Id, "dist", "/var/dist");
        var web = SystemDirectory(variable.Id, "www", "/var/www");
        var html = SystemDirectory(web.Id, "html", StorageFileSystem.ActiveWebRoot);
        var assets = SystemDirectory(html.Id, "assets", StorageFileSystem.ActiveWebRoot + "/assets");
        SystemDirectory(assets.Id, "cesium", StorageFileSystem.ActiveWebRoot + "/assets/cesium");
        SystemDirectory(html.Id, "proxy", StorageFileSystem.ActiveWebRoot + "/proxy");
        SystemDirectory(SystemArea, "tmp", "/tmp");

        if (Child(SystemArea, "pnt") is { Directory: true } pnt && Child(pnt.Id, "distribution") is { Directory: true } legacy)
            MoveSystemContents(legacy, distribution, "/pnt/distribution/", StorageFileSystem.DistributionRoot);
        if (Child(SystemArea, "web") is { Directory: true } oldWeb)
            MoveSystemContents(oldWeb, web, "/web/", WebBundle.StorageRoot);
    }

    StorageEntry SystemDirectory(Guid parent, string name, string path)
    {
        if (Child(parent, name) is { } existing)
            return existing.Directory ? existing : throw new IOException("Системный каталог PNT занят файлом.");
        var id = new Guid(SHA256.HashData(Encoding.UTF8.GetBytes("PNT System Directory:" + path)).AsSpan(0, 16));
        Execute("""
            INSERT INTO vfs_entries(id,area,parent,name,name_key,directory) VALUES($id,$area,$parent,$name,$key,1)
            """, ("$id", Id(id)), ("$area", Id(SystemArea)), ("$parent", Id(parent)), ("$name", name),
            ("$key", StoragePath.Key(name)));
        RecordBirth(id);
        return new StorageEntry(id, SystemArea, parent, name, true, false);
    }

    void MoveSystemContents(StorageEntry source, StorageEntry destination, string sourcePath, string destinationPath)
    {
        foreach (var child in Children(source.Id))
        {
            var oldPath = sourcePath + child.Name;
            var newPath = destinationPath + child.Name;
            var existing = Child(destination.Id, child.Name);
            if (existing is null)
            {
                // Preserve entry IDs, history and block references while changing the directory and catalog paths.
                Move(child, destination.Id, child.Name);
                Execute("""
                    UPDATE vfs_distribution SET path=$new || substr(path,length($old)+1)
                      WHERE path=$old OR substr(path,1,length($old)+1)=$old || '/'
                    """, ("$old", oldPath), ("$new", newPath));
            }
            else if (child.Directory && existing.Directory)
                MoveSystemContents(child, existing, oldPath + '/', newPath + '/');
        }
    }
}

internal sealed partial class StorageFileSystem
{
    internal async Task<StorageVersion> PublishSystem(StorageSystemWriter writer, string path, Stream data, CancellationToken token)
    {
        var parts = StoragePath.Parse(path);
        var keys = parts.Select(StoragePath.Key).ToArray();
        var allowed = writer switch
        {
            StorageSystemWriter.Configuration => keys is ["ETC", "PNT", not ("LOCAL" or "PKI"), ..],
            StorageSystemWriter.Logs => keys is ["VAR", "LOGS", var owner, _, _, ..] && owner != "LOCAL" && owner == StoragePath.Key(node),
            _ => false
        };
        if (!allowed) throw new UnauthorizedAccessException("Путь записи не принадлежит подсистеме PNT Storage.");

        var limit = (writer == StorageSystemWriter.Configuration ? 1 : 4) * 1024 * 1024;
        using var contents = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var count = await data.ReadAsync(buffer, token);
            if (count == 0) break;
            if (contents.Length + count > limit) throw new IOException("Превышен размер системного файла PNT Storage.");
            contents.Write(buffer, 0, count);
        }
        contents.Position = 0;

        var current = ReadMetadata<(Guid? File, Guid? Basis)>(meta =>
        {
            try
            {
                var file = FileEntry(meta.Resolve(StorageMetadata.SystemArea, parts));
                return (file.Id, Select(meta, file.Id, null).Id);
            }
            catch (FileNotFoundException) { return (null, null); }
        });
        return await WriteCore("system", path, contents, current.Basis, token, null, null, createOnly: current.File is null,
            file: current.File, requireLive: true, systemOwned: true);
    }
}

internal sealed partial class StorageControl
{
    internal Task<StorageVersion> PublishSystem(StorageSystemWriter writer, string path, Stream data, CancellationToken token) =>
        UseFilesAsync(files => files.PublishSystem(writer, path, data, token), token);
}
