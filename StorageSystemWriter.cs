using System.Security.Cryptography;
using System.Text;

namespace Pnt;

internal enum StorageSystemWriter { Configuration, Logs }

internal sealed partial class StorageMetadata
{
    internal void InitializeSystemDirectories()
    {
        var etc = SystemDirectory(SystemArea, "etc", "/etc");
        SystemDirectory(etc.Id, "pnt", "/etc/pnt");
        var variable = SystemDirectory(SystemArea, "var", "/var");
        SystemDirectory(variable.Id, "logs", "/var/logs");
        SystemDirectory(variable.Id, "dist", "/var/dist");
        SystemDirectory(variable.Id, "www", "/var/www");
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

}

internal sealed partial class StorageFileSystem
{
    internal async Task<StorageVersion> PublishSystem(StorageSystemWriter writer, string path, Stream data, CancellationToken token)
    {
        var parts = StoragePath.Parse(path);
        var keys = parts.Select(StoragePath.Key).ToArray();
        var allowed = writer switch
        {
            StorageSystemWriter.Configuration => keys is ["ETC", "PNT", not "LOCAL", ..],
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
