namespace Pnt.Storage;

internal sealed partial class StorageFileSystem
{
    internal const string PkiDirectory = "/etc/pnt/pki";
    internal const int MaximumPkiFile = 2 * 1024 * 1024;

    internal byte[]? ReadPkiFile(string path, CancellationToken token)
    {
        var parts = PkiPath(path);
        try
        {
            var read = OpenStoredFile("system", parts, null);
            if (read.Version.Size is < 1 or > MaximumPkiFile) throw new InvalidDataException("Недопустимый размер файла ЦС PNT.");
            var contents = new byte[checked((int)read.Version.Size)];
            var offset = 0;
            foreach (var bytes in Read(read, 0, null, token))
            {
                bytes.Span.CopyTo(contents.AsSpan(offset));
                offset += bytes.Length;
            }
            if (offset != contents.Length) throw new IOException("Файл ЦС PNT получен не полностью.");
            return contents;
        }
        catch (FileNotFoundException) { return null; }
    }

    internal async Task WritePkiFile(string path, byte[] contents, CancellationToken token, Action? requireAuthority)
    {
        PkiPath(path);
        if (contents.Length is < 1 or > MaximumPkiFile) throw new InvalidDataException("Недопустимый размер файла ЦС PNT.");
        requireAuthority?.Invoke();
        if (ReadPkiFile(path, token) is { } existing && existing.AsSpan().SequenceEqual(contents)) return;
        using var data = new MemoryStream(contents, writable: false);
        await WriteCore("system", path, data, null, token, null, null, createOnly: false, systemOwned: true,
            systemPriority: true, checkAuthority: requireAuthority);
    }

    static string[] PkiPath(string path)
    {
        var parts = StoragePath.Parse(path);
        if (parts.Length < 4 || !path.StartsWith(PkiDirectory + "/", StringComparison.Ordinal) || LogicalPath(parts) != path)
            throw new UnauthorizedAccessException("Путь не принадлежит ЦС PNT.");
        return parts;
    }
}

internal sealed partial class StorageControl
{
    internal byte[]? ReadPkiFile(string path, CancellationToken token) => UseFiles(files => files.ReadPkiFile(path, token), token);

    internal Task WritePkiFile(string path, byte[] contents, CancellationToken token, Action? requireAuthority = null) =>
        UseFilesAsync(async files =>
        {
            await files.WritePkiFile(path, contents, token, requireAuthority);
            return true;
        }, token);
}
