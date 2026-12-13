using System.Security.Cryptography;
using System.Text.Json;

namespace Pnt.Storage;

// This repository belongs to one node. None of its identifiers enter the distributed block index or journal.
internal sealed class StorageOwnerFiles(string directory)
{
    const int MaxFileSize = 16 * 1024 * 1024;
    sealed record Manifest(int Size, string[] Blocks);

    internal void Write(string name, byte[] contents)
    {
        if (contents.Length > MaxFileSize) throw new ArgumentOutOfRangeException(nameof(contents));
        Directory.CreateDirectory(directory);
        StorageDisk.ProtectDirectory(directory);
        Directory.CreateDirectory(Path.Combine(directory, "blocks"));
        StorageDisk.CheckPath(Path.Combine(directory, "blocks"));
        var hashes = new List<string>();
        for (var offset = 0; offset < contents.Length;)
        {
            var length = Math.Min(StorageChunker.Maximum, contents.Length - offset);
            var chunk = contents.AsSpan(offset, length);
            var hash = Convert.ToHexStringLower(SHA256.HashData(chunk));
            var block = BlockPath(hash);
            if (!File.Exists(block)) Publish(block, chunk, replace: false);
            else if (!ReadFile(block, StorageChunker.Maximum).AsSpan().SequenceEqual(chunk))
                throw new InvalidDataException("Локальный блок PNT Storage повреждён.");
            hashes.Add(hash);
            offset += length;
        }
        var manifest = Path.Combine(directory, StoragePath.Name(name));
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new Manifest(contents.Length, hashes.ToArray()), App.Json);
        if (!File.Exists(manifest) || !ReadFile(manifest, 16 * 1024).AsSpan().SequenceEqual(bytes)) Publish(manifest, bytes, replace: true);
    }

    internal byte[]? Read(string name)
    {
        var path = Path.Combine(directory, StoragePath.Name(name));
        if (!File.Exists(path)) return null;
        var manifest = JsonSerializer.Deserialize<Manifest>(ReadFile(path, 16 * 1024), App.Json);
        if (manifest is not { Size: >= 0 and <= MaxFileSize, Blocks: not null })
            throw new InvalidDataException("Манифест локального файла PNT Storage повреждён.");
        var content = new byte[manifest.Size];
        var offset = 0;
        foreach (var hash in manifest.Blocks)
        {
            var chunk = ReadFile(BlockPath(hash), StorageChunker.Maximum);
            if (chunk.Length == 0 || chunk.Length > content.Length - offset || Convert.ToHexStringLower(SHA256.HashData(chunk)) != hash)
                throw new InvalidDataException("Локальный блок PNT Storage повреждён.");
            chunk.CopyTo(content, offset);
            offset += chunk.Length;
        }
        if (offset != content.Length) throw new InvalidDataException("Размер локального файла PNT Storage повреждён.");
        return content;
    }

    string BlockPath(string hash) => hash is { Length: 64 } && hash.All(Uri.IsHexDigit)
        ? Path.Combine(directory, "blocks", hash) : throw new InvalidDataException("Недопустимый хеш локального блока PNT Storage.");

    static byte[] ReadFile(string path, int limit)
    {
        StorageDisk.CheckPath(Path.GetDirectoryName(path)!);
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new IOException("В файлах владельца обнаружена ссылка.");
        using var file = File.OpenRead(path);
        if (file.Length > limit) throw new InvalidDataException("Локальный файл PNT Storage превышает допустимый размер.");
        var content = new byte[(int)file.Length];
        file.ReadExactly(content);
        return content;
    }

    static void Publish(string path, ReadOnlySpan<byte> bytes, bool replace)
    {
        var staged = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes);
                file.Flush(true);
            }
            if (replace) File.Move(staged, path, overwrite: true);
            else StorageDisk.Publish(staged, path);
            StorageDisk.SyncDirectory(Path.GetDirectoryName(path)!);
        }
        finally { File.Delete(staged); }
    }
}
