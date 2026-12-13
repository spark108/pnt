using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Pnt.Storage;

internal static class StorageBlockFile
{
    internal const int HeaderSize = 52;
    static ReadOnlySpan<byte> Magic => "PNTBLK1\0"u8;

    internal static StorageBlockId Identify(Guid domain, ReadOnlySpan<byte> bytes)
    {
        if (domain == Guid.Empty) throw new ArgumentException("Укажите область дедупликации Storage.");
        if (bytes.Length is < 1 or > StorageChunker.Maximum) throw new ArgumentException("Недопустимый размер блока Storage.");
        return new(domain, Convert.ToHexStringLower(SHA256.HashData(bytes)));
    }

    internal static bool Valid(StorageBlockId id) => id.Domain != Guid.Empty && id.Hash is { Length: 64 } &&
        id.Hash.All(value => value is >= '0' and <= '9' or >= 'a' and <= 'f');

    internal static string Name(string root, StorageBlockId block) =>
        Path.Combine(root, "blocks", "v1", block.Domain.ToString("N"), block.Hash[..2], block.Hash[2..4], block.Hash + ".blk");

    internal static bool TryIdentifyPath(string basePath, string path, out StorageBlockId id)
    {
        id = default;
        var parts = Path.GetRelativePath(basePath, path).Split(Path.DirectorySeparatorChar);
        if (parts.Length != 4 || !Guid.TryParseExact(parts[0], "N", out var domain) ||
            !parts[3].EndsWith(".blk", StringComparison.Ordinal)) return false;
        var candidate = new StorageBlockId(domain, parts[3][..^4]);
        if (!Valid(candidate) || parts[0] != domain.ToString("N") ||
            parts[1] != candidate.Hash[..2] || parts[2] != candidate.Hash[2..4]) return false;
        id = candidate;
        return true;
    }

    internal static void Stage(string path, StorageBlockId id, ReadOnlySpan<byte> bytes)
    {
        Span<byte> header = stackalloc byte[HeaderSize];
        header.Clear();
        Magic.CopyTo(header);
        header[8] = 1; // block format
        header[9] = 1; // SHA-256
        BinaryPrimitives.WriteInt32LittleEndian(header[12..], bytes.Length);
        BinaryPrimitives.WriteInt32LittleEndian(header[16..], bytes.Length);
        Convert.FromHexString(id.Hash).CopyTo(header[20..]);
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        file.Write(header);
        file.Write(bytes);
        file.Flush(flushToDisk: true);
    }

    internal static byte[] Read(string path, StorageBlockId id)
    {
        if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new InvalidDataException("Блок Storage имеет недопустимый тип файла.");
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length < HeaderSize || file.Length > HeaderSize + StorageChunker.Maximum)
            throw new InvalidDataException("Недопустимая длина файла блока Storage.");
        Span<byte> header = stackalloc byte[HeaderSize];
        file.ReadExactly(header);
        var original = BinaryPrimitives.ReadInt32LittleEndian(header[12..]);
        var stored = BinaryPrimitives.ReadInt32LittleEndian(header[16..]);
        var expected = Convert.FromHexString(id.Hash);
        if (!header[..8].SequenceEqual(Magic) || header[8] != 1 || header[9] != 1 || header[10] != 0 || header[11] != 0 ||
            original is < 1 or > StorageChunker.Maximum || stored != original || file.Length != HeaderSize + stored ||
            !header[20..].SequenceEqual(expected))
            throw new InvalidDataException("Заголовок блока Storage повреждён.");
        var bytes = new byte[original];
        file.ReadExactly(bytes);
        if (!SHA256.HashData(bytes).AsSpan().SequenceEqual(expected))
            throw new InvalidDataException("Хеш содержимого блока Storage не совпал.");
        return bytes;
    }
}
