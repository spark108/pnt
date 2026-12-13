using System.Buffers;
using System.Runtime.CompilerServices;

namespace Pnt.Storage;

// The table, masks and start of the scan are part of the persisted profile.
internal static class StorageChunker
{
    internal const string Profile = "fastcdc-v1";
    internal const int Minimum = 256 * 1024;
    internal const int Average = 1024 * 1024;
    internal const int Maximum = 4 * 1024 * 1024;
    static readonly ulong[] Gear = CreateGearTable();

    static ulong[] CreateGearTable()
    {
        var table = new ulong[256];
        var state = 0x243F6A8885A308D3UL;
        for (var i = 0; i < table.Length; i++)
        {
            // SplitMix64 with a fixed seed makes the profile independent of the runtime.
            unchecked
            {
                state += 0x9E3779B97F4A7C15UL;
                var value = (state ^ (state >> 30)) * 0xBF58476D1CE4E5B9UL;
                value = (value ^ (value >> 27)) * 0x94D049BB133111EBUL;
                table[i] = value ^ (value >> 31);
            }
        }
        return table;
    }

    static int Cut(ReadOnlySpan<byte> bytes)
    {
        ulong fingerprint = 0;
        for (var i = Minimum; i < bytes.Length; i++)
        {
            fingerprint = unchecked((fingerprint << 1) + Gear[bytes[i]]);
            var mask = i < Average ? (1UL << 21) - 1 : (1UL << 19) - 1;
            if ((fingerprint & mask) == 0) return i + 1;
        }
        return bytes.Length;
    }

    internal static async IAsyncEnumerable<byte[]> Split(Stream input,
        [EnumeratorCancellation] CancellationToken cancellation = default)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(Maximum);
        try
        {
            var count = 0;
            var endOfStream = false;
            while (true)
            {
                cancellation.ThrowIfCancellationRequested();
                while (!endOfStream && count < Maximum)
                {
                    var read = await input.ReadAsync(buffer.AsMemory(count, Maximum - count), cancellation);
                    count += read;
                    endOfStream = read == 0;
                }
                if (count == 0) yield break;
                var size = Cut(buffer.AsSpan(0, count));
                yield return buffer.AsSpan(0, size).ToArray();
                count -= size;
                buffer.AsSpan(size, count).CopyTo(buffer);
            }
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }
}
