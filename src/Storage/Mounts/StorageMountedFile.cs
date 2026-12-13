using System.Runtime.InteropServices;

namespace Pnt.Storage;

internal sealed class StoragePathOccupiedException() : IOException("Путь PNT Storage уже занят.");
internal sealed class StorageDirectoryNotEmptyException() : IOException("Каталог PNT Storage не пуст.");
internal sealed class StorageWriteConflictException() : IOException("Файл PNT Storage изменился после открытия.");

internal sealed class StorageMountedFile : IDisposable
{
    readonly StorageControl core;
    readonly StorageNetwork network;
    readonly string area;
    readonly CancellationToken token;
    readonly object gate = new();
    FileStream? staging;
    readonly List<Segment> segments = [];
    StorageRead read;
    long size, originalEnd, stagedLength;
    bool dirty;

    readonly record struct Segment(long Start, long End, long Offset);

    internal StorageMountedFile(StorageControl core, StorageNetwork network, string area, StorageRead read, CancellationToken token)
    {
        this.core = core;
        this.network = network;
        this.area = area;
        this.read = read;
        this.token = token;
        size = originalEnd = read.Version.Size;
    }

    internal (StorageVersion Version, long Size) Info { get { lock (gate) return (read.Version, size); } }

    internal int Read(IntPtr output, long offset, int length)
    {
        lock (gate)
        {
            if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
            var count = (int)Math.Min(length, Math.Max(0, size - offset));
            if (count == 0) return 0;
            var bytes = new byte[count];
            ReadData(offset, bytes);
            Marshal.Copy(bytes, 0, output, count);
            return count;
        }
    }

    internal int Write(IntPtr input, long offset, int count, bool append = false, bool constrained = false)
    {
        lock (gate)
        {
            token.ThrowIfCancellationRequested();
            if (core.AuditReadOnly) throw new StorageAuditReadOnlyException();
            if (append) offset = size;
            if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
            if (constrained) count = (int)Math.Min(count, Math.Max(0, size - offset));
            if (count == 0) return 0;
            var end = checked(offset + count);
            var bytes = new byte[count];
            Marshal.Copy(input, bytes, 0, count);
            staging ??= core.CreateMountStaging();
            RandomAccess.Write(staging.SafeFileHandle, bytes, stagedLength);
            var replacement = new Segment(offset, end, stagedLength);
            stagedLength += count;
            Replace(replacement);
            size = Math.Max(size, end);
            dirty = true;
            return count;
        }
    }

    void Replace(Segment replacement)
    {
        var first = segments.FindIndex(segment => segment.End > replacement.Start);
        if (first < 0)
        {
            if (segments.Count != 0)
            {
                var last = segments[^1];
                if (last.End == replacement.Start && last.Offset + last.End - last.Start == replacement.Offset)
                {
                    segments[^1] = last with { End = replacement.End };
                    return;
                }
            }
            segments.Add(replacement);
            return;
        }
        var next = first;
        while (next < segments.Count && segments[next].Start < replacement.End) next++;
        var before = segments[first];
        var after = segments[Math.Max(first, next - 1)];
        segments.RemoveRange(first, next - first);
        if (next != first && before.Start < replacement.Start)
            segments.Insert(first++, before with { End = replacement.Start });
        segments.Insert(first++, replacement);
        if (after.Start < replacement.End && after.End > replacement.End)
            segments.Insert(first, new(replacement.End, after.End, after.Offset + replacement.End - after.Start));
    }

    internal void Resize(long length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        lock (gate)
        {
            if (core.AuditReadOnly) throw new StorageAuditReadOnlyException();
            if (length == size) return;
            originalEnd = Math.Min(originalEnd, length);
            segments.RemoveAll(segment => segment.Start >= length);
            if (segments.Count != 0 && segments[^1].End > length) segments[^1] = segments[^1] with { End = length };
            size = length;
            dirty = true;
        }
    }

    void ReadData(long offset, Memory<byte> output) => ReadDataAsync(offset, output).GetAwaiter().GetResult();

    async Task ReadDataAsync(long offset, Memory<byte> output)
    {
        var end = offset + output.Length;
        foreach (var segment in segments)
        {
            if (segment.End <= offset) continue;
            if (segment.Start >= end) break;
            if (offset < segment.Start)
            {
                var count = (int)(segment.Start - offset);
                await ReadOriginal(offset, output[..count]);
                output = output[count..];
                offset += count;
            }
            var available = (int)(Math.Min(segment.End, end) - offset);
            var position = segment.Offset + offset - segment.Start;
            var copied = 0;
            while (copied < available)
            {
                var count = RandomAccess.Read(staging!.SafeFileHandle, output.Span[copied..available], position + copied);
                if (count == 0) throw new EndOfStreamException();
                copied += count;
            }
            output = output[available..];
            offset += available;
        }
        if (!output.IsEmpty) await ReadOriginal(offset, output);
    }

    async Task ReadOriginal(long offset, Memory<byte> output)
    {
        var count = (int)Math.Min(output.Length, Math.Max(0, originalEnd - offset));
        if (count != 0)
            await core.UseFilesAsync(async files =>
            {
                var written = 0;
                await foreach (var bytes in files.ReadDistributed(read, offset, count, network, token))
                {
                    bytes.CopyTo(output[written..]);
                    written += bytes.Length;
                }
                return true;
            }, token);
        output.Span[count..].Clear();
    }

    internal void Flush()
    {
        lock (gate)
        {
            if (!dirty) return;
            using var input = new Content(this);
            var version = core.UseFilesAsync(files => files.WriteMounted(area, read.Version.File, read.Version.Id, input, network, token), token)
                .GetAwaiter().GetResult();
            read = read with { Version = version };
            originalEnd = size;
            segments.Clear();
            staging?.Dispose();
            staging = null;
            stagedLength = 0;
            dirty = false;
        }
    }

    public void Dispose() => staging?.Dispose();

    sealed class Content(StorageMountedFile file) : Stream
    {
        long position;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => file.size;
        public override long Position { get => position; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var count = (int)Math.Min(buffer.Length, Length - position);
            if (count == 0) return 0;
            await file.ReadDataAsync(position, buffer[..count]);
            position += count;
            return count;
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long length) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
