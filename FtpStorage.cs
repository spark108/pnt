using System.Globalization;

namespace Pnt;

internal sealed class FtpStorage(StorageControl core, StorageNetwork network)
{
    internal const string Folder = "PNT Storage";
    const string Epoch = "19700101000000";

    internal FileEntry[] List(string? area, string path, CancellationToken token) => core.UseFiles(files =>
        area is null ? files.Areas().Select(value => Directory(value.Name, value.Id.ToString("N"))).ToArray() :
        files.List(area, path).Select(Entry).ToArray(), token);

    internal FileEntry Stat(string? area, string path, CancellationToken token) => area is null ? Directory(Folder, "storage") :
        core.UseFiles(files => Entry(files.Stat(area, path)), token);

    internal Task<bool> Transfer(string area, string path, Stream stream, long offset, bool upload, CancellationToken token) =>
        core.UseFilesAsync(async files =>
        {
            if (!upload)
            {
                var read = files.Open(area, path);
                await foreach (var bytes in files.ReadDistributed(read, offset, null, network, token))
                    await stream.WriteAsync(bytes, token);
                return true;
            }
            if (offset == 0)
            {
                await files.Write(area, path, stream, null, token, network);
                return true;
            }
            var source = files.Open(area, path);
            await using var prefix = new PrefixStream(files.ReadDistributed(source, 0, offset, network, token), stream);
            if (offset > source.Version.Size) throw new IOException("Смещение за концом файла Storage.");
            await files.Write(area, path, prefix, source.Version.Id, token, network);
            return true;
        }, token);

    internal void Modify(string area, string path, string command, CancellationToken token) => core.UseFiles(files =>
    {
        if (command is "MKD" or "XMKD") files.Mkdir(area, path);
        else files.Remove(area, path, recursive: false, directory: command is "RMD" or "XRMD");
        return true;
    }, token);

    internal void Rename(string area, string from, string to, CancellationToken token) =>
        core.UseFiles(files => files.Move(area, from, to), token);

    static FileEntry Directory(string name, string version) => new(name, true, 0, Epoch, version);

    static FileEntry Entry(StorageFileInfo file)
    {
        if (file.Entry.Directory) return Directory(file.Entry.Name, file.Entry.Id.ToString("N"));
        var version = file.Heads.FirstOrDefault();
        var modified = version is { Created: >= 0 and <= 253402300799999 }
            ? DateTimeOffset.FromUnixTimeMilliseconds(version.Created).UtcDateTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) : Epoch;
        return new(file.Entry.Name, false, version?.Size ?? 0, modified, version?.Id.ToString("N") ?? file.Entry.Id.ToString("N"));
    }

    sealed class PrefixStream(IAsyncEnumerable<ReadOnlyMemory<byte>> prefix, Stream tail) : Stream
    {
        readonly IAsyncEnumerator<ReadOnlyMemory<byte>> parts = prefix.GetAsyncEnumerator();
        ReadOnlyMemory<byte> active;
        bool finished;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (buffer.IsEmpty) return 0;
            while (!finished && active.IsEmpty)
            {
                token.ThrowIfCancellationRequested();
                if (await parts.MoveNextAsync()) active = parts.Current;
                else finished = true;
            }
            if (finished) return await tail.ReadAsync(buffer, token);
            var count = Math.Min(active.Length, buffer.Length);
            active[..count].CopyTo(buffer);
            active = active[count..];
            return count;
        }

        public override ValueTask DisposeAsync() => parts.DisposeAsync();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
