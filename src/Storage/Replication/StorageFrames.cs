using System.Buffers.Binary;

namespace Pnt.Storage;

// A zero-length frame ends the payload. EOF or a partial frame is an aborted transfer.
internal sealed class StorageFrames(Stream connection) : Stream
{
    const int Limit = 1024 * 1024;
    readonly byte[] header = new byte[4];
    int remaining;
    bool ended;

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
    {
        if (ended || buffer.IsEmpty) return 0;
        if (remaining == 0)
        {
            await connection.ReadExactlyAsync(header, token);
            remaining = BinaryPrimitives.ReadInt32BigEndian(header);
            if (remaining is < 0 or > Limit) throw new InvalidDataException("Недопустимый размер кадра Storage.");
            if (remaining == 0) { ended = true; return 0; }
        }
        var count = await connection.ReadAsync(buffer[..Math.Min(buffer.Length, remaining)], token);
        if (count == 0) throw new EndOfStreamException("Передача Storage прервана.");
        remaining -= count;
        return count;
    }

    internal async Task Send(ReadOnlyMemory<byte> bytes, CancellationToken token)
    {
        while (!bytes.IsEmpty)
        {
            var count = Math.Min(bytes.Length, Limit);
            BinaryPrimitives.WriteInt32BigEndian(header, count);
            await connection.WriteAsync(header, token);
            await connection.WriteAsync(bytes[..count], token);
            bytes = bytes[count..];
        }
    }

    internal async Task Finish(CancellationToken token)
    {
        Array.Clear(header);
        await connection.WriteAsync(header, token);
        await connection.FlushAsync(token);
    }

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
