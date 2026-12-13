using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Transport;

namespace Pnt.Storage;

internal record StorageSnapshotHeader(int Protocol, StorageArea Area, Guid Id, string Publisher, long Created,
    StorageJournalCursor[] Frontier, byte[] Certificate);
internal record StorageSnapshotEnd(byte[] Digest, byte[] Signature);

internal static class StorageSnapshot
{
    const int FrameLimit = 1024 * 1024;

    internal static async Task<StorageSnapshotHeader> Export(StorageFileSystem files, X509Certificate2 identity, string areaName,
        StorageFrames output, CancellationToken token)
    {
        var area = files.Area(areaName);
        var publisher = Certificate.Id(identity);
        files.SnapshotAccess(area, publisher);
        var header = new StorageSnapshotHeader(1, area, Guid.NewGuid(), publisher, App.Now, files.SnapshotFrontier(area.Id), identity.RawData);
        if (header.Frontier.Length > 4096) throw new IOException("Слишком много авторов и эпох для снимка Storage.");
        using var digest = Begin();
        await Send(header, digest);
        foreach (var frontier in header.Frontier)
        {
            var position = frontier with { Sequence = 0 };
            while (position.Sequence < frontier.Sequence)
            {
                var page = files.SnapshotPage(area.Id, position);
                var records = page.Records.Where(record => record.Change.Cursor.Sequence <= frontier.Sequence).ToArray();
                if (records.Length == 0) throw new IOException("Журнал Storage содержит пропуск.");
                await Send(page with { Records = records }, digest);
                position = records[^1].Change.Cursor;
            }
        }
        await output.Send(new byte[4], token);
        using var key = identity.GetECDsaPrivateKey() ?? throw new CryptographicException("Сертификат Storage не поддерживает подпись.");
        var hash = digest.GetHashAndReset();
        await Send(new StorageSnapshotEnd(hash, key.SignHash(hash)), null);
        return header;

        async Task Send<T>(T value, IncrementalHash? checksum)
        {
            var body = JsonSerializer.SerializeToUtf8Bytes(value, App.Json);
            if (body.Length > FrameLimit) throw new IOException("Слишком большой кадр снимка Storage.");
            var bytes = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(bytes, body.Length);
            checksum?.AppendData(bytes);
            checksum?.AppendData(body);
            await output.Send(bytes, token);
            await output.Send(body, token);
        }
    }

    internal static async Task<int> Restore(StorageFileSystem files, StorageNetwork network, Stream input, string directory,
        CancellationToken token)
    {
        var path = Path.Combine(directory, "snapshot-" + Guid.NewGuid().ToString("N") + ".part");
        using var disk = StorageDisk.Open(directory);
        await using var archive = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536,
            FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        var length = new byte[4];
        using var digest = Begin();
        var first = await Receive(input, digest) ?? throw new InvalidDataException("Снимок Storage пуст.");
        var header = Decode<StorageSnapshotHeader>(first);
        if (header.Protocol != 1 || header.Area is null || header.Id == Guid.Empty || header.Frontier is not { Length: <= 4096 } ||
            header.Frontier.Any(frontier => frontier?.Author is not { Length: 16 } || frontier.Epoch == Guid.Empty || frontier.Sequence <= 0) ||
            header.Frontier.Select(cursor => (cursor.Author, cursor.Epoch)).Distinct().Count() != header.Frontier.Length)
            throw new InvalidDataException("Недопустимый заголовок снимка Storage.");
        var publisher = network.SnapshotMember(header.Publisher);
        using var key = SnapshotKey(publisher, header.Certificate);
        files.SnapshotAccess(header.Area, header.Publisher);
        foreach (var frontier in header.Frontier)
        {
            var author = network.SnapshotMember(frontier.Author);
            files.SnapshotAccess(header.Area, author.Id);
            var sequence = 0L;
            while (sequence < frontier.Sequence)
            {
                var body = await Receive(input, digest) ?? throw new InvalidDataException("Снимок Storage неполон.");
                var page = Decode<StorageJournalPage>(body);
                if (page.Records is not { Length: > 0 and <= StorageJournal.Page } || page.Keys is null ||
                    !page.Keys.TryGetValue(author.Id, out var certificate)) throw new InvalidDataException("Недопустимая страница снимка Storage.");
                foreach (var record in page.Records)
                {
                    if (record?.Change?.Cursor is not { } cursor || cursor.Sequence != ++sequence || cursor.Sequence > frontier.Sequence ||
                        record.Change.Area != header.Area.Id || cursor.Author != author.Id || cursor.Epoch != frontier.Epoch ||
                        !StorageJournal.Verify(record, author, certificate)) throw new InvalidDataException("Снимок содержит неподтверждённую операцию Storage.");
                }
                if (disk.Space().Free - body.Length - length.Length <= StorageBlockStore.DefaultMetadataReserve)
                    throw new IOException("Для проверки снимка не хватает места с учётом резерва метаданных Storage.");
                await archive.WriteAsync(length, token);
                await archive.WriteAsync(body, token);
            }
        }
        if (await Receive(input, digest) is not null) throw new InvalidDataException("Неожиданные записи в снимке Storage.");
        var end = Decode<StorageSnapshotEnd>(await Receive(input, null) ?? throw new InvalidDataException("Нет подписи снимка Storage."));
        var checksum = digest.GetHashAndReset();
        if (end.Digest is not { Length: 32 } || end.Signature is not { Length: > 0 and <= 256 } ||
            !checksum.SequenceEqual(end.Digest) || !key.VerifyHash(checksum, end.Signature) || await input.ReadAsync(length.AsMemory(0, 1), token) != 0)
            throw new InvalidDataException("Контрольная сумма или подпись снимка Storage не совпадает.");
        await archive.FlushAsync(token);
        archive.Position = 0;
        var imported = 0;
        while (archive.Position < archive.Length)
        {
            var page = Decode<StorageJournalPage>((await Receive(archive, null))!);
            var author = page.Records[0].Change.Cursor.Author;
            var member = network.SnapshotMember(author);
            if (!page.Records.All(record => StorageJournal.Verify(record, member, page.Keys[author])))
                throw new InvalidDataException("Ожидающий применения снимок Storage повреждён.");
            imported = checked(imported + files.RestoreSnapshot(header.Area.Id, header.Publisher, author, page, page.Keys[author]));
        }
        return imported;

        async Task<byte[]?> Receive(Stream stream, IncrementalHash? checksum)
        {
            await stream.ReadExactlyAsync(length, token);
            var size = BinaryPrimitives.ReadInt32BigEndian(length);
            if (size is < 0 or > FrameLimit) throw new InvalidDataException("Недопустимый размер кадра снимка Storage.");
            if (size == 0) return null;
            var body = new byte[size];
            await stream.ReadExactlyAsync(body, token);
            checksum?.AppendData(length);
            checksum?.AppendData(body);
            return body;
        }
    }

    static IncrementalHash Begin()
    {
        var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("pnt-storage-snapshot-v1\0"u8);
        return hash;
    }

    static T Decode<T>(byte[] bytes) => JsonSerializer.Deserialize<T>(bytes, App.Json) ??
        throw new InvalidDataException("Повреждён кадр снимка Storage.");

    static ECDsa SnapshotKey(Node publisher, byte[] bytes)
    {
        if (bytes is not { Length: > 0 and <= 4096 }) throw new InvalidDataException("Недопустимый сертификат снимка Storage.");
        using var certificate = X509CertificateLoader.LoadCertificate(bytes);
        if (Certificate.Id(certificate) != publisher.Id || Certificate.Fingerprint(certificate) != publisher.Cert)
            throw new UnauthorizedAccessException("Автор снимка Storage не подтверждён.");
        return certificate.GetECDsaPublicKey() ?? throw new CryptographicException("Сертификат Storage не поддерживает подпись.");
    }
}
