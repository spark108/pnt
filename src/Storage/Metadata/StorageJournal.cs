using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Core;
using Pnt.Transport;

namespace Pnt.Storage;

internal record StorageJournalCursor(string Author, Guid Epoch, long Sequence);
internal record StorageJournalChange(Guid Area, StorageJournalCursor Cursor, long Clock, StorageEntry? Entry = null,
    StorageVersion? Version = null, Guid? PartsVersion = null, StorageExtent[]? Parts = null);
internal record StorageJournalDeletion(StorageJournalCursor[] Seen, byte[] Proof);
internal record StorageJournalOperation(StorageJournalChange Change, byte[] Proof,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] StorageJournalDeletion? Deletion = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] StorageJournalTrash? Trash = null);
internal record StorageSyncTarget(string Node, Guid Area);
internal record StorageSyncStatus(StorageSyncTarget Target, int Received, string? Error);

internal static class StorageJournal
{
    internal const int Page = 16;
    internal const int PartBatch = 64;
    internal const int ParentLimit = 512;
    internal const int DeletionStreamLimit = 256;

    static byte[] Encode(StorageJournalChange change) => JsonSerializer.SerializeToUtf8Bytes(change, App.Json);

    static byte[] EncodeDeletion(StorageJournalChange change, StorageJournalCursor[] seen) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Kind = "storage-delete-context-v1", Change = change, Seen = seen }, App.Json);

    static byte[] EncodeTrash(StorageJournalChange change, StorageTrashChange trash) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Kind = "storage-trash-v1", Change = change, Trash = trash }, App.Json);

    internal static StorageJournalOperation Sign(StorageJournalChange change, X509Certificate2 identity,
        StorageJournalCursor[]? seen = null, StorageTrashChange? trash = null)
    {
        using var signer = identity.GetECDsaPrivateKey() ?? throw new CryptographicException("Сертификат PNT не поддерживает подпись Storage.");
        return new(change, signer.SignData(Encode(change), HashAlgorithmName.SHA256),
            seen is null ? null : new(seen, signer.SignData(EncodeDeletion(change, seen), HashAlgorithmName.SHA256)),
            trash is null ? null : new(trash, signer.SignData(EncodeTrash(change, trash), HashAlgorithmName.SHA256)));
    }

    internal static bool Verify(StorageJournalOperation operation, Node member, byte[] certificate)
    {
        if (operation.Change.Cursor.Author != member.Id || operation.Proof is not { Length: > 0 and <= 256 } ||
            certificate is not { Length: > 0 and <= 4096 }) return false;
        using var identity = X509CertificateLoader.LoadCertificate(certificate);
        using var signer = identity.GetECDsaPublicKey();
        return Certificate.Id(identity) == member.Id && Certificate.Fingerprint(identity) == member.Cert &&
            signer?.VerifyData(Encode(operation.Change), operation.Proof, HashAlgorithmName.SHA256) == true;
    }

    internal static bool VerifyDeletion(StorageJournalOperation operation, byte[] certificate)
    {
        if (operation.Change.Entry is not { Directory: false, Deleted: true } ||
            operation.Deletion is not { Seen: { Length: <= DeletionStreamLimit } seen, Proof: { Length: > 0 and <= 256 } proof } ||
            seen.Any(cursor => cursor is not { Author.Length: 16, Sequence: > 0 } || cursor.Epoch == Guid.Empty ||
                !cursor.Author.All(Uri.IsHexDigit) || cursor.Author == operation.Change.Cursor.Author &&
                cursor.Epoch == operation.Change.Cursor.Epoch && cursor.Sequence >= operation.Change.Cursor.Sequence) ||
            seen.Select(cursor => (cursor.Author, cursor.Epoch)).Distinct().Count() != seen.Length) return false;
        using var identity = X509CertificateLoader.LoadCertificate(certificate);
        using var signer = identity.GetECDsaPublicKey();
        return Certificate.Id(identity) == operation.Change.Cursor.Author &&
            signer?.VerifyData(EncodeDeletion(operation.Change, seen), proof, HashAlgorithmName.SHA256) == true;
    }

    internal static bool VerifyTrash(StorageJournalOperation operation, byte[] certificate)
    {
        if (operation.Change.Entry is not { Deleted: true } entry ||
            entry.Area != operation.Change.Area ||
            operation.Trash is not { Change: { } trash, Proof: { Length: > 0 and <= 256 } proof } ||
            !trash.Valid(operation.Change.Cursor.Author, entry)) return false;
        using var identity = X509CertificateLoader.LoadCertificate(certificate);
        using var signer = identity.GetECDsaPublicKey();
        return Certificate.Id(identity) == operation.Change.Cursor.Author &&
            signer?.VerifyData(EncodeTrash(operation.Change, trash), proof, HashAlgorithmName.SHA256) == true;
    }
}

internal record StorageJournalPage(StorageJournalOperation[] Records, Dictionary<string, byte[]> Keys);
