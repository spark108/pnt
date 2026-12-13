using System.Security.Cryptography;
using System.Text.Json;

namespace Pnt.Cluster;

internal static class CoordinatorAdministration
{
    internal const string PinRequest = "local-coordinator-admin-key";
    internal const string RevokeRequest = "local-coordinator-revoke";
    internal const string RecoveryRequest = "local-coordinator-recover";
    internal const string RemoveRequest = "local-coordinator-remove-revoked";

    internal static string ReadKey(string path)
    {
        var pem = ReadSmallText(path);
        if (!PemEncoding.TryFind(pem, out var fields) || !pem.AsSpan()[fields.Label].SequenceEqual("PUBLIC KEY"))
            throw new ArgumentException("Укажите PEM-файл публичного ключа администратора P-256.");
        var key = Convert.ToBase64String(Convert.FromBase64String(pem[fields.Base64Data]));
        if (!CoordinatorRevocation.ValidAdministratorKey(key))
            throw new ArgumentException("Недопустимый публичный ключ администратора P-256.");
        return key;
    }

    internal static string Fingerprint(string key) => Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(key)));

    internal static SignedCoordinatorRevocation ReadRevocation(string path) =>
        JsonSerializer.Deserialize<SignedCoordinatorRevocation>(ReadSmallText(path), App.Json) ??
            throw new InvalidDataException("Файл подписанного отзыва PNT пуст.");

    internal static SignedCoordinatorRecovery ReadRecovery(string path) =>
        JsonSerializer.Deserialize<SignedCoordinatorRecovery>(ReadSmallText(path), App.Json) ??
            throw new InvalidDataException("Файл административного восстановления PNT пуст.");

    internal static void SignRevocation(string cluster, string node, string fingerprint, string privateKeyPath, string outputPath)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(ReadSmallText(privateKeyPath));
        var decision = new CoordinatorRevocation(cluster, Guid.NewGuid(), node.ToLowerInvariant(), fingerprint.ToUpperInvariant());
        var signed = CoordinatorRevocation.Sign(decision, key);
        using var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(output, signed, App.Json);
    }

    internal static void SignRecovery(string previousRevision, string revocationPath, string successor, string fingerprint,
        string privateKeyPath, string outputPath)
    {
        if (!Guid.TryParse(previousRevision, out var previous) || previous == Guid.Empty)
            throw new ArgumentException("Укажите подтверждённую ревизию полномочий координатора PNT.");
        using var key = ECDsa.Create();
        key.ImportFromPem(ReadSmallText(privateKeyPath));
        var revocation = ReadRevocation(revocationPath);
        var decision = new CoordinatorRecovery(revocation.Decision.Cluster, previous, Guid.NewGuid(), successor.ToLowerInvariant(),
            fingerprint.ToUpperInvariant(), revocation);
        var signed = CoordinatorRecovery.Sign(decision, key);
        using var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(output, signed, App.Json);
    }

    static string ReadSmallText(string path)
    {
        using var input = File.OpenRead(path);
        if (input.Length is <= 0 or > 8192) throw new IOException("Недопустимый размер файла административной подписи PNT.");
        using var reader = new StreamReader(input);
        return reader.ReadToEnd();
    }
}
