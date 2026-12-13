using System.Security.Cryptography;
using System.Text.Json;

namespace Pnt.Cluster;

internal sealed record CoordinatorRevocation(string Cluster, Guid Decision, string Node, string Fingerprint)
{
    const string Purpose = "pnt-coordinator-revocation-v1";
    const string P256Oid = "1.2.840.10045.3.1.7";
    const int PublicKeySize = 91;
    const int KeyTextLength = 4 * ((PublicKeySize + 2) / 3);
    internal const int SignatureSize = 64;
    internal const DSASignatureFormat SignatureFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation;

    internal static SignedCoordinatorRevocation Sign(CoordinatorRevocation decision, ECDsa privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        if (!Valid(decision)) throw new ArgumentException("Недопустимый отзыв узла PNT.", nameof(decision));
        if (!P256(privateKey)) throw new ArgumentException("Для подписи отзыва нужен административный ключ P-256.", nameof(privateKey));
        return new(decision, privateKey.SignData(Encode(decision), HashAlgorithmName.SHA256, SignatureFormat));
    }

    internal static bool Verify(SignedCoordinatorRevocation? signed, string? administratorKey, string? cluster, string? node,
        string? fingerprint)
    {
        if (signed is not { Decision: { } decision, Signature.Length: SignatureSize } ||
            decision.Cluster != cluster || decision.Node != node || decision.Fingerprint != fingerprint) return false;

        using var key = ImportAdministratorKey(administratorKey);
        return key is not null && VerifyWithAdministratorKey(signed, key);
    }

    internal static bool VerifyWithAdministratorKey(SignedCoordinatorRevocation? signed, ECDsa verifiedAdministratorKey) =>
        signed is { Decision: { } decision, Signature.Length: SignatureSize } && Valid(decision) &&
        verifiedAdministratorKey.VerifyData(Encode(decision), signed.Signature, HashAlgorithmName.SHA256, SignatureFormat);

    internal static bool ValidAdministratorKey(string? administratorKey)
    {
        using var key = ImportAdministratorKey(administratorKey);
        return key is not null;
    }

    static bool Valid(CoordinatorRevocation? decision) => decision is not null && decision.Decision != Guid.Empty &&
        ValidCluster(decision.Cluster) && ValidIdentity(decision.Node, decision.Fingerprint);

    internal static bool ValidCluster(string? cluster) => cluster is { Length: 32 } && cluster.All(char.IsAsciiHexDigit);

    internal static bool ValidIdentity(string? node, string? fingerprint) =>
        node is { Length: 16 } && node.All(char.IsAsciiHexDigitLower) &&
        fingerprint is { Length: 64 } && fingerprint.All(char.IsAsciiHexDigitUpper);

    static byte[] Encode(CoordinatorRevocation value) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        purpose = Purpose,
        cluster = value.Cluster,
        decision = value.Decision,
        node = value.Node,
        fingerprint = value.Fingerprint
    });

    internal static bool P256(ECDsa key) => key.KeySize == 256 && key.ExportParameters(false).Curve.Oid.Value == P256Oid;

    internal static ECDsa? ImportAdministratorKey(string? value)
    {
        if (value is not { Length: KeyTextLength }) return null;
        Span<byte> bytes = stackalloc byte[PublicKeySize];
        if (!Convert.TryFromBase64String(value, bytes, out var size) || size != bytes.Length ||
            Convert.ToBase64String(bytes) != value) return null;

        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(bytes, out var consumed);
            if (consumed == bytes.Length && P256(key) && bytes.SequenceEqual(key.ExportSubjectPublicKeyInfo())) return key;
        }
        catch (CryptographicException) { }
        key.Dispose();
        return null;
    }
}

internal sealed record SignedCoordinatorRevocation(CoordinatorRevocation Decision, byte[] Signature);
