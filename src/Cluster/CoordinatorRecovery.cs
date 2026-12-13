using System.Security.Cryptography;
using System.Text.Json;

namespace Pnt.Cluster;

internal sealed record CoordinatorRecovery(string Cluster, Guid Previous, Guid Revision, string Successor,
    string SuccessorFingerprint, SignedCoordinatorRevocation Revocation)
{
    const string Purpose = "pnt-coordinator-recovery-v1";

    internal static SignedCoordinatorRecovery Sign(CoordinatorRecovery decision, ECDsa privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        if (!CoordinatorRevocation.P256(privateKey))
            throw new ArgumentException("Для назначения преемника нужен административный ключ P-256.", nameof(privateKey));
        if (!Valid(decision) || !CoordinatorRevocation.VerifyWithAdministratorKey(decision.Revocation, privateKey))
            throw new ArgumentException("Недопустимое решение о назначении преемника координатора PNT.", nameof(decision));
        return new(decision, privateKey.SignData(Encode(decision), HashAlgorithmName.SHA256, CoordinatorRevocation.SignatureFormat));
    }

    internal static bool Verify(SignedCoordinatorRecovery? proof, string? pinnedAdministratorKey)
    {
        if (proof is not { Decision: { } decision, Signature.Length: CoordinatorRevocation.SignatureSize } || !Valid(decision)) return false;
        using var key = CoordinatorRevocation.ImportAdministratorKey(pinnedAdministratorKey);
        return key is not null && CoordinatorRevocation.VerifyWithAdministratorKey(decision.Revocation, key) &&
            key.VerifyData(Encode(decision), proof.Signature, HashAlgorithmName.SHA256, CoordinatorRevocation.SignatureFormat);
    }

    static bool Valid(CoordinatorRecovery? decision) => decision is { Revocation.Decision: { } revoked } &&
        CoordinatorRevocation.ValidCluster(decision.Cluster) && decision.Cluster == revoked.Cluster &&
        decision.Previous != Guid.Empty && decision.Revision != Guid.Empty && decision.Previous != decision.Revision &&
        CoordinatorRevocation.ValidIdentity(decision.Successor, decision.SuccessorFingerprint) &&
        decision.Successor != revoked.Node && decision.SuccessorFingerprint != revoked.Fingerprint;

    static byte[] Encode(CoordinatorRecovery value)
    {
        var revoked = value.Revocation.Decision;
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            purpose = Purpose,
            cluster = value.Cluster,
            previous = value.Previous,
            revision = value.Revision,
            successor = value.Successor,
            successorFingerprint = value.SuccessorFingerprint,
            revocation = new
            {
                decision = new
                {
                    cluster = revoked.Cluster,
                    decision = revoked.Decision,
                    node = revoked.Node,
                    fingerprint = revoked.Fingerprint
                },
                signature = value.Revocation.Signature
            }
        });
    }
}

internal sealed record SignedCoordinatorRecovery(CoordinatorRecovery Decision, byte[] Signature);
