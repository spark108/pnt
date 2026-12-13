using System.Security.Cryptography.X509Certificates;
using Pnt.Core;

namespace Pnt.Cluster;

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration PinAdministratorKey(Store db, X509Certificate2 identity, Guid expectedRevision, string canonicalKey)
    {
        if (!CoordinatorRevocation.ValidAdministratorKey(canonicalKey))
            throw new ArgumentException("Укажите открытый ключ администратора P-256 в формате DER SubjectPublicKeyInfo, закодированный в Base64.", nameof(canonicalKey));
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            var local = RequireChange(db, identity, expectedRevision, old);
            var current = local.State.Configuration;
            if (current.AdministratorKey == canonicalKey)
            {
                result = local.State;
                return null;
            }
            if (current.AdministratorKey is not null)
                throw new InvalidOperationException("Открытый ключ администратора PNT уже закреплён.");
            var next = NextAuthority(current, current.Coordinator, Guid.NewGuid()) with { AdministratorKey = canonicalKey };
            result = Sign(next, identity, adminKeyPin: canonicalKey) with { Authority = AdvanceProof(local.State, null, adminKeyPin: canonicalKey) };
            return Serialize(local with { State = result });
        });
        return result!;
    }

    internal static SignedCoordinatorConfiguration? AdministratorPinFromChain(Store db, SignedCoordinatorConfiguration? incoming)
    {
        if (incoming is not { Configuration.AdministratorKey: { }, Authority: { } proof } ||
            Read(db.Get(Key)) is not { Activated: true, State.Configuration: { AdministratorKey: null } pinned } ||
            !Verify(incoming, out var history) || !ExtendsPinnedAuthority(pinned, history)) return null;

        var index = Array.FindIndex(history, state => state.AdministratorKey is not null);
        if (index <= 0) return null;
        var prefix = history[..(index + 1)];
        if (HasRevokedAuthority(db, pinned, prefix, proof) || !MatchesAdmissionPrefix(db, pinned, prefix, proof)) return null;
        if (index == history.Length - 1) return incoming;

        var step = proof.Steps[index - 1];
        return new SignedCoordinatorConfiguration(history[index], step.Certificate, step.Signature,
            new CoordinatorAuthorityProof(proof.Root, proof.Steps[..(index - 1)], AdminKeyPin: step.AdminKeyPin));
    }

    static bool HasRevokedAuthority(Store db, CoordinatorConfiguration pinned, CoordinatorConfiguration[] history,
        CoordinatorAuthorityProof? proof = null)
    {
        var revoked = CoordinatorRevocations.Load(db);

        bool IsRevoked(CoordinatorConfiguration state)
        {
            var coordinator = state.Members.First(member => member.Node == state.Coordinator);
            return revoked.Any(value => value.Decision.Node == coordinator.Node && value.Decision.Fingerprint == coordinator.Fingerprint);
        }

        if (IsRevoked(history[^1])) return true;
        for (var i = 0; i < history.Length; i++)
        {
            if (history[i].Sequence <= pinned.Sequence) continue;
            var previousRevoked = IsRevoked(history[Math.Max(0, i - 1)]);
            var recovery = i > 0 && proof is not null && (i <= proof.Steps.Length ? proof.Steps[i - 1].Recovery : proof.Recovery) is not null;
            if (previousRevoked != recovery) return true;
        }
        return false;
    }
}
