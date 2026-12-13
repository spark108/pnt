using System.Security.Cryptography.X509Certificates;
using Pnt.Core;
using Pnt.Update;

namespace Pnt.Cluster;

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration RemoveRevokedMember(Store db, X509Certificate2 identity, Guid expectedRevision,
        SignedCoordinatorRevocation revocation)
    {
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            var local = RequireChange(db, identity, expectedRevision, old);
            var current = local.State.Configuration;
            if (revocation is not { Decision: { } decision } ||
                !CoordinatorRevocation.Verify(revocation, current.AdministratorKey, current.Cluster, decision.Node, decision.Fingerprint) ||
                !CoordinatorRevocations.Contains(db, decision.Node, decision.Fingerprint))
                throw new UnauthorizedAccessException("Исключить участника PNT можно после применения подписанного отзыва его идентичности.");
            if (WasRemoved(local.State.Authority, decision))
            {
                result = local.State;
                return null;
            }
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db))
                throw new InvalidOperationException("Исключение участника PNT ожидает ручного завершения локального аудита обновления.");
            if (current.Members.Any(member => member.Parent == decision.Node))
                throw new InvalidOperationException("Сначала перенесите дочерние узлы исключаемого участника PNT.");
            if (BuildRemovalStep(current, Guid.NewGuid(), revocation) is not { } next)
                throw new InvalidOperationException("Идентичность отозванного участника не совпадает с подписанным составом PNT.");

            result = Sign(next, identity, removal: revocation) with { Authority = AdvanceProof(local.State, null, removal: revocation) };
            return Serialize(local with { State = result });
        });
        return result!;
    }

    static CoordinatorConfiguration? BuildRemovalStep(CoordinatorConfiguration previous, Guid revision, SignedCoordinatorRevocation revocation)
    {
        if (revocation is not { Decision: { } decision } || decision.Node == previous.Coordinator ||
            previous.Members.FirstOrDefault(member => member.Node == decision.Node) is not { } removed ||
            !CoordinatorRevocation.Verify(revocation, previous.AdministratorKey, previous.Cluster, removed.Node, removed.Fingerprint) ||
            previous.Members.Any(member => member.Parent == removed.Node)) return null;
        return NextAuthority(previous, previous.Coordinator, revision) with
        {
            Members = previous.Members.Where(member => member.Node != removed.Node).ToArray()
        };
    }

    static bool WasRemoved(CoordinatorAuthorityProof? proof, CoordinatorRevocation decision)
    {
        bool SameIdentity(SignedCoordinatorRevocation? revocation) => revocation is { Decision: { } known } &&
            known.Node == decision.Node && known.Fingerprint == decision.Fingerprint;
        return proof is not null && (SameIdentity(proof.Removal) || proof.Steps.Any(step => SameIdentity(step.Removal)));
    }

    static bool HasUnappliedRemovals(Store db, CoordinatorConfiguration pinned, CoordinatorConfiguration[] history, CoordinatorAuthorityProof? proof)
    {
        if (proof is null) return false;
        HashSet<(string Node, string Fingerprint)>? revoked = null;
        for (var i = 1; i < history.Length; i++)
        {
            if (history[i].Sequence <= pinned.Sequence) continue;
            var removal = i <= proof.Steps.Length ? proof.Steps[i - 1].Removal : proof.Removal;
            if (removal is not { Decision: var decision }) continue;
            revoked ??= RevokedIdentities(db);
            if (!revoked.Contains((decision.Node, decision.Fingerprint))) return true;
        }
        return false;
    }

    static HashSet<(string Node, string Fingerprint)> RevokedIdentities(Store db) =>
        CoordinatorRevocations.Load(db).Select(value => (value.Decision.Node, value.Decision.Fingerprint)).ToHashSet();
}
