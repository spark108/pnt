using System.Security.Cryptography.X509Certificates;

namespace Pnt;

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration RecoverCoordinator(Store db, X509Certificate2 identity, SignedCoordinatorRecovery recovery)
    {
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            if (Read(old, db) is not { Activated: true, State.Configuration: { Mode: Ready } current } local ||
                recovery is not { Decision: { } decision } || !CoordinatorRecovery.Verify(recovery, current.AdministratorKey))
                throw new UnauthorizedAccessException("Административное назначение координатора PNT не подтверждено.");
            var (_, own, _) = RequireLocalMember(db, current);
            if (own.Id != decision.Successor || own.Cert != decision.SuccessorFingerprint ||
                own.Id != Certificate.Id(identity) || own.Cert != Certificate.Fingerprint(identity) || CoordinatorRevocations.Contains(db, own))
                throw new UnauthorizedAccessException("Применить восстановление может только назначенный администратором преемник PNT.");

            if (current.Revision == decision.Revision && local.State.Authority?.Recovery is { } accepted &&
                SameRecoveryDecision(accepted.Decision, decision))
            {
                result = local.State;
                return null;
            }
            if (current.Sequence >= 2 + MaximumAuthoritySteps ||
                BuildRecoveryStep(current, own.Id, decision.Revision, recovery) is not { } next ||
                !CoordinatorRevocations.Contains(db, decision.Revocation.Decision.Node, decision.Revocation.Decision.Fingerprint))
                throw new InvalidOperationException("Восстановление требует совпадающей ревизии и применённого отзыва текущего координатора PNT.");
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db) ||
                CoordinatorUpdateState.BlocksClusterChanges(db))
                throw new InvalidOperationException("Восстановление координатора PNT ожидает ручного завершения аудита обновления.");

            result = new(next, [], [], AdvanceProof(local.State, null, recovery: recovery));
            if (!Verify(result)) throw new InvalidOperationException("Подписанное восстановление не продолжает историю полномочий PNT.");
            return Serialize(local with { State = result });
        });
        return result!;
    }

    static CoordinatorConfiguration? BuildRecoveryStep(CoordinatorConfiguration previous, string coordinator, Guid revision,
        SignedCoordinatorRecovery recovery)
    {
        if (!CoordinatorRecovery.Verify(recovery, previous.AdministratorKey)) return null;
        var decision = recovery.Decision;
        if (decision.Cluster != previous.Cluster || decision.Previous != previous.Revision || decision.Revision != revision ||
            decision.Successor != coordinator || decision.Revocation.Decision.Node != previous.Coordinator ||
            !previous.Members.Any(member => member.Node == previous.Coordinator && member.Fingerprint == decision.Revocation.Decision.Fingerprint) ||
            !previous.Members.Any(member => member.Node == coordinator && member.Fingerprint == decision.SuccessorFingerprint && member.Parent is null))
            return null;
        return NextAuthority(previous, coordinator, revision);
    }

    static bool SameRecoveryDecision(CoordinatorRecovery left, CoordinatorRecovery right) =>
        left.Cluster == right.Cluster && left.Previous == right.Previous && left.Revision == right.Revision &&
        left.Successor == right.Successor && left.SuccessorFingerprint == right.SuccessorFingerprint &&
        left.Revocation.Decision == right.Revocation.Decision;
}

internal sealed partial class CoordinatorRolloutRuntime
{
    internal static bool CanRecoverCoordinator(Store db) =>
        ReadLocal(db) is null or { Mode: CoordinatorState.Ready or CoordinatorUpdateState.Aborted, Restricted: false };
}
