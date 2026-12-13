using System.Security.Cryptography.X509Certificates;
using Pnt.Core;
using Pnt.Update;

namespace Pnt.Cluster;

internal static partial class CoordinatorState
{
    internal static void PrepareDeparture(Store db)
    {
        if (!WasActivated(db) || Load(db)?.Configuration is not { Mode: Ready } current || db.Self() is not { } own ||
            !current.Members.Any(member => member.Node == own.Id && member.Fingerprint == own.Cert))
            throw new UnauthorizedAccessException("Добровольный выход требует действующего координатора PNT.");
        if (own.Id == current.Coordinator)
            throw new IOException("Сначала передайте полномочия координатора другому узлу.");
        if (current.Members.Any(member => member.Parent == own.Id))
            throw new IOException("Сначала перенесите дочерние узлы.");
        DemandDepartureSupport(db.Nodes(), current);
    }

    internal static void CommitDeparture(Store db, X509Certificate2 identity, SignedCoordinatorNodeOperationReport proof)
    {
        db.ChangeCoordinatorMembership(tx =>
        {
            if (proof.Report is not { } report || Read(tx.State)?.State is not { } state)
                throw new UnauthorizedAccessException("Добровольный выход не подтверждён узлом PNT.");
            var current = state.Configuration;
            var local = RequireChange(db, identity, current.Revision, tx.State);
            if (HasDeparture(state, report.Node, report.Id)) return false;
            var nodes = tx.Nodes();
            DemandDepartureSupport(nodes, current);
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db) || !Verify(state, out var history) ||
                !DepartureAuthorityKnown(proof, history) ||
                BuildDepartureStep(current, Guid.NewGuid(), proof) is not { } next)
                throw new IOException("Добровольный выход не согласуется с действующим составом и состоянием PNT.");
            var node = nodes.Single(member => member.Id == report.Node);
            tx.PutNode(RetireDepartingNode(node, report.Completed));
            var departed = Sign(next, identity, departure: proof) with { Authority = AdvanceProof(state, null, departure: proof) };
            tx.SetState(Serialize(local with { State = departed }));
            return true;
        });
    }

    static void DemandDepartureSupport(IEnumerable<Node> nodes, CoordinatorConfiguration current)
    {
        var supported = nodes.Where(node => node.SupportsCoordinatedDeparture && !node.Removed)
            .ToDictionary(node => node.Id, StringComparer.Ordinal);
        if (!current.Members.All(member => supported.TryGetValue(member.Node, out var node) && node.Cert == member.Fingerprint))
            throw new IOException("Добровольный выход доступен после того, как все участники подтвердят поддержку подписанного выхода.");
    }

    static CoordinatorConfiguration? BuildDepartureStep(CoordinatorConfiguration previous, Guid revision,
        SignedCoordinatorNodeOperationReport proof)
    {
        if (proof.Report is not { Kind: NodeManagement.LeaveOperation, Error: null, Revision: not null, Coordinator: not null } decision ||
            decision.Cluster != previous.Cluster || decision.Node == previous.Coordinator ||
            previous.Members.FirstOrDefault(member => member.Node == decision.Node) is not { } removed ||
            previous.Members.Any(member => member.Parent == removed.Node) ||
            !CoordinatorNodeOperations.VerifyReport(proof, removed.Node, removed.Fingerprint)) return null;
        return NextAuthority(previous, previous.Coordinator, revision) with
        {
            Members = previous.Members.Where(member => member.Node != removed.Node).ToArray()
        };
    }

    static bool DepartureAuthorityKnown(SignedCoordinatorNodeOperationReport? proof, IEnumerable<CoordinatorConfiguration> history) =>
        proof is null || proof.Report is { } report && history.Any(item =>
            item.Revision == report.Revision && item.Coordinator == report.Coordinator &&
            item.Members.Any(member => member.Node == report.Node));

    static IEnumerable<SignedCoordinatorNodeOperationReport> Departures(SignedCoordinatorConfiguration state)
    {
        if (state.Authority is not { } authority) yield break;
        foreach (var step in authority.Steps)
            if (step.Departure is { } departure) yield return departure;
        if (authority.Departure is { } current) yield return current;
    }

    internal static bool HasDeparture(SignedCoordinatorConfiguration state, string node, Guid operation) =>
        Departures(state).Any(proof => proof.Report.Node == node && proof.Report.Id == operation);

    internal static bool MayFetchDeparture(SignedCoordinatorConfiguration state, string node, string fingerprint, Guid operation) =>
        Departures(state).Any(proof => proof.Report.Node == node && proof.Report.Id == operation &&
            CoordinatorNodeOperations.VerifyReport(proof, node, fingerprint));

    static Node RetireDepartingNode(Node node, long completed) =>
        node with { Removed = true, Version = Math.Max(completed, node.Version + 1) };

    static bool MatchesAfterOwnDeparture(Store db, CoordinatorConfiguration state, Dictionary<string, Node> nodes)
    {
        if (db.Get("cluster") != state.Cluster) return false;
        var active = nodes.Values.Where(node => !node.Removed).ToDictionary(node => node.Id);
        if (!state.Members.All(member => active.Remove(member.Node, out var known) && known.Cert == member.Fingerprint)) return false;
        if (active.Count == 0) return true;
        var revoked = RevokedIdentities(db);
        return active.Values.All(node => revoked.Contains((node.Id, node.Cert)));
    }
}
