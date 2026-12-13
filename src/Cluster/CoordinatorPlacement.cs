using System.Security.Cryptography.X509Certificates;
using Pnt.Core;

namespace Pnt.Cluster;

internal sealed record CoordinatorParentMove(string Child, string? Parent);

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration PlaceParent(Store db, X509Certificate2 identity, Guid expectedRevision,
        string child, string? parent)
    {
        var move = new CoordinatorParentMove(child, parent);
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            var local = RequireChange(db, identity, expectedRevision, old);
            var current = local.State.Configuration;
            if (parent is not null && child == current.Coordinator)
                throw new ArgumentException("Для назначения родителя действующему координатору сначала передайте его полномочия.");
            if (ReparentMembers(current, move) is not { } placement)
                throw new ArgumentException("Укажите участника PNT и родителя с более высоким приоритетом.");
            if (!placement.Changed)
            {
                result = local.State;
                return null;
            }
            var next = NextAuthority(current, current.Coordinator, Guid.NewGuid()) with { Members = placement.Members };
            result = Sign(next, identity, parentMove: move) with { Authority = AdvanceProof(local.State, null, move) };
            return Serialize(local with { State = result });
        });
        return result!;
    }

    static (CoordinatorMember[] Members, bool Changed)? ReparentMembers(CoordinatorConfiguration authority, CoordinatorParentMove move)
    {
        if (!ValidNode(move.Child) || move.Parent is not null && (!ValidNode(move.Parent) || move.Child == authority.Coordinator))
            return null;
        var index = Array.FindIndex(authority.Members, member => member.Node == move.Child);
        if (index < 0) return null;
        var child = authority.Members[index];
        if (child.Parent == move.Parent) return (authority.Members, false);
        // Strictly increasing priorities along every ancestor path prevent cycles.
        if (move.Parent is { } parent && !authority.Members.Any(member => member.Node == parent && member.Priority > child.Priority))
            return null;
        var members = authority.Members.ToArray();
        members[index] = child with { Parent = move.Parent };
        return (members, true);
    }
}
