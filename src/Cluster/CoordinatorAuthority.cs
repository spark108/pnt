using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;
using Pnt.Core;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorAuthorityAnchor(CoordinatorConfiguration Configuration, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorPriorityMove(string Node, string After, string Before);
internal sealed record CoordinatorAuthorityStep(string Coordinator, Guid Revision, byte[] Certificate, byte[] Signature,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPriorityMove? Move = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorParentMove? ParentMove = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRolloutAuthority? Rollout = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AdminKeyPin = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorRecovery? Recovery = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorRevocation? Removal = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorAdmission? Admission = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRelayChange? Relay = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorSettingsChange? Settings = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorNodeOperationReport? Departure = null);
internal sealed record CoordinatorAuthorityProof(CoordinatorAuthorityAnchor Root, CoordinatorAuthorityStep[] Steps,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPriorityMove? Move = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorParentMove? ParentMove = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRolloutAuthority? Rollout = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AdminKeyPin = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorRecovery? Recovery = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorRevocation? Removal = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorAdmission? Admission = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRelayChange? Relay = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorSettingsChange? Settings = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorNodeOperationReport? Departure = null);

internal static partial class CoordinatorState
{
    const int MaximumAuthoritySteps = 256;

    internal static SignedCoordinatorConfiguration Transfer(Store db, X509Certificate2 identity, Guid expectedRevision, string target)
    {
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            var local = RequireChange(db, identity, expectedRevision, old);
            var current = local.State.Configuration;
            if (target == current.Coordinator || current.Members.FirstOrDefault(member => member.Node == target && member.Parent is null) is not { } successor ||
                CoordinatorRevocations.Contains(db, target, successor.Fingerprint))
                throw new ArgumentException("Выберите другого независимого участника или родительский узел PNT.");
            var next = NextAuthority(current, target, Guid.NewGuid());
            result = Sign(next, identity) with { Authority = AdvanceProof(local.State, null) };
            return Serialize(local with { State = result });
        });
        return result!;
    }

    internal static SignedCoordinatorConfiguration Place(Store db, X509Certificate2 identity, Guid expectedRevision,
        string node, string after, string before)
    {
        var move = new CoordinatorPriorityMove(node, after, before);
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            var local = RequireChange(db, identity, expectedRevision, old);
            var current = local.State.Configuration;
            if (PlaceMembers(current, move) is not { } placement)
                throw new ArgumentException("Выберите узел и две соседние позиции в таблице приоритетов PNT.");
            if (!placement.Changed)
            {
                result = local.State;
                return null;
            }
            var next = NextAuthority(current, current.Coordinator, Guid.NewGuid()) with { Members = placement.Members };
            if (!Valid(next)) throw new ArgumentException("Родитель должен иметь приоритет выше дочерних узлов PNT.");
            result = Sign(next, identity, move) with { Authority = AdvanceProof(local.State, move) };
            return Serialize(local with { State = result });
        });
        return result!;
    }

    static LocalState RequireChange(Store db, X509Certificate2 identity, Guid revision, string? serialized)
    {
        if (Read(serialized, db) is not { Activated: true } local || local.State.Configuration is not { Mode: Ready } current)
            throw new InvalidOperationException("Изменение полномочий доступно только после холодного перехода PNT.");
        if (current.Revision != revision) throw new InvalidOperationException("Ревизия полномочий координатора PNT изменилась.");
        var signer = Certificate.Id(identity);
        var (_, own, _) = RequireLocalMember(db, current);
        if (signer != current.Coordinator || own.Id != signer || own.Cert != Certificate.Fingerprint(identity) ||
            CoordinatorRevocations.Contains(db, own))
            throw new UnauthorizedAccessException("Изменять полномочия может только действующий координатор PNT.");
        if (CoordinatorUpdateState.BlocksClusterChanges(db))
            throw new InvalidOperationException("Сначала завершите действующее обновление PNT.");
        if (current.Sequence >= 2 + MaximumAuthoritySteps)
            throw new InvalidOperationException("Достигнут предел цепочки изменений координатора PNT.");
        return local;
    }

    static CoordinatorAuthorityProof AdvanceProof(SignedCoordinatorConfiguration state, CoordinatorPriorityMove? move,
        CoordinatorParentMove? parentMove = null, CoordinatorRolloutAuthority? rollout = null, string? adminKeyPin = null,
        SignedCoordinatorRecovery? recovery = null, SignedCoordinatorRevocation? removal = null, CoordinatorAdmission? admission = null,
        CoordinatorRelayChange? relay = null, CoordinatorSettingsChange? settings = null, SignedCoordinatorNodeOperationReport? departure = null)
    {
        var current = state.Configuration;
        return state.Authority is { } existing
            ? existing with { Move = move, ParentMove = parentMove, Rollout = rollout, AdminKeyPin = adminKeyPin, Recovery = recovery,
                Removal = removal, Admission = admission, Relay = relay, Settings = settings, Departure = departure, Steps = [.. existing.Steps,
                new(current.Coordinator, current.Revision, state.Certificate, state.Signature, existing.Move, existing.ParentMove, existing.Rollout,
                    existing.AdminKeyPin, existing.Recovery, existing.Removal, existing.Admission, existing.Relay, existing.Settings, existing.Departure)] }
            : new(new(current, state.Certificate, state.Signature), [], move, parentMove, rollout, adminKeyPin, recovery, removal, admission, relay, settings, departure);
    }

    static CoordinatorConfiguration NextAuthority(CoordinatorConfiguration previous, string coordinator, Guid revision) =>
        previous with { Coordinator = coordinator, Revision = revision, Previous = previous.Revision, Sequence = previous.Sequence + 1 };

    static CoordinatorConfiguration? BuildAuthorityStep(CoordinatorConfiguration previous, string coordinator, Guid revision,
        CoordinatorPriorityMove? move, CoordinatorParentMove? parentMove, CoordinatorRolloutAuthority? rollout, string? adminKeyPin = null,
        SignedCoordinatorRecovery? recovery = null, SignedCoordinatorRevocation? removal = null, CoordinatorAdmission? admission = null,
        CoordinatorRelayChange? relay = null, CoordinatorSettingsChange? settings = null, SignedCoordinatorNodeOperationReport? departure = null)
    {
        if (!ValidNode(coordinator) || !previous.Members.Any(member => member.Node == coordinator && member.Parent is null)) return null;
        if (departure is not null)
            return move is null && parentMove is null && rollout is null && adminKeyPin is null && recovery is null && removal is null &&
                admission is null && relay is null && settings is null && coordinator == previous.Coordinator
                ? BuildDepartureStep(previous, revision, departure) : null;
        if (settings is not null)
            return move is null && parentMove is null && rollout is null && adminKeyPin is null && recovery is null && removal is null &&
                admission is null && relay is null && coordinator == previous.Coordinator ? BuildSettingsStep(previous, revision, settings) : null;
        if (relay is not null)
            return move is null && parentMove is null && rollout is null && adminKeyPin is null && recovery is null && removal is null &&
                admission is null && coordinator == previous.Coordinator ? BuildRelayStep(previous, revision, relay) : null;
        if (admission is not null)
            return move is null && parentMove is null && rollout is null && adminKeyPin is null && recovery is null && removal is null &&
                coordinator == previous.Coordinator ? BuildAdmissionStep(previous, revision, admission) : null;
        if (removal is not null)
            return move is null && parentMove is null && rollout is null && adminKeyPin is null && recovery is null && coordinator == previous.Coordinator
                ? BuildRemovalStep(previous, revision, removal) : null;
        if (recovery is not null)
            return move is null && parentMove is null && rollout is null && adminKeyPin is null
                ? BuildRecoveryStep(previous, coordinator, revision, recovery) : null;
        if (adminKeyPin is not null)
            return move is null && parentMove is null && rollout is null && previous.AdministratorKey is null && coordinator == previous.Coordinator &&
                CoordinatorRevocation.ValidAdministratorKey(adminKeyPin)
                ? NextAuthority(previous, coordinator, revision) with { AdministratorKey = adminKeyPin } : null;
        if (rollout is not null && (move is not null || parentMove is not null || !rollout.Valid() || coordinator == previous.Coordinator))
            return null;
        if (move is null && parentMove is null)
            return coordinator == previous.Coordinator ? null : NextAuthority(previous, coordinator, revision);
        if (coordinator != previous.Coordinator || move is not null && parentMove is not null) return null;
        var placement = parentMove is not null ? ReparentMembers(previous, parentMove) : PlaceMembers(previous, move!);
        if (placement is not { Changed: true } updated) return null;
        var next = NextAuthority(previous, coordinator, revision) with { Members = updated.Members };
        return Valid(next) ? next : null;
    }

    static (CoordinatorMember[] Members, bool Changed)? PlaceMembers(CoordinatorConfiguration current, CoordinatorPriorityMove move)
    {
        if (!ValidNode(move.Node) || !ValidNode(move.After) || !ValidNode(move.Before)) return null;
        var ordered = current.Members.OrderByDescending(member => member.Priority).ToList();
        var existing = ordered.FindIndex(member => member.Node == move.Node);
        if (existing < 0) return null;
        var member = ordered[existing];
        ordered.RemoveAt(existing);
        var after = ordered.FindIndex(item => item.Node == move.After);
        if (after < 0 || after + 1 >= ordered.Count || ordered[after + 1].Node != move.Before) return null;
        if (existing == after + 1) return (current.Members, false);

        var upper = ordered[after].Priority;
        var lower = ordered[after + 1].Priority;
        var priority = lower + (upper - lower) / 2;
        if (upper - lower == 1)
        {
            var start = after;
            while (start > 0 && ordered[start - 1].Priority == ordered[start].Priority + 1) start--;
            if (ordered[start].Priority == int.MaxValue) return null;
            for (var position = start; position <= after; position++)
                ordered[position] = ordered[position] with { Priority = ordered[position].Priority + 1 };
            priority = upper;
        }
        ordered.Insert(after + 1, member with { Priority = priority });
        return ([.. ordered], true);
    }

    static bool VerifyAuthority(SignedCoordinatorConfiguration value, out CoordinatorConfiguration[] history)
    {
        history = [];
        var head = value.Configuration;
        if (value.Authority is not { Root: { Configuration: { Mode: Ready, Sequence: 2 } baseline } root, Steps: { } steps } ||
            head.Sequence > 2 + MaximumAuthoritySteps || steps.Length != head.Sequence - 3 || !Valid(baseline)) return false;

        if (!VerifySignature(baseline, AuthorityMember(baseline), root.Certificate, root.Signature)) return false;
        var revisions = new HashSet<Guid> { baseline.Revision, baseline.Previous!.Value };
        var enrolledNodes = baseline.Members.Select(member => member.Node).ToHashSet(StringComparer.Ordinal);
        var enrolledFingerprints = baseline.Members.Select(member => member.Fingerprint).ToHashSet(StringComparer.Ordinal);
        var enrollmentRequests = new HashSet<Guid>();
        var settingsRequests = new HashSet<Guid>();
        var settingsState = new Dictionary<(string, string), CoordinatorSetting>();
        bool NewAdmission(CoordinatorAdmission? value) => value is null ||
            (ValidAdmission(value) && enrolledNodes.Add(value.Node.Id) && enrolledFingerprints.Add(value.Node.Cert) && enrollmentRequests.Add(value.Request));
        bool NewSettings(CoordinatorSettingsChange? value) => value is null ||
            settingsRequests.Add(value.Request) && CoordinatorClusterSettings.Fold(value, settingsState);
        var signed = new List<CoordinatorConfiguration>(steps.Length + 2) { baseline };
        var previous = baseline;
        foreach (var step in steps)
        {
            if (step is null || step.Revision == Guid.Empty || !revisions.Add(step.Revision) || !NewAdmission(step.Admission) || !NewSettings(step.Settings) ||
                !DepartureAuthorityKnown(step.Departure, signed) ||
                BuildAuthorityStep(previous, step.Coordinator, step.Revision, step.Move, step.ParentMove, step.Rollout, step.AdminKeyPin,
                    step.Recovery, step.Removal, step.Admission, step.Relay, step.Settings, step.Departure) is not { } next ||
                !VerifyAuthoritySigner(next, AuthorityMember(previous), step.Certificate, step.Signature, step.Move, step.ParentMove,
                    step.Rollout, step.AdminKeyPin, step.Recovery, step.Removal, step.Admission, step.Relay, step.Settings, step.Departure))
                return false;
            signed.Add(next);
            previous = next;
        }
        if (!revisions.Add(head.Revision) || !NewAdmission(value.Authority.Admission) || !NewSettings(value.Authority.Settings) ||
            !DepartureAuthorityKnown(value.Authority.Departure, signed) ||
            BuildAuthorityStep(previous, head.Coordinator, head.Revision, value.Authority.Move, value.Authority.ParentMove, value.Authority.Rollout,
                value.Authority.AdminKeyPin, value.Authority.Recovery, value.Authority.Removal, value.Authority.Admission, value.Authority.Relay,
                value.Authority.Settings, value.Authority.Departure) is not { } candidate ||
            !SameConfiguration(candidate, head) ||
            !VerifyAuthoritySigner(head, AuthorityMember(previous), value.Certificate, value.Signature, value.Authority.Move,
                value.Authority.ParentMove, value.Authority.Rollout, value.Authority.AdminKeyPin, value.Authority.Recovery, value.Authority.Removal,
                value.Authority.Admission, value.Authority.Relay, value.Authority.Settings, value.Authority.Departure)) return false;
        signed.Add(head);
        history = [.. signed];
        return true;
    }

    static CoordinatorMember AuthorityMember(CoordinatorConfiguration state) => state.Members.First(member => member.Node == state.Coordinator);

    static bool VerifyAuthoritySigner(CoordinatorConfiguration next, CoordinatorMember signer, byte[]? certificate, byte[]? signature,
        CoordinatorPriorityMove? move, CoordinatorParentMove? parentMove, CoordinatorRolloutAuthority? rollout,
        string? adminKeyPin, SignedCoordinatorRecovery? recovery, SignedCoordinatorRevocation? removal, CoordinatorAdmission? admission,
        CoordinatorRelayChange? relay, CoordinatorSettingsChange? settings, SignedCoordinatorNodeOperationReport? departure) => recovery is null
        ? VerifySignature(next, signer, certificate, signature, move, parentMove, rollout, adminKeyPin, removal, admission, relay, settings, departure)
        : certificate is { Length: 0 } && signature is { Length: 0 };

    static bool ExtendsPinnedAuthority(CoordinatorConfiguration current, CoordinatorConfiguration[] history)
    {
        if (history.Length == 0 || history[^1].Sequence <= current.Sequence) return false;
        if (current.Mode == Audit) return IsCompletion(current, history[0]);
        return history.Take(history.Length - 1).Any(step => SameConfiguration(current, step));
    }
}
