using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;
using Pnt.Core;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorRelaySetting(string Node, bool Enabled);
internal sealed record CoordinatorRelayChange(string Node, bool Enabled,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorRelaySetting[]? Baseline = null);

internal static partial class CoordinatorState
{
    internal static SignedCoordinatorConfiguration SetRelay(Store db, X509Certificate2 identity, Guid expectedRevision, string node, bool enabled)
    {
        SignedCoordinatorConfiguration? result = null;
        db.ChangeCoordinatorMetadata(old =>
        {
            var local = RequireChange(db, identity, expectedRevision, old);
            var current = local.State.Configuration;
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db))
                throw new InvalidOperationException("Настройки транзита PNT недоступны во время локального аудита обновления.");
            if (current.Members.FirstOrDefault(member => member.Node == node) is not { } target ||
                CoordinatorRevocations.Contains(db, target.Node, target.Fingerprint))
                throw new ArgumentException("Укажите действующего участника подписанного состава PNT.");
            if (target.RelayEnabled == enabled)
            {
                result = local.State;
                return null;
            }
            CoordinatorRelaySetting[]? baseline = null;
            if (!target.RelayEnabled.HasValue)
            {
                var known = db.Nodes().ToDictionary(member => member.Id, StringComparer.Ordinal);
                baseline = current.Members.Select(member => new CoordinatorRelaySetting(member.Node, known[member.Node].RelayEnabled)).ToArray();
            }
            var change = new CoordinatorRelayChange(node, enabled, baseline);
            if (BuildRelayStep(current, Guid.NewGuid(), change) is not { } next)
                throw new InvalidOperationException("Невозможно согласовать подписанные настройки транзита PNT.");
            result = Sign(next, identity, relay: change) with { Authority = AdvanceProof(local.State, null, relay: change) };
            return Serialize(local with { State = result });
        });
        return result!;
    }

    static CoordinatorConfiguration? BuildRelayStep(CoordinatorConfiguration previous, Guid revision, CoordinatorRelayChange change)
    {
        var target = Array.FindIndex(previous.Members, member => member.Node == change.Node);
        if (target < 0) return null;
        var members = previous.Members.ToArray();
        if (!members[target].RelayEnabled.HasValue)
        {
            if (change.Baseline is not { } baseline || baseline.Length != members.Length) return null;
            for (var i = 0; i < members.Length; i++)
            {
                if (baseline[i] is not { } entry || entry.Node != members[i].Node) return null;
                members[i] = members[i] with { RelayEnabled = entry.Enabled };
            }
        }
        else if (change.Baseline is not null || members[target].RelayEnabled == change.Enabled) return null;

        members[target] = members[target] with { RelayEnabled = change.Enabled };
        return NextAuthority(previous, previous.Coordinator, revision) with { Members = members };
    }
}
