using Pnt.Core;
using Pnt.Transport;

namespace Pnt.Update;

internal record UpdateWave(string Origin, string[] Order, string? Previous = null, Dictionary<string, string>? Parents = null);
internal record UpdateObservation(Node Node, long Seen);

internal static class UpdateRollout
{
    const long FreshFor = 30_000;
    internal static bool Revision(string? value) => value is { Length: 40 } && value.All(Uri.IsHexDigit);

    internal static bool PrecedesLocalUpdate(UpdateNotice notice, string? installed, string marker)
    {
        if (!Revision(installed) || !File.Exists(marker)) return false;
        try
        {
            using var input = new StreamReader(marker);
            return input.BaseStream.Length <= 128 && input.ReadLine() == installed &&
                long.TryParse(input.ReadLine(), out var localTime) && notice.Version <= localTime;
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }
    internal static bool Valid(UpdateWave? wave)
    {
        if (wave is null) return true;
        if (wave.Order is not { Length: > 0 and <= 4096 } || wave.Order[0] != wave.Origin ||
            wave.Order.Any(node => node is not { Length: 16 } || !node.All(Uri.IsHexDigit)) ||
            wave.Order.Distinct(StringComparer.Ordinal).Count() != wave.Order.Length ||
            wave.Previous is { } previous && (previous.Length != 32 || !previous.All(Uri.IsHexDigit))) return false;
        if (wave.Parents is not { Count: > 0 } parents) return true;
        var positions = wave.Order.Select((id, index) => (id, index)).ToDictionary(node => node.id, node => node.index);
        return parents.Count < positions.Count && parents.All(edge => edge.Value is not null &&
            positions.TryGetValue(edge.Key, out var child) && positions.TryGetValue(edge.Value, out var parent) && parent < child);
    }

    internal static UpdateWave Plan(string origin, IEnumerable<Node> nodes, IEnumerable<NodePlacement>? placements = null)
    {
        var members = nodes.ToArray();
        var candidates = members.Where(node => node.Id != origin && !node.Removed && Revision(node.SoftwareRevision))
            .OrderBy(node => node.RelayEnabled).ThenBy(node => node.Id, StringComparer.Ordinal).Select(node => node.Id).ToArray();
        var placed = NodePlacement.Parents(members, placements ?? []);
        var participants = candidates.Append(origin).ToHashSet();
        var parents = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var child in candidates)
            for (var parent = placed.GetValueOrDefault(child); parent is not null; parent = placed.GetValueOrDefault(parent))
            {
                if (!participants.Contains(parent)) continue;
                parents.Add(child, parent);
                break;
            }

        var order = new List<string> { origin };
        var scheduled = new HashSet<string> { origin };
        var pending = new Stack<string>();
        foreach (var child in candidates)
        {
            for (string? node = child; node is not null && scheduled.Add(node); node = parents.GetValueOrDefault(node))
                pending.Push(node);
            while (pending.TryPop(out var node)) order.Add(node);
        }
        return new(origin, order.ToArray(), Parents: parents.Count == 0 ? null : parents);
    }

    internal static Message Advertise(Message message, UpdateNotice? update) =>
        update?.Wave is null ? message with { Update = update } : message with { Rollout = update };

    internal static UpdateNotice? From(Message message) =>
        message.Rollout is { Wave: not null } rollout ? rollout : message.Update is { Wave: null } legacy ? legacy : null;

    internal static string? CachedTarget(UpdateNotice? notice, string? installed, string? applied, string? eventId)
    {
        if (notice is not { Wave: not null } || notice.Id == applied) return null;
        if (eventId is not null) return notice.Id == eventId ? notice.Commit : null;
        return notice.Commit == installed ? null : notice.Commit;
    }

    internal static bool Pending(UpdateNotice rollout, IReadOnlyDictionary<string, Node> nodes) =>
        rollout.Wave is { } wave && wave.Order.Any(id => !nodes.TryGetValue(id, out var node) || !node.Removed && !Confirmed(node, rollout));

    // An acknowledgement survives a later installation. Live readiness for the
    // next node in an active wave still requires the exact release to be running.
    internal static bool Confirmed(Node node, UpdateNotice rollout) => !node.Updating && node.AppliedRollout == rollout.Id;

    static bool Ready(Node node, UpdateNotice rollout) =>
        !node.Removed && node.SoftwareRevision == rollout.Commit && Confirmed(node, rollout);

    internal static bool CanStart(UpdateNotice rollout, string self, Node[] members,
        IReadOnlyDictionary<string, UpdateObservation> observations, long now)
    {
        if (rollout.Wave is not { } wave || !Valid(wave) ||
            members.Any(node => !node.Removed && node.Updating)) return false;
        var nodes = members.ToDictionary(node => node.Id);
        if (!nodes.TryGetValue(self, out var local) || local.Removed || !Revision(local.SoftwareRevision)) return false;
        bool Fresh(string id) => observations.TryGetValue(id, out var contact) &&
            now - contact.Seen is >= 0 and < FreshFor && Ready(contact.Node, rollout);
        string? previous = null;
        foreach (var id in wave.Order)
        {
            if (!nodes.TryGetValue(id, out var node)) return false;
            if (node.Removed) continue;
            if (!Ready(node, rollout))
            {
                if (id != self || previous is null || !Fresh(previous)) return false;
                if (wave.Parents is { } parents)
                    for (var parent = parents.GetValueOrDefault(id); parent is not null; parent = parents.GetValueOrDefault(parent))
                        if (!nodes[parent].Removed && !Fresh(parent)) return false;
                return true;
            }
            previous = id;
        }
        return false;
    }
}
