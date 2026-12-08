namespace Pnt;

internal record UpdateWave(string Origin, string[] Order, string? Previous = null);
internal record UpdateObservation(Node Node, long Seen);

internal static class UpdateRollout
{
    const long FreshFor = 30_000;
    internal static bool Revision(string? value) => value is { Length: 40 } && value.All(Uri.IsHexDigit);
    internal static bool Valid(UpdateWave? wave) => wave is null || wave.Order is { Length: > 0 and <= 4096 } &&
        wave.Order[0] == wave.Origin && wave.Order.All(node => node is { Length: 16 } && node.All(Uri.IsHexDigit)) &&
        wave.Order.Distinct(StringComparer.Ordinal).Count() == wave.Order.Length &&
        (wave.Previous is null || wave.Previous.Length == 32 && wave.Previous.All(Uri.IsHexDigit));

    internal static UpdateWave Plan(string origin, IEnumerable<Node> nodes) => new(origin,
        [origin, .. nodes.Where(node => node.Id != origin && !node.Removed && Revision(node.SoftwareRevision))
            .OrderBy(node => node.RelayEnabled).ThenBy(node => node.Id, StringComparer.Ordinal).Select(node => node.Id)]);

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
        string? previous = null;
        foreach (var id in wave.Order)
        {
            if (!nodes.TryGetValue(id, out var node)) return false;
            if (node.Removed) continue;
            if (!Ready(node, rollout))
                return id == self && previous is not null && observations.TryGetValue(previous, out var contact) &&
                    now - contact.Seen is >= 0 and < FreshFor && Ready(contact.Node, rollout);
            previous = id;
        }
        return false;
    }
}
