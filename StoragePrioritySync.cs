using System.Collections.Concurrent;

namespace Pnt;

internal sealed partial class StorageNetwork
{
    static readonly TimeSpan PriorityFreshness = TimeSpan.FromSeconds(90);
    readonly ConcurrentDictionary<string, (bool Supported, long Checked)> prioritySupport = new();
    readonly ConcurrentDictionary<StorageSyncTarget, long> prioritySynchronized = new();

    internal bool PriorityMetadataReady(IEnumerable<StorageSyncTarget> peers)
    {
        var now = Environment.TickCount64;
        return peers.All(peer => prioritySynchronized.TryGetValue(peer, out var checkedAt) && now - checkedAt < PriorityFreshness.TotalMilliseconds);
    }

    void ObservePriorityCapability(string peer, StoragePeerInfo info) =>
        prioritySupport[peer] = (info.PriorityMetadata, Environment.TickCount64);

    async Task<int> SyncPriorities(StorageControl core, StorageSyncTarget peer, HashSet<StorageSyncTarget> admitted,
        CancellationToken token)
    {
        if (!prioritySupport.TryGetValue(peer.Node, out var support) ||
            Environment.TickCount64 - support.Checked >= PriorityFreshness.TotalMilliseconds)
            support = ((await Probe(peer.Node, token)).PriorityMetadata, Environment.TickCount64);
        if (!support.Supported)
        {
            prioritySynchronized.TryRemove(peer, out _);
            return 0;
        }

        var remote = await JournalRequest<StorageJournalCursor[]>(peer, "priority-streams", null, token);
        if (remote.Length > 4096 || !remote.All(ValidCursor) ||
            remote.Select(stream => (stream.Author, stream.Epoch)).Distinct().Count() != remote.Length)
            throw new InvalidDataException("Недопустимые границы журнала приоритетов PNT Storage.");
        var local = core.UseFiles(files => files.PriorityStreams(peer.Area, peer.Node), token)
            .ToDictionary(stream => (stream.Author, stream.Epoch), stream => stream.Sequence);
        var synchronized = true;
        var received = 0;
        foreach (var stream in remote)
        {
            if (stream.Author == self || !admitted.Contains(new(stream.Author, peer.Area)) ||
                members.Resolve(stream.Author) is not { Removed: false } member) continue;
            var sequence = local.GetValueOrDefault((stream.Author, stream.Epoch));
            for (var batch = 0; batch < 8 && sequence < stream.Sequence; batch++)
            {
                var page = await JournalRequest<StoragePriorityPage>(peer, "priority-page", stream with { Sequence = sequence }, token);
                if (page.Records is not { Length: > 0 and <= StorageJournal.Page } || page.Certificate is not { } key)
                    throw new InvalidDataException("Недопустимая страница журнала приоритетов PNT Storage.");
                foreach (var record in page.Records)
                {
                    if (record?.Change?.Cursor is not { } cursor || record.Change.Area != peer.Area || cursor.Author != stream.Author ||
                        cursor.Epoch != stream.Epoch || cursor.Sequence != ++sequence || !record.Verify(member, key))
                        throw new InvalidDataException("Не удалось подтвердить подпись или порядок журнала приоритетов PNT Storage.");
                }
                received += core.UseFiles(files => files.ImportPriorities(peer.Area, peer.Node, stream.Author, page.Records, key), token);
            }
            synchronized &= sequence >= stream.Sequence;
        }
        if (synchronized) prioritySynchronized[peer] = Environment.TickCount64;
        else prioritySynchronized.TryRemove(peer, out _);
        return received;
    }
}
