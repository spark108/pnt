using System.Security.Cryptography;
using System.Text.Json;

namespace Pnt.Storage;

internal sealed partial class StorageNetwork
{
    readonly SemaphoreSlim syncing = new(1);

    internal async Task RunSync(StorageControl core, CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
            do
            {
                if (!core.IsConfigured || core.AuditReadOnly) continue;
                try
                {
                    var nodes = core.UseFiles(files => files.SyncTargets().Select(peer => peer.Node).Distinct().ToArray(), token);
                    core.RefreshPool(await Discover(nodes, token));
                    await Sync(core, null, token);
                    using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
                    budget.CancelAfter(TimeSpan.FromSeconds(24));
                    await core.UseFilesAsync(files => files.Replicate(this, null, null, repair: false, budget.Token), budget.Token);
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
                catch (Exception error) when (error is not OperationCanceledException)
                { Console.Error.WriteLine("pnt: Storage: " + error.Message); }
            }
            while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal async Task RunVolumeDrains(StorageControl core, CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try
        {
            do
            {
                if (!core.IsConfigured || core.AuditReadOnly) continue;
                using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
                budget.CancelAfter(TimeSpan.FromSeconds(12));
                try
                {
                    await core.UseFilesAsync(async files =>
                    {
                        await files.ResumeVolumeDrains(this, budget.Token);
                        return true;
                    }, budget.Token);
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
                { Console.Error.WriteLine("pnt: Storage: " + error.Message); }
            }
            while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal async Task<StorageSyncStatus[]> Sync(StorageControl core, string? node, CancellationToken token)
    {
        await syncing.WaitAsync(token);
        try
        {
            var admitted = core.UseFiles(files => files.SyncTargets(), token).ToHashSet();
            var peers = admitted.Where(peer => node is null || peer.Node == node).ToArray();
            if (node is not null && peers.Length == 0) throw new IOException("Узел не допущен к синхронизации Storage.");
            using var parallel = new SemaphoreSlim(4);
            return await Task.WhenAll(peers.Select(Exchange));

            async Task<StorageSyncStatus> Exchange(StorageSyncTarget peer)
            {
                await parallel.WaitAsync(token);
                var received = 0;
                try
                {
                    var remote = await JournalRequest<StorageJournalCursor[]>(peer, "journal-streams", null, token);
                    if (remote.Length > 4096 || !remote.All(ValidCursor)) throw new InvalidDataException("Недопустимые границы журнала Storage.");
                    var local = core.UseFiles(files => files.Streams(peer.Area, peer.Node), token)
                        .ToDictionary(stream => (stream.Author, stream.Epoch), stream => stream.Sequence);
                    foreach (var stream in remote)
                    {
                        if (stream.Author == self || members.Resolve(stream.Author) is not { Removed: false } member ||
                            !admitted.Contains(new(stream.Author, peer.Area))) continue;
                        var sequence = local.GetValueOrDefault((stream.Author, stream.Epoch));
                        // A peer that is far behind catches up over multiple background cycles.
                        for (var batch = 0; batch < 8 && sequence < stream.Sequence; batch++)
                        {
                            var page = await JournalRequest<StorageJournalPage>(peer, "journal-page", stream with { Sequence = sequence }, token);
                            if (page.Records is not { Length: > 0 and <= StorageJournal.Page } || page.Keys is null ||
                                !page.Keys.TryGetValue(stream.Author, out var key))
                                throw new InvalidDataException("Недопустимая страница журнала Storage.");
                            foreach (var record in page.Records)
                            {
                                if (record?.Change?.Cursor is not { } cursor || record.Change.Area != peer.Area ||
                                    cursor.Author != stream.Author || cursor.Epoch != stream.Epoch ||
                                    cursor.Sequence != ++sequence || !StorageJournal.Verify(record, member, key))
                                    throw new InvalidDataException("Не удалось подтвердить подпись или порядок журнала Storage.");
                            }
                            received += core.UseFiles(files => files.Import(peer.Area, peer.Node, stream.Author, page.Records, key), token);
                        }
                    }
                    received += await SyncPriorities(core, peer, admitted, token);
                    return new(peer, received, null);
                }
                catch (Exception error) when (Unavailable(error, token) || error is (InvalidDataException or CryptographicException or
                    UnauthorizedAccessException or ArgumentException or OverflowException or Microsoft.Data.Sqlite.SqliteException))
                {
                    prioritySynchronized.TryRemove(peer, out _);
                    return new(peer, received, error.Message);
                }
                finally { parallel.Release(); }
            }
        }
        finally { syncing.Release(); }
    }

    static bool ValidCursor(StorageJournalCursor? cursor) => cursor is { Epoch: var id, Sequence: >= 0, Author.Length: 16 } &&
        id != Guid.Empty && cursor.Author.All(Uri.IsHexDigit);

    async Task<T> JournalRequest<T>(StorageSyncTarget peer, string type, StorageJournalCursor? cursor, CancellationToken token)
    {
        using var budget = Budget(token);
        using var connection = await routes.Connect(peer.Node, cancellation: budget.Token);
        var call = NewCall(peer.Node, type, peer.Area, Guid.Empty, []) with { Cursor = cursor };
        var reply = await Call(connection, call, "storage-" + type, budget.Token);
        return reply.Deserialize<T>(App.Json) ?? throw new InvalidDataException("Пустой ответ журнала Storage.");
    }
}
