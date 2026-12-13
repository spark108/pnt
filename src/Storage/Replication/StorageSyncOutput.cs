using System.Globalization;
using System.Text.Json;
using Pnt.Cli;

namespace Pnt.Storage;

internal static class StorageSyncOutput
{
    sealed record JournalStatus(string Node, Guid Area, StorageJournalCursor[] Streams);

    internal static void Print(JsonElement payload)
    {
        var peers = payload.Deserialize<JournalStatus[]>(App.Json) ?? [];
        if (peers.Length == 0)
        {
            Console.WriteLine("Нет допущенных участников синхронизации Storage.");
            return;
        }

        foreach (var area in peers.GroupBy(peer => peer.Area).OrderBy(area => area.Key))
        {
            var nodes = area.Select(peer => peer.Node).Distinct(StringComparer.Ordinal).Take(2).ToArray();
            var title = $"Область {area.Key}";
            if (nodes is [var node]) title += $" · узел {node}";
            Console.WriteLine(CliOutput.Clean(title));

            var rows = area.SelectMany(peer => peer.Streams.Select(cursor => (peer.Node, Cursor: cursor)))
                .GroupBy(value => value.Cursor)
                .OrderBy(group => group.Key.Author, StringComparer.Ordinal)
                .ThenBy(group => group.Key.Epoch)
                .ThenByDescending(group => group.Key.Sequence)
                .Select(group => new CliCell[]
                {
                    group.Key.Author,
                    group.Key.Epoch.ToString("D"),
                    group.Key.Sequence.ToString(CultureInfo.InvariantCulture),
                    group.Select(value => value.Node).Distinct(StringComparer.Ordinal).Count().ToString(CultureInfo.InvariantCulture)
                }).ToList();

            var empty = area.Where(peer => peer.Streams.Length == 0)
                .Select(peer => peer.Node).Distinct(StringComparer.Ordinal).Count();
            if (empty > 0) rows.Add(["—", "—", "—", empty.ToString(CultureInfo.InvariantCulture)]);
            CliOutput.Table(["Автор", "Эпоха", "Позиция", "Узлов"], rows);
        }
    }
}
