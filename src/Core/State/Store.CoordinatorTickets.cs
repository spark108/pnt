using System.Text.Json;
using Pnt.Cluster;

namespace Pnt.Core;

sealed partial class Store
{
    internal SignedCoordinatorTicket[] ReadCoordinatorTicketPage(string? after)
    {
        if (!CoordinatorTickets.ValidCursor(after)) throw new ArgumentException("Некорректная позиция списка тикетов.");
        if (remote is not null) return remote.Call<SignedCoordinatorTicket[]>(nameof(ReadCoordinatorTicketPage), after);
        return TicketRows("ORDER BY k LIMIT $limit", after);
    }

    internal SignedCoordinatorTicket[] ReadRecentCoordinatorTickets() =>
        TicketRows("ORDER BY json_extract(v, '$.ticket.updated') DESC, k LIMIT $limit");

    internal SignedCoordinatorTicket[] ReadOpenCoordinatorTickets() =>
        TicketRows("AND json_extract(v, '$.ticket.closedBy') IS NULL ORDER BY k");

    SignedCoordinatorTicket[] TicketRows(string tail, string? after = null)
    {
        using var connection = OpenRead();
        using var query = connection.CreateCommand();
        query.CommandText = "SELECT v FROM meta WHERE k > $after AND k < $end " + tail;
        query.Parameters.AddWithValue("$after", CoordinatorTickets.Prefix + after);
        query.Parameters.AddWithValue("$end", "coordinator:ticket;");
        if (tail.Contains("$limit", StringComparison.Ordinal)) query.Parameters.AddWithValue("$limit", CoordinatorTickets.PageSize);
        using var reader = query.ExecuteReader();
        var rows = new List<SignedCoordinatorTicket>();
        while (reader.Read())
            if (JsonSerializer.Deserialize<SignedCoordinatorTicket>(reader.GetString(0), App.Json) is { } ticket) rows.Add(ticket);
        return [.. rows];
    }
}
