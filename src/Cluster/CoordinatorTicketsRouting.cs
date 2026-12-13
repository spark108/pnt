using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Transport;

namespace Pnt.Cluster;

internal sealed record CoordinatorTicketIntent(Guid Request, string Cluster, Guid Authority, string Coordinator,
    string Administrator, Guid Ticket, long Expected, string? Note, long Expires);
internal sealed record SignedCoordinatorTicketIntent(CoordinatorTicketIntent Intent, byte[] Certificate, byte[] Signature);
internal sealed record CoordinatorTicketListQuery(Guid Request, string Cluster, Guid Authority, string Requester,
    string? After = null, Guid? Ticket = null);
internal sealed record CoordinatorTicketListPage(CoordinatorTicketListQuery Query, SignedCoordinatorTicket[] Records, string? Next);
internal sealed record SignedCoordinatorTicketListPage(CoordinatorTicketListPage Page, byte[] Certificate, byte[] Signature);

internal static partial class CoordinatorTickets
{
    internal const string LocalResolve = "local-coordinator-ticket-resolve";
    internal const string RemoteResolve = "coordinator-ticket-resolve";
    internal const string RemoteList = "coordinator-ticket-list";
    const string ResolveReply = "coordinator-ticket-result";
    const string ListReply = "coordinator-ticket-page";
    const string CursorKey = "coordinator:ticket-page-cursor";

    sealed record TicketCursor(Guid Authority, string After);

    // Service has checked the local identity and administrative token before calling this method.
    internal static async Task<Message> ResolveRequest(Store db, X509Certificate2 identity, CoordinatorMigration migration,
        RouteTransport routing, Message request, CancellationToken token)
    {
        if (!Guid.TryParse(request.Target, out var id) || id == Guid.Empty || request.Name is { Length: > 500 })
            throw new ArgumentException("Укажите ID тикета и примечание длиной не более 500 символов.");
        var snapshot = migration.Current ?? throw new IOException("Координатор PNT ещё не подтверждён.");
        var authority = snapshot.Configuration;
        var me = Certificate.Id(identity);
        var coordinator = authority.Members.Single(member => member.Node == authority.Coordinator);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(36));
        SignedCoordinatorTicket? current;
        if (coordinator.Node == me)
        {
            current = Read(db.Get(Key(id)));
        }
        else
        {
            var page = await GetPage(db, identity, snapshot, coordinator, routing, null, id, budget.Token);
            current = page.Records.SingleOrDefault();
            Accept(db, page.Records);
        }
        if (current is not { Ticket: { } ticket }) throw new IOException("Тикет координатора PNT не найден.");
        if (ticket.ClosedBy is not null) return Result(me, current);
        var intent = new CoordinatorTicketIntent(Guid.NewGuid(), authority.Cluster, authority.Revision, coordinator.Node,
            me, id, ticket.Version, request.Name, App.Now + 60_000);
        if (coordinator.Node == me) return Result(me, Resolve(db, identity, intent));

        var signed = new SignedCoordinatorTicketIntent(intent, identity.RawData, CoordinatorMigration.Sign(IntentBytes(intent), identity));
        using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
        var sent = await RouteTransport.SendTask(peer, new Message(RemoteResolve, Id: me, Target: coordinator.Node,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(budget.Token);
        var reply = await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromSeconds(8), budget.Token);
        if (reply.Type != ResolveReply || reply.Id != coordinator.Node || reply.Error is not null ||
            reply.StoreData?.Deserialize<SignedCoordinatorTicket>(App.Json) is not { Ticket: { } closed } record ||
            closed.Id != id || closed.ClosedBy != me || closed.Version != ticket.Version + 1 || closed.Note != intent.Note ||
            closed.Authority != intent.Authority || !CoordinatorState.TicketHistory(snapshot, out var history) || !Valid(db, history, record))
            throw new IOException(reply.Error ?? "Координатор не подтвердил закрытие тикета.");
        Accept(db, [record]);
        return Result(me, record);
    }

    internal static Message ReceiveRequest(Store db, X509Certificate2 identity, CoordinatorMigration migration, Message request)
    {
        var me = Certificate.Id(identity);
        try
        {
            if (migration.Current?.Configuration is not { } current || current.Coordinator != me || !migration.SystemWrites ||
                request.Target != me || request.StoreData?.Deserialize<SignedCoordinatorTicketIntent>(App.Json) is not { Intent: { } intent } signed ||
                intent.Request == Guid.Empty || intent.Ticket == Guid.Empty || intent.Expected is <= 0 or long.MaxValue ||
                intent.Cluster != current.Cluster || intent.Authority != current.Revision || intent.Coordinator != me ||
                intent.Administrator != request.Id || intent.Note is { Length: > 500 } || intent.Expires <= App.Now || intent.Expires > App.Now + 120_000 ||
                current.Members.FirstOrDefault(member => member.Node == intent.Administrator) is not { } administrator ||
                db.Resolve(administrator.Node)?.Cert != administrator.Fingerprint ||
                !CoordinatorMigration.Verify(IntentBytes(intent), administrator.Node, administrator.Fingerprint, signed.Certificate, signed.Signature))
                throw new UnauthorizedAccessException("Закрытие тикета не подтверждено администратором участника PNT.");
            return Result(me, Resolve(db, identity, intent), request.RequestId);
        }
        catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or
            UnauthorizedAccessException or JsonException or OverflowException)
        { return new Message(ResolveReply, Id: me, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    internal static Message ReceiveList(Store db, X509Certificate2 identity, CoordinatorMigration migration, Message request)
    {
        var me = Certificate.Id(identity);
        try
        {
            if (migration.Current?.Configuration is not { } current || current.Coordinator != me || !migration.SystemWrites ||
                request.Target != me || request.StoreData?.Deserialize<CoordinatorTicketListQuery>(App.Json) is not { } query ||
                query.Request == Guid.Empty || query.Cluster != current.Cluster || query.Authority != current.Revision ||
                query.Requester != request.Id || !ValidCursor(query.After) || query.Ticket == Guid.Empty ||
                query.Ticket is not null && query.After is not null ||
                current.Members.FirstOrDefault(member => member.Node == query.Requester) is not { } requester ||
                db.Resolve(requester.Node)?.Cert != requester.Fingerprint)
                throw new UnauthorizedAccessException("Список тикетов выдаётся участнику подтверждённого состава PNT.");
            var records = query.Ticket is { } ticket ? Read(db.Get(Key(ticket))) is { } record ? [record] : [] :
                db.ReadCoordinatorTicketPage(query.After);
            var next = records.Length == PageSize ? records[^1].Ticket.Id.ToString("N") : null;
            var page = new CoordinatorTicketListPage(query, records, next);
            var signed = new SignedCoordinatorTicketListPage(page, identity.RawData, CoordinatorMigration.Sign(PageBytes(page), identity));
            return new Message(ListReply, Id: me, RequestId: request.RequestId, StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
        }
        catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or
            UnauthorizedAccessException or JsonException)
        { return new Message(ListReply, Id: me, RequestId: request.RequestId, Error: error.GetBaseException().Message); }
    }

    internal static async Task Synchronize(Store db, X509Certificate2 identity, CoordinatorMigration migration,
        RouteTransport routing, CancellationToken token)
    {
        var snapshot = migration.Current;
        if (snapshot?.Configuration is not { } authority || authority.Coordinator == Certificate.Id(identity) ||
            db.Get("left") == "1" || db.Resolve(authority.Coordinator) is not { } node) return;
        var coordinator = authority.Members.Single(member => member.Node == authority.Coordinator);
        if (node.Cert != coordinator.Fingerprint) return;
        var cursor = JsonSerializer.Deserialize<TicketCursor>(db.Get(CursorKey) ?? "null", App.Json);
        string? after = cursor?.Authority == authority.Revision ? cursor.After : null;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            var page = await GetPage(db, identity, snapshot, coordinator, routing, after, null, budget.Token);
            Accept(db, page.Records);
            var next = page.Next is { } continuation ? new TicketCursor(authority.Revision, continuation) : null;
            if (cursor != next) db.WriteCoordinatorMetadata((_, write) => { write(CursorKey, next); return true; });
        }
        catch (Exception error) when (!token.IsCancellationRequested && error is IOException or ArgumentException or
            InvalidOperationException or AuthenticationException or OperationCanceledException or TimeoutException or JsonException)
        {
            // The next successful route continues from the last verified page. Regular gossip still brings recent tickets.
        }
    }

    static async Task<CoordinatorTicketListPage> GetPage(Store db, X509Certificate2 identity, SignedCoordinatorConfiguration snapshot,
        CoordinatorMember coordinator, RouteTransport routing, string? after, Guid? id, CancellationToken token)
    {
        var current = snapshot.Configuration;
        var self = Certificate.Id(identity);
        var query = new CoordinatorTicketListQuery(Guid.NewGuid(), current.Cluster, current.Revision, self, after, id);
        using var peer = await routing.Connect(coordinator.Node, cancellation: token);
        var sent = await RouteTransport.SendTask(peer, new Message(RemoteList, Id: self, Target: coordinator.Node,
            StoreData: JsonSerializer.SerializeToElement(query, App.Json))).WaitAsync(token);
        var reply = await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromSeconds(8), token);
        if (reply.Type != ListReply || reply.Id != coordinator.Node || reply.Error is not null ||
            reply.StoreData?.Deserialize<SignedCoordinatorTicketListPage>(App.Json) is not { Page: { } page } signed ||
            !ValidPage(page, query) || !CoordinatorMigration.Verify(PageBytes(page), coordinator.Node, coordinator.Fingerprint, signed.Certificate, signed.Signature))
            throw new IOException(reply.Error ?? "Координатор не подтвердил страницу тикетов PNT.");
        if (id is not null && (!CoordinatorState.TicketHistory(snapshot, out var history) ||
            page.Records.Any(row => !Valid(db, history, row, knownByCurrentCoordinator: true))))
            throw new IOException("Тикет подписан неизвестными полномочиями.");
        return page;
    }

    static bool ValidPage(CoordinatorTicketListPage page, CoordinatorTicketListQuery query)
    {
        if (page.Query != query || page.Records is not { Length: <= PageSize } records ||
            records.Any(row => row is not { Ticket.Id: { } id } || id == Guid.Empty)) return false;
        if (query.Ticket is { } ticket) return records.Length <= 1 && records.All(row => row.Ticket.Id == ticket) && page.Next is null;
        var ids = records.Select(row => row.Ticket.Id.ToString("N")).ToArray();
        return ids.SequenceEqual(ids.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)) &&
            (ids.Length == 0 || string.CompareOrdinal(ids[0], query.After) > 0) &&
            page.Next == (ids.Length == PageSize ? ids[^1] : null);
    }

    static Message Result(string node, SignedCoordinatorTicket ticket, string? request = null) =>
        new(ResolveReply, Id: node, RequestId: request, StoreData: JsonSerializer.SerializeToElement(ticket, App.Json));

    static byte[] IntentBytes(CoordinatorTicketIntent intent) => JsonSerializer.SerializeToUtf8Bytes(
        new { Purpose = "pnt-coordinator-ticket-resolve-v1", Intent = intent }, App.Json);

    static byte[] PageBytes(CoordinatorTicketListPage page) => JsonSerializer.SerializeToUtf8Bytes(
        new { Purpose = "pnt-coordinator-ticket-page-v1", Page = page }, App.Json);
}
