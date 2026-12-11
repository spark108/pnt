using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static async Task CheckCoordinatorTickets(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "ticket-leader.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "ticket-successor.pfx"));
        using var administrator = Certificate.Load(Path.Combine(directory, "ticket-administrator.pfx"));
        var owner = Certificate.Id(leader);
        var nextOwner = Certificate.Id(successor);
        var admin = Certificate.Id(administrator);
        var peers = new[] { leader, successor, administrator };
        using var db = Create(Path.Combine(directory, "ticket-leader.db"), leader, peers, nextOwner, admin);
        using var inherited = Create(Path.Combine(directory, "ticket-successor.db"), successor, peers, nextOwner, admin);
        using var observer = Create(Path.Combine(directory, "ticket-observer.db"), administrator, peers, nextOwner, admin);
        var config = new TapConfig(Guid.NewGuid().ToString("N"), 1, true, TapControl.DefaultSubnet);
        var localPool = new TapPool(Guid.NewGuid().ToString("N"), owner, 1, new() { [owner] = 1, [admin] = 42 });
        var foreignPool = new TapPool(Guid.NewGuid().ToString("N"), nextOwner, 1, new() { [owner] = 1, [nextOwner] = 42 });
        db.MergeTap(new Message("sync", owner, Tap: config, TapAddresses: localPool));
        var audit = CoordinatorState.Bootstrap(db, leader, Release);
        CoordinatorState.Activate(db);
        foreach (var replica in new[] { inherited, observer })
        {
            CoordinatorState.Import(replica, audit, owner);
            CoordinatorState.Activate(replica);
        }

        var coldId = Guid.NewGuid();
        var cold = new ColdMigrationPlan(coldId, audit.Configuration.Revision, Release, 1, "audit-administrator",
            [new(new(nextOwner, "root@node-lab", "linux-x64-debian13"), Guid.NewGuid(), Phase: "failed")]);
        db.ChangeColdPlan("coordinator:cold-migration", _ => JsonSerializer.Serialize(cold, App.Json));
        CoordinatorTickets.Refresh(db, leader);
        var early = db.ReadCoordinatorTicketPage(null).Single();
        Require(early.Ticket.Evidence.Kind == CoordinatorTickets.Cold && early.Ticket.ClosedBy is null,
            "Cold migration did not produce an open administrator ticket");

        var ready = CoordinatorState.Complete(db, leader, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(inherited, ready) && CoordinatorState.Accept(observer, ready), "Could not complete ticket fixture audit");
        CoordinatorTickets.Accept(observer, [early]);
        Require(CoordinatorTickets.List(observer).Single().Id == early.Ticket.Id, "Audit ticket failed to replicate after cold completion");

        var update = new LocalCoordinatorRollout(Guid.NewGuid(), 1, ready.Configuration.Revision, Release, "linux-x64-debian13",
            new string('a', 64), Release, CoordinatorRolloutRuntime.AuditUpdate, true, true);
        db.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(update, App.Json));
        Require(CoordinatorTap.Observe(db, leader, nextOwner, config, foreignPool) is null && db.TapPool()?.Id == localPool.Id,
            "Background TAP reconciliation modified the pool during update audit");
        db.WriteCoordinatorRolloutNode("coordinator:local-rollout", "null");
        Require(CoordinatorTap.Observe(db, leader, nextOwner, config, foreignPool) is not null &&
            CoordinatorTickets.List(db).Single(ticket => ticket.Evidence.Kind == CoordinatorTickets.Tap) is
                { ClosedBy: not null, Evidence: { Previous: "37.0.0.42", Outcome: "37.0.0.2" } },
            "A signed TAP address correction was not archived with old and new addresses");

        var evidence = new CoordinatorTicketEvidence("partition-rank", Guid.NewGuid().ToString("N"), nextOwner,
            "order-conflict", "150", "200", "150");
        db.WriteCoordinatorMetadata((read, write) =>
        {
            CoordinatorTickets.RecordAll(read, write, db, leader, ready.Configuration, [(evidence, false), (evidence, false)]);
            return true;
        });
        var rank = db.ReadCoordinatorTicketPage(null).Single(row => row.Ticket.Evidence.Kind == "partition-rank");
        Require(rank.Ticket.Version == 1 && rank.Ticket.ClosedBy is null, "Replaying evidence duplicated or changed the ticket");
        CoordinatorTickets.Accept(observer, [rank with { Ticket = rank.Ticket with { Note = "forged" } }]);
        Require(CoordinatorTickets.List(observer).Length == 1, "An unsigned ticket modification was accepted");
        CoordinatorTickets.Accept(inherited, [early, rank]);

        var transferred = CoordinatorState.Transfer(db, leader, ready.Configuration.Revision, nextOwner);
        Require(CoordinatorState.Accept(inherited, transferred) && CoordinatorState.Accept(observer, transferred), "Could not transfer ticket authority");
        var migration = new CoordinatorMigration(inherited, successor);
        migration.Start();
        var service = new Service(inherited, successor, 0) { Migration = migration, Topology = new(inherited, successor) };
        try
        {
            Message Intent(CoordinatorTicket ticket, string note, long? expiry = null)
            {
                var intent = new CoordinatorTicketIntent(Guid.NewGuid(), transferred.Configuration.Cluster, transferred.Configuration.Revision,
                    nextOwner, admin, ticket.Id, ticket.Version, note, expiry ?? App.Now + 40_000);
                var proof = new SignedCoordinatorTicketIntent(intent, administrator.RawData, CoordinatorMigration.Sign(
                    JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-ticket-resolve-v1", Intent = intent }, App.Json), administrator));
                return new Message(CoordinatorTickets.RemoteResolve, Id: admin, Target: nextOwner, StoreData: JsonSerializer.SerializeToElement(proof, App.Json));
            }

            var invalid = await ProbeThroughLoopback(service, administrator, successor, Intent(early.Ticket, "ignore the blocked installation"));
            Require(invalid.Error is not null && CoordinatorTickets.List(inherited).Single(ticket => ticket.Id == early.Ticket.Id).ClosedBy is null,
                "The ticket API bypassed verified cold recovery");
            var expired = await ProbeThroughLoopback(service, administrator, successor, Intent(rank.Ticket, "expired", App.Now - 10_000));
            Require(expired.Error is not null, "An expired administrative decision closed the ticket");
            var request = Intent(rank.Ticket, "Оставить текущий порядок");
            var response = await ProbeThroughLoopback(service, administrator, successor, request);
            var repeat = await ProbeThroughLoopback(service, administrator, successor, request);
            var closed = response.StoreData?.Deserialize<SignedCoordinatorTicket>(App.Json);
            Require(closed?.Ticket is { ClosedBy: not null } decision && decision.ClosedBy == admin && decision.Version == 2 &&
                decision.Authority == transferred.Configuration.Revision && decision.Note == request.StoreData?.Deserialize<SignedCoordinatorTicketIntent>(App.Json)?.Intent.Note &&
                repeat.StoreData?.Deserialize<SignedCoordinatorTicket>(App.Json)?.Ticket == decision,
                "Ticket close did not survive coordinator handoff or return the same decision on retry");
            CoordinatorTickets.Accept(observer, [closed!]);
            CoordinatorTickets.Accept(observer, [rank]);
            Require(CoordinatorTickets.List(observer).Single(ticket => ticket.Id == rank.Ticket.Id).ClosedBy == admin,
                "The earlier authority reopened a resolved ticket");

            inherited.WriteCoordinatorMetadata((read, write) =>
            {
                CoordinatorTickets.RecordAll(read, write, inherited, successor, transferred.Configuration,
                    Enumerable.Range(0, CoordinatorTickets.PageSize).Select(index => (evidence with { Scope = $"page-{index}" }, false)));
                return true;
            });
            var query = new CoordinatorTicketListQuery(Guid.NewGuid(), transferred.Configuration.Cluster, transferred.Configuration.Revision, admin);
            Task<Message> Page(CoordinatorTicketListQuery requested) => ProbeThroughLoopback(service, administrator, successor,
                new Message(CoordinatorTickets.RemoteList, Id: admin, Target: nextOwner, StoreData: JsonSerializer.SerializeToElement(requested, App.Json)));
            var firstPage = (await Page(query)).StoreData?.Deserialize<SignedCoordinatorTicketListPage>(App.Json);
            var secondPage = (await Page(query with { After = firstPage?.Page.Next })).StoreData?.Deserialize<SignedCoordinatorTicketListPage>(App.Json);
            Require(firstPage?.Page is { Records.Length: CoordinatorTickets.PageSize, Next: not null } &&
                secondPage?.Page is { Records.Length: 2, Next: null } && CoordinatorTickets.List(inherited).Length == CoordinatorTickets.PageSize + 2,
                "Signed pagination lost tickets outside the gossip page");
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(nextOwner);
        }
        Console.WriteLine("PASS: durable audit and reconciliation tickets, signed delivery, authorization and idempotent closure after authority transfer");
    }
}
