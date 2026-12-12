using System.Security.Cryptography;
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
        await CheckPartitionBaselineTicket(directory);
    }

    static async Task CheckPartitionBaselineTicket(string directory)
    {
        using var coordinator = Certificate.Load(Path.Combine(directory, "rejoin-ticket-coordinator.pfx"));
        using var observer = Certificate.Load(Path.Combine(directory, "rejoin-ticket-observer.pfx"));
        var leader = Certificate.Id(coordinator);
        var sender = Certificate.Id(observer);
        var peers = new[] { coordinator, observer };
        using var current = Create(Path.Combine(directory, "rejoin-ticket-current.db"), coordinator, peers);
        using var alternative = Create(Path.Combine(directory, "rejoin-ticket-alternative.db"), coordinator, peers);
        using var knownObserver = Create(Path.Combine(directory, "rejoin-ticket-known.db"), observer, peers);
        using var unknownObserver = Create(Path.Combine(directory, "rejoin-ticket-unknown.db"), observer, peers);
        var initial = CoordinatorState.Bootstrap(current, coordinator, Release);
        CoordinatorState.Activate(current);
        foreach (var replica in new[] { alternative, knownObserver, unknownObserver })
        {
            CoordinatorState.Import(replica, initial, leader);
            CoordinatorState.Activate(replica);
        }
        var known = CoordinatorState.Complete(current, coordinator, initial.Configuration.Revision);
        var unknown = CoordinatorState.Complete(alternative, coordinator, initial.Configuration.Revision);
        Require(CoordinatorState.Accept(knownObserver, known) && CoordinatorState.Accept(unknownObserver, unknown),
            "Rejoin fixture could not initialize its signed forks");
        var knownProof = CoordinatorPartitionState.Observe(knownObserver, observer, [sender])!;
        var unknownProof = CoordinatorPartitionState.Observe(unknownObserver, observer, [sender])!;
        Require(CoordinatorPartitionState.Verify(current, knownProof) && CoordinatorPartitionState.Verify(alternative, unknownProof) &&
            !CoordinatorPartitionState.Verify(current, unknownProof) && known.Configuration.Cluster == unknown.Configuration.Cluster,
            "Rejoin fixture did not distinguish a valid unknown baseline from the known authority chain");

        var migration = new CoordinatorMigration(current, coordinator);
        migration.Start();
        var service = new Service(current, coordinator, 0) { Migration = migration, Topology = new(current, coordinator) };
        try
        {
            Task<Message> Report(CoordinatorPartitionProof proof) => ProbeThroughLoopback(service, observer, coordinator,
                new Message(CoordinatorTopology.PartitionReport, Id: sender, Target: leader, Name: known.Configuration.Revision.ToString("N"),
                    StoreData: JsonSerializer.SerializeToElement(proof, App.Json)));

            var forgedSignature = (byte[])unknownProof.Signature.Clone();
            forgedSignature[0] ^= 1;
            var forged = await Report(unknownProof with { Signature = forgedSignature });
            Require(forged.Error is not null && CoordinatorTickets.List(current).Length == 0,
                "An invalid partition signature opened a rejoin ticket");

            var refused = await Report(unknownProof);
            var ticket = CoordinatorTickets.List(current).SingleOrDefault();
            Require(refused.Error is not null && refused.StoreData is null && ticket is
                { ClosedBy: null, Version: 1, Evidence: { Kind: "partition-rejoin", Code: "unconfirmed-baseline" } evidence } &&
                evidence.Subject == sender && evidence.Proposed == unknown.Configuration.Revision.ToString("N"),
                "A signed snapshot with an unconfirmed baseline did not produce one open reconciliation ticket");

            var repeat = await Report(unknownProof);
            Require(repeat.Error is not null && CoordinatorTickets.List(current).SingleOrDefault() == ticket,
                "Reporting the same unconfirmed baseline changed the ticket or opened another one");

            var accepted = await Report(knownProof);
            var expected = new CoordinatorPartitionReceipt(knownProof.Observation.Id, known.Configuration.Revision, sender, leader,
                Convert.ToHexStringLower(SHA256.HashData(knownProof.Signature)));
            var payload = JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-receipt-v1", Receipt = expected }, App.Json);
            Require(accepted.Error is null && accepted.StoreData?.Deserialize<SignedCoordinatorPartitionReceipt>(App.Json) is { } receipt &&
                receipt.Receipt == expected && CoordinatorMigration.Verify(payload, leader, Certificate.Fingerprint(coordinator),
                    receipt.Certificate, receipt.Signature) && CoordinatorTickets.List(current).SingleOrDefault() == ticket,
                "A snapshot with known authority lost its signed receipt or affected an unrelated ticket");
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(leader);
        }
        Console.WriteLine("PASS: a valid unconfirmed partition baseline opens one durable ticket over TLS while known and forged snapshots stay distinct");
    }
}
