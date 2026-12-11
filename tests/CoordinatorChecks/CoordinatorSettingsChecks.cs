using System.Text.Json;

namespace Pnt;

internal static partial class CoordinatorChecks
{
    static async Task CheckCoordinatorSettings(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "settings-leader.pfx"));
        using var first = Certificate.Load(Path.Combine(directory, "settings-follower.pfx"));
        using var second = Certificate.Load(Path.Combine(directory, "settings-neighbor.pfx"));
        var follower = string.CompareOrdinal(Certificate.Id(first), Certificate.Id(second)) < 0 ? first : second;
        var neighbor = follower == first ? second : first;
        var leaderId = Certificate.Id(leader);
        var followerId = Certificate.Id(follower);
        using var primary = Create(Path.Combine(directory, "settings-leader.db"), leader, [leader, follower, neighbor]);
        using var replica = Create(Path.Combine(directory, "settings-follower.db"), follower, [leader, follower, neighbor]);
        var web = new WebConfig(Guid.NewGuid().ToString("N"), false, "", "", App.Now);
        primary.PutWeb(web);
        var rule = new Rule("0123456789ab", followerId, 9000, leaderId, "192.0.2.7", 80, App.Now);
        primary.Put(rule);
        var audit = CoordinatorState.Bootstrap(primary, leader, Release);
        CoordinatorState.Activate(primary);
        CoordinatorState.Import(replica, audit, leaderId);
        CoordinatorState.Activate(replica);
        var ready = CoordinatorState.Complete(primary, leader, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(replica, ready), "Shared settings fixture did not complete the cold transition");
        var migration = new CoordinatorMigration(primary, leader);
        migration.Start();
        CoordinatorSettingsRouting.Initialize(primary, leader, migration);
        var initial = migration.Current!;
        Require(initial.Configuration.SettingsHash is not null && CoordinatorState.Accept(replica, initial) &&
            replica.Web() == web && replica.Rules().Single() == rule, "Signed baseline did not replace divergent legacy settings atomically");

        var service = new Service(primary, leader, 0) { Migration = migration, Topology = new(primary, leader) };
        try
        {
            var ftp = new FtpConfig(Guid.NewGuid().ToString("N"), true, App.Now);
            var vpn = new VpnServer(followerId, "lab", App.Now);
            var intent = new CoordinatorSettingsIntent(Guid.NewGuid(), initial.Configuration.Revision, followerId, ready.Configuration.Cluster,
                leaderId, [CoordinatorClusterSettings.Change<FtpConfig>(CoordinatorClusterSettings.Ftp, "", null, ftp),
                    CoordinatorClusterSettings.Change<VpnServer>(CoordinatorClusterSettings.VpnServer, vpn.Id, null, vpn)]);
            Message Request(CoordinatorSettingsIntent body, CoordinatorSettingsIntent signed) => new(CoordinatorSettingsRouting.Request,
                Id: followerId, Target: leaderId, StoreData: JsonSerializer.SerializeToElement(new SignedCoordinatorSettingsIntent(body,
                    follower.RawData, CoordinatorMigration.Sign(CoordinatorSettingsRouting.Bytes(signed), follower)), App.Json));
            var forged = await ProbeThroughLoopback(service, follower, leader, Request(intent with { Request = Guid.NewGuid() }, intent));
            Require(forged.Error is not null && primary.Ftp() is null, "Altered settings intent passed TLS application authorization");
            var accepted = await ProbeThroughLoopback(service, follower, leader, Request(intent, intent));
            Require(accepted.Error is null && accepted.Coordinator?.Authority?.Settings?.Request == intent.Request &&
                CoordinatorState.Accept(replica, accepted.Coordinator!) && replica.Ftp() == ftp && replica.VpnServers().Single() == vpn,
                "The coordinator did not sign and atomically project the validated settings request");
            var duplicate = await ProbeThroughLoopback(service, follower, leader, Request(intent, intent));
            Require(duplicate.Error is null && duplicate.Coordinator?.Configuration.Revision == accepted.Coordinator?.Configuration.Revision,
                "Replayed setting changed the revision");
            var conflicting = intent with { Request = Guid.NewGuid(), Revision = accepted.Coordinator!.Configuration.Revision,
                Edits = [CoordinatorClusterSettings.Change<Rule>(CoordinatorClusterSettings.Forward, "1123456789ab", null,
                    rule with { Id = "1123456789ab", InPort = FtpGateway.Port })] };
            var denied = await ProbeThroughLoopback(service, follower, leader, Request(conflicting, conflicting));
            Require(denied.Error is not null && primary.Rules().Count == 1, "The coordinator signed a forwarding rule on an active FTPS port");

            await replica.MergeState(new Message("sync", followerId, Rules: [rule with { Version = rule.Version + 100, Removed = true }],
                VpnServers: [vpn with { Version = vpn.Version + 100, Removed = true }]));
            Require(!replica.Rules().Single().Removed && !replica.VpnServers().Single().Removed,
                "Unsigned gossip changed coordinated rules or the VPN catalogue");
            var scope = CoordinatorPartitionState.Observe(replica, follower, [followerId])!;
            var webInPart = web with { Enabled = true, Salt = new string('a', 64), Hash = new string('b', 64), Version = web.Version + 1 };
            var vpnInPart = vpn with { Name = "branch update", Version = vpn.Version + 1 };
            var earlier = CoordinatorPartitionSettings.Append(replica, follower, scope,
                new(Guid.NewGuid(), followerId, CoordinatorPartitionEdits.ScopeDigest(scope),
                    [CoordinatorClusterSettings.Change(CoordinatorClusterSettings.Web, "", web, webInPart),
                        CoordinatorClusterSettings.Change(CoordinatorClusterSettings.VpnServer, vpn.Id, vpn, vpnInPart)]));
            var enlarged = CoordinatorPartitionState.Observe(replica, follower, [followerId, Certificate.Id(neighbor)])!;
            CoordinatorPartitionSettings.RefreshScope(replica, follower);
            Require(CoordinatorPartitionSettings.Active(replica)?.Scopes.Length == 2 && replica.Web() == webInPart,
                "A newly verified view lost the temporary settings of the same partition");
            var newerWeb = webInPart with { Version = webInPart.Version + 1 };
            var journal = CoordinatorPartitionSettings.Append(replica, follower, enlarged,
                new(Guid.NewGuid(), followerId, CoordinatorPartitionEdits.ScopeDigest(enlarged),
                    [CoordinatorClusterSettings.Change(CoordinatorClusterSettings.Web, "", webInPart, newerWeb)]));
            Require(replica.Web() == newerWeb && primary.Web() == web && replica.VpnServers().Single() == vpnInPart,
                "Temporary settings did not stay within the verified component");
            var liveVpn = vpn with { Name = "connected update", Version = vpn.Version + 2 };
            var concurrent = CoordinatorState.ChangeSettings(primary, leader, new(Guid.NewGuid(), accepted.Coordinator.Configuration.Revision,
                leaderId, ready.Configuration.Cluster, leaderId, [CoordinatorClusterSettings.Change(CoordinatorClusterSettings.VpnServer, vpn.Id, vpn, liveVpn)]));
            migration.Refresh();
            CoordinatorPartitionState.Observe(replica, follower, [leaderId, followerId]);
            Require(replica.Web() == web && CoordinatorPartitionSettings.Active(replica) is null, "Temporary settings remained active after reconnection");
            Message Report(CoordinatorConfiguration state) => new(CoordinatorTopology.PartitionSettingsReport, Id: followerId, Target: leaderId,
                Name: state.Revision.ToString("N"), StoreData: JsonSerializer.SerializeToElement(CoordinatorTopology.SignPartitionSettingsReport(journal, state, follower), App.Json));
            var goodReport = CoordinatorTopology.SignPartitionSettingsReport(journal, concurrent.Configuration, follower);
            var truncated = await ProbeThroughLoopback(service, follower, leader, Report(concurrent.Configuration) with
            { StoreData = JsonSerializer.SerializeToElement(goodReport with { Journal = earlier }, App.Json) });
            Require(truncated.Error is not null && primary.Web() == web, "An earlier valid journal replaced the sealed settings report");
            var reconciled = await ProbeThroughLoopback(service, follower, leader, Report(concurrent.Configuration));
            var unified = migration.Current!;
            Require(reconciled.Error is null && primary.Web() == newerWeb && primary.VpnServers().Single() == liveVpn &&
                CoordinatorTickets.List(primary).Any(value => value.Evidence.Code == "configuration-conflict" && value.ClosedBy is null),
                "Rejoin did not apply a compatible change and keep the conflicting authoritative value");
            var repeated = await ProbeThroughLoopback(service, follower, leader, Report(unified.Configuration));
            Require(repeated.Error is null && migration.Current?.Configuration.Revision == unified.Configuration.Revision &&
                CoordinatorPartitionSettings.Remove(replica, journal), "Settings report replay was not acknowledged idempotently");

            var handed = migration.Transfer(unified.Configuration.Revision, followerId);
            Require(CoordinatorState.Accept(replica, handed) && replica.Ftp() == ftp && replica.VpnServers().Single() == liveVpn && replica.Web() == newerWeb,
                "Authority transfer discarded committed settings");
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(leaderId);
            MultiplexPool.CloseLocal(followerId);
        }
        Console.WriteLine("PASS: signed cluster settings baseline, TLS mutation, replay, port exclusion, raw gossip fencing and transfer");
    }
}
