using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static void CheckCoordinatorTap(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "tap-leader.pfx"));
        using var high = Certificate.Load(Path.Combine(directory, "tap-high.pfx"));
        using var low = Certificate.Load(Path.Combine(directory, "tap-low.pfx"));
        using var healthy = Certificate.Load(Path.Combine(directory, "tap-healthy.pfx"));
        var leaderId = Certificate.Id(leader);
        var highId = Certificate.Id(high);
        var lowId = Certificate.Id(low);
        var healthyId = Certificate.Id(healthy);
        X509Certificate2[] identities = [leader, high, low, healthy];
        using var coordinator = Create(Path.Combine(directory, "tap-leader.db"), leader, identities, highId, lowId);
        using var member = Create(Path.Combine(directory, "tap-high.db"), high, identities, highId, lowId);
        var config = new TapConfig(Guid.NewGuid().ToString("N"), 1, true, TapControl.DefaultSubnet);
        var localPool = new TapPool(new string('f', 32), leaderId, 7,
            new() { [leaderId] = 1, [lowId] = 42, [healthyId] = 99 });
        var remotePool = new TapPool(new string('a', 32), highId, 5,
            new() { [leaderId] = 1, [highId] = 42, [healthyId] = 99 });
        coordinator.MergeTap(new Message("sync", leaderId, Tap: config, TapAddresses: localPool));
        member.MergeTap(new Message("sync", highId, Tap: config, TapAddresses: remotePool));
        var audit = CoordinatorState.Bootstrap(coordinator, leader, Release);
        CoordinatorState.Activate(coordinator);
        CoordinatorState.Import(member, audit, leaderId);
        CoordinatorState.Activate(member);
        var ready = CoordinatorState.Complete(coordinator, leader, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(member, ready), "Follower could not establish the TAP authority");
        coordinator.MergeTap(new Message("sync", highId, Tap: config, TapAddresses: remotePool));
        Require(coordinator.TapPool()?.Id == localPool.Id && !coordinator.TapPool()!.Octets.ContainsKey(highId) &&
            CoordinatorTap.Observe(coordinator, leader, lowId, config, remotePool) is null,
            "A raw snapshot displaced a coordinated pool or was accepted from a non-allocator");

        var signed = CoordinatorTap.Observe(coordinator, leader, highId, config, remotePool)!;
        var signedPool = signed.Map.Pool!;
        var addresses = signedPool.Octets;
        Require(addresses[highId] == 42 && addresses[lowId] == 2 && addresses[leaderId] == 1 && addresses[healthyId] == 99 &&
            signed.Map.Changes is [{ Node: var loser, Previous: 42, Current: 2 }] && loser == lowId &&
            signedPool.Id != localPool.Id, "A TAP collision changed healthy allocations or failed priority resolution");
        Require(CoordinatorTap.Observe(coordinator, leader, highId, config, remotePool) is null &&
            CoordinatorTap.Published(coordinator)?.Map.Generation == signed.Map.Generation,
            "An identical legacy snapshot kept replacing the coordinated pool");
        var modified = new Dictionary<string, int>(addresses) { [healthyId] = 100 };
        var forged = signed with { Map = signed.Map with { Pool = signedPool with { Octets = modified } } };
        Require(!CoordinatorTap.Accept(member, forged) && CoordinatorTap.Accept(member, signed) &&
            !CoordinatorTap.Accept(member, signed) && member.TapPool()?.Octets[lowId] == 2,
            "Follower accepted an altered state/replay or did not apply the signed pool atomically");

        var transferred = CoordinatorState.Transfer(coordinator, leader, ready.Configuration.Revision, highId);
        Require(CoordinatorTap.Published(coordinator) is null &&
            CoordinatorTap.Published(coordinator, ready.Configuration)?.Map.Authority == ready.Configuration.Revision &&
            CoordinatorState.Accept(member, transferred) && CoordinatorTap.Published(member) is null &&
            !CoordinatorTap.Accept(member, signed), "Previous TAP signer retained authority after role transfer");
        var replacement = CoordinatorTap.Observe(member, high)!;
        Require(replacement.Map.Authority == transferred.Configuration.Revision && replacement.Map.Pool!.Id == signedPool.Id &&
            CoordinatorTap.Accept(coordinator, replacement), "Transfer could not sign the unchanged pool without disturbing healthy nodes");
        CheckTapCommands(coordinator, member, leader, high, transferred.Configuration, config, signedPool);
        CheckTapDisabledWithoutPool(directory, identities, leader, high, highId, lowId, audit, ready);

        CoordinatorMember[] roster = Enumerable.Range(1, 255)
            .Select(number => new CoordinatorMember(number.ToString("x16"), new string('A', 64), number, null)).ToArray();
        var occupied = new TapPool(Guid.NewGuid().ToString("N"), roster[0].Node, 1,
            Enumerable.Range(1, 254).ToDictionary(number => roster[number - 1].Node, number => number));
        var contested = new TapPool(Guid.NewGuid().ToString("N"), roster[^1].Node, 1, new() { [roster[^1].Node] = 1 });
        var exhausted = CoordinatorTap.Reconcile(occupied, contested, roster, roster.Select(m => m.Node).ToHashSet());
        Require(exhausted.Pool.Octets[roster[^1].Node] == 1 && !exhausted.Pool.Octets.ContainsKey(roster[0].Node) &&
            exhausted.Unassigned.SequenceEqual([roster[0].Node]) &&
            exhausted.Changes is [{ Previous: 1, Current: null }] && exhausted.Pool.Octets.Count == 254,
            "Exhausted TAP pool did not preserve the senior address and report the unassigned member");
        Console.WriteLine("PASS: coordinated TAP collision precedence, stable addresses, capacity, replay and authority transfer");
    }

    static void CheckTapCommands(Store follower, Store authorityDb, X509Certificate2 requester, X509Certificate2 identity,
        CoordinatorConfiguration authority, TapConfig original, TapPool originalPool)
    {
        var requesterId = Certificate.Id(requester);
        var leaderId = Certificate.Id(identity);
        var raw = original with { Id = Guid.NewGuid().ToString("N"), Version = long.MaxValue - 2, Enabled = false };
        follower.MergeTap(new Message("sync", leaderId, Tap: raw));
        Require(follower.TapConfig() == original, "Raw version numbers overrode a coordinated TAP configuration");
        Reject<UnauthorizedAccessException>(() => follower.ChangeTapConfig(requesterId, false, null),
            "Legacy TAP mutation bypassed the coordinator");
        Reject<UnauthorizedAccessException>(() => CoordinatorTap.Configure(follower, requester, authority.Revision, original.Id, false, null),
            "A follower signed a disabled TAP state");
        Require(TapControl.MapInfo(follower) is { Enabled: true, Authoritative: true } view &&
            view.Addresses.Single(node => node.Node == requesterId) is { Address: not null, Applied: false },
            "The JSON API did not distinguish an intended address from a confirmed adapter");

        var intent = new CoordinatorTapIntent(Guid.NewGuid(), requesterId, authority.Cluster, authority.Revision, leaderId,
            original.Id, new(false, null), App.Now + 25_000);
        Message Send(CoordinatorTapIntent value, X509Certificate2 signer)
        {
            var envelope = new SignedCoordinatorTapIntent(value, signer.RawData,
                CoordinatorMigration.Sign(CoordinatorTapRequest.IntentBytes(value), signer));
            var request = new Message(CoordinatorTapRequest.Remote, requesterId, Target: leaderId,
                StoreData: JsonSerializer.SerializeToElement(envelope, App.Json));
            return CoordinatorTapRequest.Receive(authorityDb, identity, request);
        }
        Require(Send(intent with { Expires = App.Now - 1 }, requester).Error is not null && Send(intent, identity).Error is not null,
            "Unsigned or expired forwarding changed TAP");
        var reply = Send(intent, requester);
        var disabled = reply.StoreData?.Deserialize<SignedCoordinatorTapReceipt>(App.Json)?.State;
        Require(reply.Error is null && disabled is not null && !disabled.Map.Config.Enabled &&
            disabled.Map.Pool?.Id == originalPool.Id && CoordinatorTap.Accept(follower, disabled) &&
            TapControl.MapInfo(follower) is { Enabled: false, Authoritative: true } off &&
            off.Addresses.All(node => node.Address is null && node.Octet is > 0 && !node.Applied),
            "The signed disabled state interrupted the reserved address map or still advertised active addresses");
        Require(Send(intent, requester).Error is not null && follower.TapConfig() == disabled!.Map.Config,
            "A replayed request could operate against a changed config.");
        var enabled = CoordinatorTap.Configure(authorityDb, identity, authority.Revision, disabled!.Map.Config.Id, true, "10.234.42.0/24");
        Require(CoordinatorTap.Accept(follower, enabled) && !CoordinatorTap.Accept(follower, disabled) &&
            TapControl.MapInfo(follower).Addresses.Single(node => node.Node == requesterId).Address == "10.234.42.1" &&
            enabled.Map.Pool?.Id == originalPool.Id,
            "The signed subnet change did not retain allocations or reject old disabled configuration");
    }

    static void CheckTapDisabledWithoutPool(string directory, X509Certificate2[] identities, X509Certificate2 leader,
        X509Certificate2 follower, string parentId, string childId, SignedCoordinatorConfiguration audit, SignedCoordinatorConfiguration ready)
    {
        var leaderId = Certificate.Id(leader);
        using var unconfigured = Create(Path.Combine(directory, "tap-empty-leader.db"), leader, identities, parentId, childId);
        using var receiver = Create(Path.Combine(directory, "tap-empty-peer.db"), follower, identities, parentId, childId);
        foreach (var node in new[] { unconfigured, receiver })
        {
            CoordinatorState.Import(node, audit, leaderId);
            CoordinatorState.Activate(node);
            Require(CoordinatorState.Accept(node, ready), "Missing initial authority while testing an absent TAP pool");
        }
        var empty = CoordinatorTap.Configure(unconfigured, leader, ready.Configuration.Revision, null, false, null);
        Require(empty.Map is { Config.Enabled: false, Pool: null } && CoordinatorTap.Accept(receiver, empty) &&
            CoordinatorTap.Published(receiver)?.Map.Config == empty.Map.Config && receiver.TapPool() is null &&
            TapControl.MapInfo(receiver) is { Enabled: false, Authoritative: true },
            "Initial TAP disable created a pool or became invalid without one");
    }
}
