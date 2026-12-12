using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;
static class NodeChecks
{
    static void Assert(bool condition,string message){if(!condition)throw new Exception(message);}
    public static async Task Main()
    {
        var folder=Path.Combine(Path.GetTempPath(),"pnt-node-check-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(folder);
        Environment.SetEnvironmentVariable("PNT_DATA_DIR",folder);Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL","0");
        using var cert=Certificate.Load(Path.Combine(folder,"node.pfx"));
        var id=Certificate.Id(cert);using var target=new Store(Path.Combine(folder,"target.db"));using var requester=new Store(Path.Combine(folder,"requester.db"));
        var member=new Node(id,"target","127.0.0.1",Certificate.Fingerprint(cert),App.Now+60000);
        target.Set("self",id);target.Set("cluster","test");target.Put(member);requester.Put(member);
        var scheduled=0;
        async Task Reboot(CoordinatorNodeOperation operation)
        {
            await NodeManagement.ApplyOperation(target, operation, (key, force) =>
            {
                Assert(key==operation.RequestId.ToString("N")&&force==operation.Payload?.GetBoolean(),"Scheduler arguments differ");
                scheduled++;
                return Task.CompletedTask;
            });
        }
        var request = new CoordinatorNodeOperation(id, NodeManagement.RebootOperation, JsonSerializer.SerializeToElement(false, App.Json))
            { RequestId = Guid.NewGuid(), Actor = id };
        await Reboot(request);
        Assert(scheduled==1,"Prepared reboot did not reach the scheduler");
        await Reboot(request with { RequestId = Guid.NewGuid(), Payload = JsonSerializer.SerializeToElement(true, App.Json) });
        Assert(scheduled==2,"Forced reboot was not forwarded");
        foreach (var invalid in new[] { request with { Target = "other" }, request with { RequestId = Guid.Empty },
            request with { Payload = JsonSerializer.SerializeToElement("reboot", App.Json) } })
        {
            try { await Reboot(invalid); throw new Exception("Invalid reboot reached scheduler"); }
            catch (Exception error) when (error is UnauthorizedAccessException or ArgumentException) { }
        }
        Assert(scheduled==2,"Invalid reboot changed scheduler state");
        Assert(!target.Self()!.Removed&&target.Get("left") is null,"Reboot changed cluster membership");
        foreach(var force in new[]{false,true})
        {
            foreach(var input in new[]{"","wrong\n","\n"})
                Assert(!NodeManagement.ConfirmReboot(member,force,new StringReader(input),new StringWriter()),"Missing/wrong confirmation accepted");
            using var prompt=new StringWriter();
            Assert(NodeManagement.ConfirmReboot(member,force,new StringReader(id.ToUpperInvariant()+"\n"),prompt),"Valid ID confirmation rejected");
            Assert(!force||prompt.ToString().Contains("Принудительная"),"Forced reboot prompt omitted force");
            var linux=HostReboot.Plan(false,force,request.RequestId.ToString("N"));
            Assert(!linux.UseShellExecute&&linux.FileName=="/usr/bin/systemd-run"&&linux.ArgumentList.Contains("--on-active=5s")&&linux.ArgumentList.Contains("/usr/bin/systemctl")&&linux.ArgumentList.Contains("reboot")&&linux.ArgumentList.Contains("--force")==force,"Unsafe Linux reboot plan");
            var windows=HostReboot.Plan(true,force,request.RequestId.ToString("N"));
            var command=windows.ArgumentList.Last();
            Assert(windows.CreateNoWindow&&!windows.UseShellExecute&&windows.ArgumentList.Contains("Hidden")&&command.Contains("Start-Sleep -Seconds 5")&&command.Contains("/r /t 0")&&command.Contains(" /f")==force,"Unsafe Windows reboot plan");
        }
        try{HostReboot.Plan(false,true,"bad;reboot");throw new Exception("Invalid scheduler ID accepted");}catch(ArgumentException){}
        var service=new Service(target,cert);var dispatch=typeof(Service).GetMethod("Dispatch",BindingFlags.NonPublic|BindingFlags.Instance)!;
        async Task<Message> Send(string type)
        {
            using var stream=new MemoryStream();
            await (Task)dispatch.Invoke(service,[stream,new Message(type,"requester",Target:id,RequestId:Guid.NewGuid().ToString("N"),
                Deadline:App.Now+20_000),true])!;
            stream.Position=0;return (await Peer.Read(stream))!;
        }
        foreach (var type in new[] { "node-reboot", "node-leave" })
            Assert((await Send(type)).Type=="error"&&!target.Self()!.Removed&&target.Get("left") is null,"Direct routed node mutation bypassed the coordinator");
        var departed = NodeManagement.Leave(target);
        Assert(departed.Removed && departed.Version > member.Version && target.Get("left")=="1" && !requester.Nodes().Single().Removed,
            "Legacy local-node departure did not stay local or handle clock skew");
        Console.WriteLine("PASS: reboot confirmation, input validation, OS scheduling plans, rejection of direct remote node mutations and legacy local departure.");
        await CheckPlacement(folder, requester);
        CheckPriorityPlacement(folder, cert);
        await CheckNodeVersionLookup(folder);
    }

    static async Task CheckPlacement(string folder, Store replica)
    {
        using var store = new Store(Path.Combine(folder, "placement.db"));
        var first = new Node(new string('1', 16), "docker", "192.0.2.1", "test", App.Now);
        var nested = first with { Id = new string('2', 16), Name = "nested" };
        var second = first with { Id = new string('3', 16), Name = "fastpanel2" };
        var host = first with { Id = new string('4', 16), Name = "godish" };
        var independent = first with { Id = new string('5', 16), Name = "independent" };
        Node[] members = [first, nested, second, host, independent];
        foreach (var node in members) store.Put(node);
        store.Set("self", host.Id);
        store.Set("cluster", "test");
        Assert(store.ChangeNodePlacement(first.Id, host.Id) && store.ChangeNodePlacement(second.Id, host.Id) &&
            store.ChangeNodePlacement(nested.Id, first.Id), "Could not save placements");
        Assert(!store.ChangeNodePlacement(first.Id, host.Id), "Retry rewrote an existing placement");
        foreach (var parent in new[] { host.Id, nested.Id })
        {
            try { store.ChangeNodePlacement(host.Id, parent); throw new Exception("Placement cycle accepted"); }
            catch (ArgumentException) { }
        }

        string[] ids = [host.Id, "├ " + first.Id, "│ └ " + nested.Id, "└ " + second.Id, independent.Id];
        foreach (var tap in new[] { false, true })
        {
            var rows = App.NodeRows(store, null, tap);
            Assert(rows.Select(row => row[0].Value).SequenceEqual(ids) && rows.All(row => row.Length == (tap ? 6 : 5)),
                "Node list lost placement order, symbols or columns");
            var withPriority = App.NodeRows(store, null, tap, showPriority: true);
            Assert(withPriority.All(row => row[0].Value == "—") && withPriority.Select(row => row[1].Value).SequenceEqual(ids),
                "A cluster without a coordinator must show missing priorities and preserve the existing order");
        }

        var saved = store.NodePlacements();
        await replica.MergeState(new Message("sync", Nodes: members, NodePlacements: saved));
        Assert(replica.NodePlacements().Length == 3, "Placement links did not replicate");
        try { store.ChangeNodePlacement(first.Id, null, second.Id); throw new Exception("Wrong host cleared the placement"); }
        catch (ArgumentException) { }
        Assert(store.ChangeNodePlacement(first.Id, null, host.Id), "Could not detach child from host");
        await replica.MergeState(new Message("sync", NodePlacements: store.NodePlacements()));
        await replica.MergeState(new Message("sync", NodePlacements: saved));
        Assert(replica.NodePlacements().Single(link => link.Child == first.Id).Parent is null, "Stale replica restored a detached child");

        var clock = App.Now;
        NodePlacement[] concurrent = [new(first.Id, host.Id, clock), new(host.Id, first.Id, clock + 1)];
        var left = NodePlacement.Parents(members, concurrent);
        var right = NodePlacement.Parents(members, concurrent.Reverse());
        Assert(left.SequenceEqual(right) && left.Count == 1 && left[host.Id] == first.Id,
            "Concurrent placement cycle produced inconsistent trees");
        Console.WriteLine("PASS: placement changes, cycles, detachment replication and intact node tables with nested branches.");
    }

    static void CheckPriorityPlacement(string folder, X509Certificate2 identity)
    {
        using var store = new Store(Path.Combine(folder, "priority-placement.db"));
        var coordinator = new Node(Certificate.Id(identity), "coordinator", "192.0.2.1", Certificate.Fingerprint(identity), App.Now,
            SoftwareVersion: "1.1.0");
        var first = Member('1', "first child");
        var nested = Member('2', "grandchild");
        var second = Member('3', "second child");
        var host = Member('4', "host");
        var independent = Member('5', "independent");
        foreach (var node in new[] { independent, first, nested, second, host, coordinator }) store.Put(node);
        store.Set("cluster", new string('a', 32));
        store.Set("self", coordinator.Id);
        Assert(store.ChangeNodePlacement(first.Id, host.Id) && store.ChangeNodePlacement(second.Id, host.Id) &&
            store.ChangeNodePlacement(nested.Id, first.Id), "Could not save prioritized node placements");

        var audit = CoordinatorState.Bootstrap(store, identity, new string('a', 40));
        Assert(CoordinatorState.Activate(store), "Could not activate the test coordinator");
        var ready = CoordinatorState.Complete(store, identity, audit.Configuration.Revision);
        var reordered = CoordinatorState.Place(store, identity, ready.Configuration.Revision, second.Id, host.Id, first.Id);
        var final = CoordinatorState.Place(store, identity, reordered.Configuration.Revision, independent.Id, second.Id, first.Id);
        var priorities = final.Configuration.Members.ToDictionary(member => member.Node, member => member.Priority);
        Assert(priorities[independent.Id] > priorities[first.Id], "The independent node must outrank at least one child in this fixture");

        string[] ids = [coordinator.Id, host.Id, "├ " + second.Id, "└ " + first.Id, "  └ " + nested.Id, independent.Id];
        int[] values = [priorities[coordinator.Id], priorities[host.Id], priorities[second.Id], priorities[first.Id],
            priorities[nested.Id], priorities[independent.Id]];
        foreach (var tap in new[] { false, true })
        {
            var rows = App.NodeRows(store, null, tap);
            Assert(rows.Select(row => row[0].Value).SequenceEqual(ids), "Node-list priority ordering depends on displaying the priority column");
            var detailed = App.NodeRows(store, null, tap, showVersion: true, showPriority: true);
            var columns = App.ListNodeColumns(tap, showVersion: true, showPriority: true);
            Assert(columns[0] == "Приоритет" && columns[1] == "ID" && columns[^1] == "Версия" &&
                detailed.All(row => row.Length == columns.Length) && detailed[0][^1].Value == "1.1.0" &&
                detailed.Select(row => row[1].Value).SequenceEqual(ids) && detailed.Select(row => row[0].Value).SequenceEqual(values.Select(value => value.ToString())),
                "Priority must precede the indented ID in both views while preserving priority order and the version column");
        }
        Console.WriteLine("PASS: signed priorities, sorted root nodes and siblings, intact nested branches and optional leading priority columns.");

        static Node Member(char symbol, string name) => new(new string(symbol, 16), name, "192.0.2.2", new string(symbol, 64), App.Now);
    }

    static async Task CheckNodeVersionLookup(string folder)
    {
        using var coordinatorIdentity = Certificate.Load(Path.Combine(folder, "version-coordinator.pfx"));
        using var followerIdentity = Certificate.Load(Path.Combine(folder, "version-follower.pfx"));
        using var targetIdentity = Certificate.Load(Path.Combine(folder, "version-target.pfx"));
        using var cachedIdentity = Certificate.Load(Path.Combine(folder, "version-cached.pfx"));
        Node MakeNode(X509Certificate2 identity, string name, string ip, string? version = null) =>
            new(Certificate.Id(identity), name, ip, Certificate.Fingerprint(identity), App.Now, SoftwareVersion: version);
        var coordinator = MakeNode(coordinatorIdentity, "coordinator", "127.0.0.2", "1.1.1");
        var follower = MakeNode(followerIdentity, "follower", "127.0.0.1", "1.1.1");
        var target = MakeNode(targetIdentity, "target", "127.0.0.3");
        var cached = MakeNode(cachedIdentity, "cached", "127.0.0.4");
        using var coordinatorStore = Create(coordinator);
        using var followerStore = Create(follower);
        using var targetStore = Create(target);
        coordinatorStore.Put(cached with { Version = cached.Version + 1, SoftwareVersion = "1.0.0" });
        var audit = CoordinatorState.Bootstrap(coordinatorStore, coordinatorIdentity, new string('a', 40));
        CoordinatorState.Activate(coordinatorStore);
        foreach (var store in new[] { followerStore, targetStore })
        {
            CoordinatorState.Import(store, audit, coordinator.Id);
            CoordinatorState.Activate(store);
        }
        var ready = CoordinatorState.Complete(coordinatorStore, coordinatorIdentity, audit.Configuration.Revision);
        foreach (var store in new[] { followerStore, targetStore })
            Assert(CoordinatorState.Accept(store, ready), "The fixture did not accept the coordinator's state");
        followerStore.Put(followerStore.Resolve(coordinator.Id)! with { Version = App.Now + 1000, SoftwareVersion = null });
        SeedRoute(followerStore, follower, coordinator);
        SeedRoute(coordinatorStore, coordinator, target, follower.Id);

        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        using var followerSocket = new TcpListener(IPAddress.Parse(follower.Ip), 0);
        followerSocket.Start();
        var port = ((IPEndPoint)followerSocket.LocalEndpoint).Port;
        using var coordinatorSocket = new TcpListener(IPAddress.Parse(coordinator.Ip), port);
        using var targetSocket = new TcpListener(IPAddress.Parse(target.Ip), port);
        coordinatorSocket.Start();
        targetSocket.Start();
        var followerService = Setup(followerStore, followerIdentity);
        var coordinatorService = Setup(coordinatorStore, coordinatorIdentity);
        var targetService = Setup(targetStore, targetIdentity);
        var accepting = new[] { Accept(followerSocket, followerService), Accept(coordinatorSocket, coordinatorService), Accept(targetSocket, targetService) };
        try
        {
            using var peer = await Peer.ConnectRaw(follower.Ip, follower.Cert, followerIdentity, budget.Token, port);
            await Peer.Send(peer.Stream, new Message(NodeVersionLookup.LocalRequest), budget.Token);
            var reply = await Peer.Read(peer.Stream, budget.Token);
            Assert(reply?.Type == NodeVersionLookup.LocalRequest, "The local node metadata command did not get a response");
            var versions = (reply!.StoreData?.Deserialize<NodeSoftware[]>(App.Json) ?? []).ToDictionary(value => value.Node, value => value.Version);
            Assert(versions.GetValueOrDefault(coordinator.Id) == ComponentRelease.InstalledVersion, "The coordinator did not return its own version");
            Assert(versions.GetValueOrDefault(target.Id) == ComponentRelease.InstalledVersion, "The coordinator did not obtain the target version");
            Assert(coordinatorStore.Routes(target.Id).Any(route => route.Primary && route.Path.SequenceEqual([coordinator.Id, follower.Id, target.Id])),
                "The target version was not obtained through the configured relay");
            Assert(versions.GetValueOrDefault(cached.Id) == "1.0.0", "The coordinator did not return the cached version of the offline node");
            Assert(followerStore.Resolve(target.Id)?.SoftwareVersion is null && coordinatorStore.Resolve(target.Id)?.SoftwareVersion is null,
                "The read-only metadata lookup modified the roster");
            foreach (var tap in new[] { false, true })
            {
                var old = App.NodeRows(followerStore, null, tap, showVersion: true);
                var rows = App.NodeRows(followerStore, null, tap, showVersion: true, versions: versions);
                var index = rows.FindIndex(row => row[0].Value == target.Id);
                Assert(index >= 0 && rows[index][^1].Value == ComponentRelease.InstalledVersion &&
                    old[index].SkipLast(1).SequenceEqual(rows[index].SkipLast(1)), "The metadata changed reachability or did not render in one of the tables");
            }

            using var forged = await Peer.ConnectRaw(coordinator.Ip, coordinator.Cert, followerIdentity, budget.Token, port);
            var unsigned = new NodeVersionQuery(Guid.NewGuid(), ready.Configuration.Cluster, ready.Configuration.Revision,
                follower.Id, coordinator.Id, false, [target.Id], App.Now + 10_000);
            await Peer.Send(forged.Stream, new Message("sync", follower.Id, Name: NodeVersionLookup.SyncName, Target: coordinator.Id,
                StoreData: JsonSerializer.SerializeToElement(new SignedNodeVersionQuery(unsigned, followerIdentity.RawData, new byte[64]), App.Json)), budget.Token);
            Assert((await Peer.Read(forged.Stream, budget.Token))?.Error is not null, "The coordinator answered an unsigned metadata query");
        }
        finally
        {
            foreach (var service in new[] { followerService, coordinatorService, targetService }) service.Stop();
            foreach (var node in new[] { follower, coordinator, target }) MultiplexPool.CloseLocal(node.Id);
            await budget.CancelAsync();
            await Task.WhenAll(accepting);
        }
        Console.WriteLine("PASS: node-version lookup via the authenticated coordinator and target, signature checks and both list views.");

        Store Create(Node me)
        {
            var store = new Store(Path.Combine(folder, "version-" + me.Name + ".db"));
            foreach (var node in new[] { coordinator, follower, target, cached }) store.Put(node);
            store.Set("cluster", new string('a', 32));
            store.Set("self", me.Id);
            return store;
        }

        Service Setup(Store store, X509Certificate2 identity)
        {
            var migration = new CoordinatorMigration(store, identity);
            migration.Start();
            return new Service(store, identity, port) { Migration = migration };
        }

        async Task Accept(TcpListener listener, Service service)
        {
            var handle = typeof(Service).GetMethod("Handle", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var sessions = new List<Task>();
            try
            {
                while (!budget.IsCancellationRequested)
                {
                    var socket = await listener.AcceptTcpClientAsync(budget.Token);
                    sessions.Add(Handle(socket));
                }
            }
            catch (OperationCanceledException) when (budget.IsCancellationRequested) { }
            await Task.WhenAll(sessions);

            async Task Handle(TcpClient socket)
            {
                using (socket)
                    await (Task)handle.Invoke(service, [socket])!;
            }
        }

        static void SeedRoute(Store store, Node from, Node to, params string[] relays) =>
            store.ChangeRoutes(to.Id, _ => [new CachedRoute(to.Id, [from.Id, .. relays, to.Id], 1, App.Now, 4, 0, 4, true)]);
    }
}
