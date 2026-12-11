using System.Reflection;
using System.Security.Cryptography.X509Certificates;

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
        async Task<Message> Reboot(Message request,bool fail=false)
        {
            using var stream=new MemoryStream();
            await NodeManagement.ReceiveReboot(target,id,stream,request,(key,force)=>{
                if(fail)throw new IOException("test scheduler failure");
                Assert(key==request.RequestId&&force==request.Force,"Scheduler arguments differ");
                scheduled++;return Task.CompletedTask;
            });
            stream.Position=0;return (await Peer.Read(stream))!;
        }
        var request=new Message("node-reboot",id,Target:id,RequestId:Guid.NewGuid().ToString("N"),Deadline:App.Now+20000);
        var ack=await Reboot(request);
        Assert(ack.Type=="node-reboot-scheduled"&&ack.Id==id&&ack.Target==id&&ack.RequestId==request.RequestId&&!ack.Force&&scheduled==1,"Normal reboot acknowledgement failed");
        Assert((await Reboot(request)).Type=="node-reboot-scheduled"&&scheduled==1,"Duplicate reboot scheduled twice");
        Assert((await Reboot(request with{Force=true})).Type=="error"&&scheduled==1,"Duplicate request changed reboot mode");
        var forced=request with{RequestId=Guid.NewGuid().ToString("N"),Force=true};
        Assert((await Reboot(forced)).Force&&scheduled==2,"Forced reboot was not forwarded");
        foreach(var invalid in new[]{request with{Target="other"},request with{Id="outsider"},request with{RequestId="bad"},request with{Deadline=App.Now-1},request with{Deadline=App.Now+120000}})
            Assert((await Reboot(invalid)).Type=="error"&&scheduled==2,"Invalid reboot reached scheduler");
        var failure=request with{RequestId=Guid.NewGuid().ToString("N")};
        Assert((await Reboot(failure,true)).Type=="error"&&target.Get("last_reboot_request")==forced.RequestId+":True","Scheduler failure persisted success");
        Assert(!target.Self()!.Removed&&target.Get("left") is null,"Reboot changed cluster membership");
        foreach(var force in new[]{false,true})
        {
            foreach(var input in new[]{"","wrong\n","\n"})
                Assert(!NodeManagement.ConfirmReboot(member,force,new StringReader(input),new StringWriter()),"Missing/wrong confirmation accepted");
            using var prompt=new StringWriter();
            Assert(NodeManagement.ConfirmReboot(member,force,new StringReader(id.ToUpperInvariant()+"\n"),prompt),"Valid ID confirmation rejected");
            Assert(!force||prompt.ToString().Contains("Принудительная"),"Forced reboot prompt omitted force");
            var linux=HostReboot.Plan(false,force,request.RequestId!);
            Assert(!linux.UseShellExecute&&linux.FileName=="/usr/bin/systemd-run"&&linux.ArgumentList.Contains("--on-active=5s")&&linux.ArgumentList.Contains("/usr/bin/systemctl")&&linux.ArgumentList.Contains("reboot")&&linux.ArgumentList.Contains("--force")==force,"Unsafe Linux reboot plan");
            var windows=HostReboot.Plan(true,force,request.RequestId!);
            var command=windows.ArgumentList.Last();
            Assert(windows.CreateNoWindow&&!windows.UseShellExecute&&windows.ArgumentList.Contains("Hidden")&&command.Contains("Start-Sleep -Seconds 5")&&command.Contains("/r /t 0")&&command.Contains(" /f")==force,"Unsafe Windows reboot plan");
        }
        try{HostReboot.Plan(false,true,"bad;reboot");throw new Exception("Invalid scheduler ID accepted");}catch(ArgumentException){}
        var service=new Service(target,cert);var dispatch=typeof(Service).GetMethod("Dispatch",BindingFlags.NonPublic|BindingFlags.Instance)!;
        async Task<Message> Send(string destination)
        {
            using var stream=new MemoryStream();
            await (Task)dispatch.Invoke(service,[stream,new Message("node-leave","requester",Target:destination,RequestId:"kick-test"),true])!;
            stream.Position=0;return (await Peer.Read(stream))!;
        }
        var wrong=await Send("other");Assert(wrong.Type=="error"&&!target.Self()!.Removed&&target.Get("left") is null,"Wrong destination removed the node");
        var reply=await Send(id);Assert(reply.Type=="node-left"&&reply.RequestId=="kick-test"&&target.Self()!.Removed&&target.Get("left")=="1","Remote node did not voluntarily leave before confirmation");
        Assert(reply.Nodes![0].Version>member.Version,"Clock skew prevented departure propagation");
        foreach(var invalid in new[]{reply with{Id="other"},reply with{Type="error",Nodes=null},reply with{Nodes=[member]},reply with{Nodes=[reply.Nodes![0] with{Cert="wrong"}]}})
        {
            try{NodeManagement.ApplyDeparture(requester,member,invalid);throw new Exception("Invalid confirmation accepted");}catch(IOException){}
            Assert(!requester.Nodes().Single().Removed,"Target removed without valid confirmation");
        }
        NodeManagement.ApplyDeparture(requester,member,reply);Assert(requester.Nodes().Single().Removed,"Confirmed node not removed from cluster state");
        Console.WriteLine("PASS: reboot confirmation, validation, deduplication, OS scheduling plans (no actual reboot); voluntary departure, addressed tasks, confirmation validation, clock skew and removal only after acknowledgement.");
        await CheckPlacement(folder, requester);
        CheckPriorityPlacement(folder, cert);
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
}
