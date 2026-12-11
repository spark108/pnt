using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text;

namespace Pnt;
static class EnrollmentChecks
{
    static void Assert(bool ok,string message){if(!ok)throw new Exception(message);}
    public static async Task Main(string[] args)
    {
        if(OperatingSystem.IsWindows())
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            Console.OutputEncoding=Encoding.GetEncoding(866);
            Console.InputEncoding=Encoding.GetEncoding(866);
        }
        if(args.Contains("--encoding-only"))
        {
            var testDir=Path.Combine(Path.GetTempPath(),"pnt-encoding-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(testDir);
            await File.WriteAllTextAsync(Path.Combine(testDir,"проверка.txt"),"test");
            var command=OperatingSystem.IsWindows()?"dir /b & echo Привет & echo Ошибка 1>&2":"ls; printf 'Привет'; printf 'Ошибка' >&2";
            var info=ShellProcess.Create(command,false,testDir);
            using var process=new System.Diagnostics.Process{StartInfo=info};
            process.Start();var stdout=process.StandardOutput.ReadToEndAsync();var stderr=process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            var text=await stdout;var error=await stderr;
            Assert(text.Contains("проверка.txt")&&text.Contains("Привет")&&error.Contains("Ошибка"),"Cyrillic stdout/stderr corrupted under OEM console encoding");
            Console.WriteLine("PASS: Cyrillic stdout and stderr under OEM parent console");return;
        }
        var directory=Path.Combine(Path.GetTempPath(),"pnt-nat-check-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(directory);
        Environment.SetEnvironmentVariable("PNT_DATA_DIR",directory);Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL","0");
        using var a=Certificate.Load(Path.Combine(directory,"a.pfx"));using var b=Certificate.Load(Path.Combine(directory,"b.pfx"));
        using var serverDb=new Store(Path.Combine(directory,"a.db"));using var natDb=new Store(Path.Combine(directory,"b.db"));
        if (args.Contains("--signed"))
        {
            await CheckSignedEnrollment(directory, serverDb, natDb, a, b);
            return;
        }
        var aid=Certificate.Id(a);var bid=Certificate.Id(b);
        serverDb.Set("self",aid);serverDb.Set("cluster",Guid.NewGuid().ToString("N"));serverDb.Set("key_hash",new string('A',64));
        serverDb.Put(new Node(aid,"public","127.0.0.2",Certificate.Fingerprint(a),App.Now,Platform:App.Platform));
        var ftp=new FtpConfig(Guid.NewGuid().ToString("N"),true,App.Now);serverDb.PutFtp(ftp);
        natDb.Set("bootstrap_host","127.0.0.2");natDb.Set("bootstrap_name","nat-node");natDb.Set("bootstrap_ip","10.99.0.10");
        var provision=args.Contains("--provision");
        if(provision)
        {
            var bundle=Provisioning.Export(serverDb,new ProvisionIdentity(Convert.ToBase64String(b.RawData),"ssh-node","10.99.0.10",App.Platform));
            using var invalidDb=new Store(Path.Combine(directory,"invalid.db"));
            try{Provisioning.Import(invalidDb,a,bundle);throw new Exception("Wrong identity accepted");}catch(IOException){}
            Assert(invalidDb.Get("cluster") is null,"Invalid import changed membership");
            Provisioning.Import(natDb,b,bundle);
            Assert(!Enrollment.Requests(serverDb).Any(),"SSH provisioning created an enrollment request");
            Assert(natDb.Get("key_hash")==serverDb.Get("key_hash")&&natDb.Get("bootstrap_peer_cert")==Certificate.Fingerprint(a),"Credentials or certificate pin missing");
            try{Provisioning.Import(natDb,b,bundle);throw new Exception("Existing cluster overwritten");}catch(IOException){}
        }

        var server=new Service(serverDb,a);var nat=new Service(natDb,b);
        typeof(Service).GetMethod("RegisterMultiplex",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(nat,null);
        var listener=new TcpListener(IPAddress.Parse("127.0.0.2"),0);listener.Start();var port=((IPEndPoint)listener.LocalEndpoint).Port;
        var sockets=0;
        _=Task.Run(async()=>{try{while(true){var socket=await listener.AcceptTcpClientAsync();Interlocked.Increment(ref sockets);_=Task.Run(async()=>{try{await(Task)typeof(Service).GetMethod("Handle",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(server,[socket])!;}catch{socket.Dispose();}});}}catch{}});
        using var stop=new CancellationTokenSource();
        var joining=provision?Task.CompletedTask:Enrollment.Connect(natDb,b,stop.Token,port);
        try
        {
            if(provision)
            {
                MultiplexPool.SetAddress(bid,Certificate.Fingerprint(a),"127.0.0.2");
                using var initial=await Peer.Connect("127.0.0.2",Certificate.Fingerprint(a),b,port:port);
                await Peer.Send(initial.Stream,new Message("route-info",bid));
                Assert((await Peer.Read(initial.Stream))?.Type=="route-info","Provisioned node cannot connect");
            }
            else
            {
                for(var i=0;!Enrollment.Requests(serverDb).Any(r=>r.Id==bid)&&i<50;i++)await Task.Delay(100);
                Assert(natDb.Get("cluster") is null && serverDb.Resolve(bid) is null,"Enrollment joined without approval");
                Enrollment.Approve(serverDb,bid);
            }
            for(var i=0;natDb.Get("cluster") is null&&i<50;i++)await Task.Delay(100);
            Assert(natDb.Get("cluster")==serverDb.Get("cluster"),"Approval not received");
            Assert(natDb.Ftp()==ftp,"FTPS configuration did not reach enrolled NAT node");
            Assert(serverDb.Resolve(bid)?.BehindNat==true,"NAT status missing");
            await Task.Delay(200);
            var interfaces=await Forwarding.GetInterfaces(serverDb,a,bid);
            Assert(interfaces.Length>0,"Cannot reach NAT node on outbound connection");
            using(var peer=await new RouteTransport(serverDb,a).Connect(bid))
            {
                var command=OperatingSystem.IsWindows()?"echo NAT-reverse-ok & echo Привет & echo Ошибка 1>&2 & if not exist \"%ProgramFiles%\" exit /b 8":"echo NAT-reverse-ok";
                var task=await RouteTransport.SendTask(peer,new Message("exec",aid,Target:bid,Command:command));
                var output=new StringBuilder();
                while(true){var reply=await RouteTransport.ReadResult(peer,task.RequestId,TimeSpan.FromSeconds(10));if(reply.Type=="exec-output")output.Append(reply.Output);else if(reply.Type=="exec-exit"){Assert(reply.ExitCode==0,"Remote command failed");break;}}
                Assert(output.ToString().Contains("NAT-reverse-ok"),"Wrong remote output");
                if(OperatingSystem.IsWindows())Assert(output.ToString().Contains("Привет")&&output.ToString().Contains("Ошибка"),"Cyrillic stdout/stderr corrupted under OEM console encoding");
            }
            Assert(sockets==1,"Reverse task opened another network connection instead of reusing the NAT channel");
            MultiplexPool.CloseLocal(bid);await joining.WaitAsync(TimeSpan.FromSeconds(5));
            using(var reconnect=await Peer.Connect("127.0.0.2",Certificate.Fingerprint(a),b,port:port))
            {await Peer.Send(reconnect.Stream,new Message("route-info",bid));Assert((await Peer.Read(reconnect.Stream))?.Type=="route-info","Reconnect failed");}
            Assert((await Forwarding.GetInterfaces(serverDb,a,bid)).Length>0,"Reverse channel not restored after reconnect");
            var chosen=RouteCache.Apply([],bid,[(new[]{aid,"relay",bid},1.0),(new[]{aid,bid},100.0)]);
            Assert(chosen.Single(r=>r.Primary).Path.Length==2,"Direct route did not get priority");
            var natRoutes=RouteCache.Apply([],bid,[(new[]{aid,"nat",bid},1.0),(new[]{aid,"normal",bid},100.0)],n=>n=="nat");
            Assert(natRoutes.Single(r=>r.Primary).Path[1]=="normal","NAT transit did not get lower priority");
            await NodeManagement.Kick(serverDb,a,bid);
            Assert(natDb.Get("left")=="1"&&natDb.Self()!.Removed&&serverDb.Nodes().Single(n=>n.Id==bid).Removed,"Routed kick did not leave and remove the NAT member");
            Console.WriteLine("PASS: "+(provision?"SSH provisioning without join/accept, ":"")+"routed voluntary kick, explicit approval, NAT reverse RPC, command execution, one outbound connection, reconnect, route priorities");
        }
        finally{stop.Cancel();MultiplexPool.CloseLocal(aid);MultiplexPool.CloseLocal(bid);listener.Stop();}
    }

    static async Task CheckSignedEnrollment(string directory, Store coordinatorDb, Store candidateDb,
        System.Security.Cryptography.X509Certificates.X509Certificate2 coordinator,
        System.Security.Cryptography.X509Certificates.X509Certificate2 candidate)
    {
        const string host = "127.0.0.1";
        var coordinatorId = Certificate.Id(coordinator);
        var coordinatorPin = Certificate.Fingerprint(coordinator);
        var candidateId = Certificate.Id(candidate);
        var candidatePin = Certificate.Fingerprint(candidate);
        var cluster = Guid.NewGuid().ToString("N");
        var release = new string('a', 40);
        var keyHash = new string('B', 64);
        coordinatorDb.Set("cluster", cluster);
        coordinatorDb.Set("self", coordinatorId);
        coordinatorDb.Set("key_hash", keyHash);
        coordinatorDb.Put(new Node(coordinatorId, "entry", host, coordinatorPin, App.Now, Platform: App.Platform));
        var audit = CoordinatorState.Bootstrap(coordinatorDb, coordinator, release);
        CoordinatorState.Activate(coordinatorDb);
        var ready = CoordinatorState.Complete(coordinatorDb, coordinator, audit.Configuration.Revision);
        using var admin = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var adminKey = Convert.ToBase64String(admin.ExportSubjectPublicKeyInfo());
        var pinned = CoordinatorState.PinAdministratorKey(coordinatorDb, coordinator, ready.Configuration.Revision, adminKey);
        var ftp = new FtpConfig(Guid.NewGuid().ToString("N"), true, App.Now);
        coordinatorDb.PutFtp(ftp);

        var coordinatorMigration = new CoordinatorMigration(coordinatorDb, coordinator);
        var candidateMigration = new CoordinatorMigration(candidateDb, candidate);
        coordinatorMigration.Start();
        var server = new Service(coordinatorDb, coordinator) { Migration = coordinatorMigration };
        var client = new Service(candidateDb, candidate) { Migration = candidateMigration };
        typeof(Service).GetMethod("RegisterMultiplex", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(client, null);
        var handle = typeof(Service).GetMethod("Handle", BindingFlags.Instance | BindingFlags.NonPublic)!;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;

        async Task ServeOne()
        {
            using var socket = await listener.AcceptTcpClientAsync(token);
            await (Task)handle.Invoke(server, [socket])!;
        }

        var forgedServer = ServeOne();
        using (var peer = await Peer.ConnectRaw(host, coordinatorPin, candidate, token, port))
        {
            var forged = new CoordinatorEnrollmentIntent(Guid.NewGuid(), candidateId, coordinatorPin, "forged", host, App.Platform, false);
            await Peer.Send(peer.Stream, new Message(CoordinatorEnrollment.Request, candidateId,
                StoreData: JsonSerializer.SerializeToElement(forged, App.Json)), token);
            Assert((await Peer.Read(peer.Stream, token))?.Type == "error", "A fingerprint unlike the mTLS identity was accepted.");
        }
        await forgedServer.WaitAsync(token);
        Assert(!Enrollment.Requests(coordinatorDb).Any(), "A forged identity entered the approval queue.");

        var legacyServer = ServeOne();
        using (var peer = await Peer.ConnectRaw(host, coordinatorPin, candidate, token, port))
        {
            await Peer.Send(peer.Stream, new Message("enroll", candidateId, Name: "legacy", Ip: host,
                Cert: candidatePin, Platform: App.Platform), token);
            Assert((await Peer.Read(peer.Stream, token))?.Type == "error", "Ready authority accepted unenforced legacy enrollment.");
        }
        await legacyServer.WaitAsync(token);

        candidateDb.Set("bootstrap_host", host);
        var waitingForLegacyWelcome = Enrollment.Connect(candidateDb, candidate, token, port);
        using (var legacySocket = await listener.AcceptTcpClientAsync(token))
        using (var legacy = await Peer.Accept(legacySocket, coordinator))
        {
            Assert((await Peer.Read(legacy.Stream, token))?.Type == "enroll", "Fixture did not open the legacy connection.");
            await Peer.Send(legacy.Stream, new Message("enroll-pending", Target: candidateId), token);
            CoordinatorEnrollment.Configure(candidateDb, host, coordinatorPin.ToLowerInvariant());
            await Peer.Send(legacy.Stream, new Message("welcome", Host: cluster, KeyHash: keyHash, Nodes:
                [new Node(candidateId, "legacy", host, candidatePin, App.Now, Platform: App.Platform)]), token);
            await waitingForLegacyWelcome.WaitAsync(token);
        }
        Assert(candidateDb.Get("cluster") is null && candidateDb.Self() is null,
            "An in-flight legacy welcome overrode the new explicit coordinator pin.");

        var bootstrap = CoordinatorEnrollment.Bootstrap(candidateDb)!;
        CoordinatorEnrollment.Configure(candidateDb, host, coordinatorPin);
        Assert(CoordinatorEnrollment.Bootstrap(candidateDb) == bootstrap, "Repeating the join command changed its pinned request.");
        var session = ServeOne();
        var joining = Enrollment.Connect(candidateDb, candidate, token, port, () =>
        {
            candidateMigration.Refresh();
            candidateMigration.Start();
        });
        try
        {
            while (!Enrollment.Requests(coordinatorDb).Any(join => join.Id == candidateId)) await Task.Delay(20, token);
            var pending = Enrollment.Requests(coordinatorDb).Single(join => join.Id == candidateId);
            Assert(pending.Cert == candidatePin && pending.EnrollmentNonce == bootstrap.Nonce && pending.Status == "pending" &&
                candidateDb.Get("cluster") is null && coordinatorDb.Resolve(candidateId) is null,
                "A pending signed request activated membership or did not retain the TLS identity.");
            var duplicate = ServeOne();
            using (var peer = await Peer.ConnectRaw(host, coordinatorPin, candidate, token, port))
            {
                var changed = new CoordinatorEnrollmentIntent(Guid.NewGuid(), candidateId, candidatePin, bootstrap.Name,
                    bootstrap.Ip, App.Platform, false);
                await Peer.Send(peer.Stream, new Message(CoordinatorEnrollment.Request, candidateId,
                    StoreData: JsonSerializer.SerializeToElement(changed, App.Json)), token);
                Assert((await Peer.Read(peer.Stream, token))?.Type == "error", "A second live nonce replaced the pending request.");
            }
            await duplicate.WaitAsync(token);
            var admitted = CoordinatorState.AdmitMember(coordinatorDb, coordinator, pinned.Configuration.Revision,
                candidateId, candidatePin, bootstrap.Nonce);
            coordinatorMigration.Refresh();
            while (candidateMigration.Current is null && !joining.IsFaulted) await Task.Delay(20, token);
            if (joining.IsFaulted) await joining;
            Assert(candidateMigration.Current?.Configuration.Revision == admitted.Configuration.Revision &&
                candidateMigration.Current.Configuration.AdministratorKey == adminKey && candidateDb.Self()?.Id == candidateId &&
                candidateDb.Get("cluster") == cluster && candidateDb.Get("key_hash") == keyHash,
                "The recipient did not atomically establish the signed authority, key and membership.");
            while (candidateDb.Ftp() is null) await Task.Delay(20, token);
            Assert(candidateDb.Ftp() == ftp, "Signed server settings were not applied.");
            try
            {
                CoordinatorEnrollment.Reject(coordinatorDb, coordinator, candidateId);
                throw new InvalidOperationException("An accepted admission was rejected retroactively.");
            }
            catch (IOException) { }
        }
        finally
        {
            MultiplexPool.CloseLocal(candidateId);
            MultiplexPool.CloseLocal(coordinatorId);
            listener.Stop();
        }
        await joining.WaitAsync(token);
        await session.WaitAsync(token);
        Console.WriteLine("PASS: pinned TLS admission, legacy and forged-client isolation, immutable approval nonce and signed authority import.");
    }
}
