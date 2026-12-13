using System.Security.Cryptography;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Pnt;

static class VpnChecks
{
    static void Assert(bool value,string message){if(!value)throw new Exception(message);}
    public static async Task Main()
    {
        await CheckLoadSamples();
        if(OperatingSystem.IsWindows())
        {
            var name="PNT binding test "+Guid.NewGuid().ToString("N");
            try
            {
                using var first=VpnDeviceIdentity.Windows(name);using var second=VpnDeviceIdentity.Windows(name);
                Assert(first.ExportSubjectPublicKeyInfo().SequenceEqual(second.ExportSubjectPublicKeyInfo()),"Device key changed across helper restarts");
                try{first.ExportPkcs8PrivateKey();throw new Exception("Windows device key was exportable");}catch(CryptographicException){}
            }
            finally{if(OperatingSystem.IsWindows()){using var key=CngKey.Open(name,CngProvider.MicrosoftSoftwareKeyStorageProvider);key.Delete();}}
        }
        var sample=new VpnStatistics(1000,10,20,true,Address:"10.8.0.3");
        var direct=VpnConnections.Observe("server","client",sample,1100);
        Assert(direct.Connected==true&&direct.Mode=="direct","Fresh direct handshake missing");
        Assert(direct.Route!.SequenceEqual(["server"])&&direct.Address=="10.8.0.3","Direct connection details missing");
        using(var relay=new VpnConnections.Relay("server","client",["entry","transit","server"]))
        {
            Assert(VpnConnections.Observe("server","client",sample,1100).Mode=="direct","Idle standby was counted as transport");
            relay.Touch();
            Assert(VpnConnections.Observe("server","client",sample,1100).Mode=="relay","Active relay missing");
            var observed=VpnConnections.Observe("server","client",sample,1100);
            Assert(observed.Route!.SequenceEqual(["entry","transit","server"]),"Data tunnel route missing");
            var restored=JsonSerializer.Deserialize<VpnStatistics>(JsonSerializer.Serialize(observed,App.Json),App.Json)!;
            Assert(restored.Address=="10.8.0.3"&&restored.Route!.SequenceEqual(observed.Route!),"Connection details lost in protocol");
            Assert(VpnConnections.Observe("other","client",sample,1100).Mode=="direct","Relay activity leaked between servers");
            Assert(VpnConnections.Observe("server","other",sample,1100).Mode=="direct","Relay activity leaked between clients");
        }
        Assert(VpnConnections.Observe("server","client",sample,1100).Mode=="direct","Closed relay retained transport state");
        Assert(VpnConnections.Observe("server","client",sample,1100).Route!.SequenceEqual(["server"]),"Closed transport retained its route");
        Assert(VpnConnections.Observe("server","client",sample,1181).Route is null,"Disconnected client retained an active route");
        Assert(VpnConnections.Observe("server","client",sample,1181).Connected==false,"Stale handshake reported connected");
        Assert(VpnConnections.Observe("server","client",sample with{Handshake=0},1100).Connected==false,"No handshake reported connected");
        Assert(VpnConnections.Observe("server","client",sample with{Exists=false},1100).Connected==false,"Missing peer reported connected");
        Assert(VpnConnections.Summary([direct,null]).Status=="подключён","Unreachable server hid a connected session");
        Assert(VpnConnections.Summary([null]).Status=="неизвестно","Unreachable server was reported disconnected");
        Assert(VpnConnections.Summary([direct with{Connected=false,Mode=null}]).Status=="отключён","Disconnected status missing");
        var configuration=new VpnServerConfiguration(new string('a',24),"native","awg0","/etc/amnezia/amneziawg/awg0.conf",true,true,"","10.8.0.1/24",51820,null);
        Assert(VpnServerInstaller.Choose([],new StringReader(""),TextWriter.Null)=="new","Empty inventory did not select a new installation");
        Assert(VpnServerInstaller.Choose([configuration],new StringReader("1\n"),TextWriter.Null)==configuration.Id,"Existing configuration selection failed");
        Assert(VpnServerInstaller.Choose([configuration],new StringReader("0\n"),TextWriter.Null)=="new","New configuration selection failed");
        Assert(VpnServerInstaller.Choose([configuration with{Supported=false}],new StringReader("1\n0\n"),TextWriter.Null)=="new","Unsupported configuration was selectable");
        try{VpnServerInstaller.Choose([configuration],new StringReader(""),TextWriter.Null);throw new Exception("Missing selection was accepted");}catch(IOException){}
        var directory=Path.Combine(Path.GetTempPath(),"pnt-vpn-check-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);Environment.SetEnvironmentVariable("PNT_DATA_DIR",directory);
        Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL","0");
        using var cert=Certificate.Load(Path.Combine(directory,"node.pfx"));
        using var db=new Store(Path.Combine(directory,"pnt.db"));var self=Certificate.Id(cert);
        db.Set("self",self);db.Set("cluster","test-cluster");db.Set("key_hash",new string('1',64));db.Put(new Node(self,"local","127.0.0.1",Certificate.Fingerprint(cert),App.Now));
        db.PutVpn(new VpnServer(self,"Test VPN",App.Now));
        await CheckVpnAuditGate(db, cert, self);
        using (var splitReplica = new Store(Path.Combine(directory, "split-replica.db")))
        {
            var original = db.VpnServers().Single();
            var stored = db.ChangeVpnSplit(self, old => VpnSplit.Change(old, "set", ["Example.COM.", "192.0.2.9/24", "2001:db8::/32"]));
            Assert(stored.Targets.SequenceEqual(["example.com", "192.0.2.0/24", "2001:db8::/32"]), "Split destinations were not normalized");
            var enforced = db.ChangeVpnSplit(self, old => VpnSplit.Change(old, "enable", ["all-except"]));
            try { VpnControl.DemandSplitSupport(enforced, false); throw new Exception("A legacy client bypassed the policy"); }
            catch (UnauthorizedAccessException) { }
            VpnControl.DemandSplitSupport(enforced, true);
            splitReplica.PutVpn(original with { Name = "Renamed", Version = original.Version + 1 });
            await splitReplica.MergeState(new Message("sync", VpnServers: db.VpnServers().ToArray()));
            Assert(splitReplica.VpnServers().Single() is { Name: "Renamed", SplitPolicy.Mode: "all-except" }, "Policy replication clobbered the server name");
            var only = splitReplica.ChangeVpnSplit(self, old => VpnSplit.Change(old, "enable", ["only-listed"]));
            var removed = splitReplica.ChangeVpnSplit(self, old => VpnSplit.Change(old, "remove", ["192.0.2.12/24"]));
            Assert(removed.Mode == only.Mode && removed.Targets.SequenceEqual(["example.com", "2001:db8::/32"]), "Remove changed more than the exact normalized rule");
            try { splitReplica.ChangeVpnSplit(self, old => VpnSplit.Change(old, "remove", removed.Targets)); throw new Exception("An empty policy was enabled"); }
            catch (ArgumentException) { }
            Assert(splitReplica.VpnServers().Single().SplitPolicy!.ChangeId == removed.ChangeId, "A failed removal changed the policy");
            var disabled = splitReplica.ChangeVpnSplit(self, old => VpnSplit.Change(old, "disable", []));
            VpnControl.DemandSplitSupport(disabled, false);
            Assert(disabled.Mode is null && disabled.Targets.SequenceEqual(removed.Targets), "Disabling discarded split rules");
            db.ChangeVpnSplit(self, old => VpnSplit.Change(VpnSplit.Change(old, "disable", []), "set", []));
        }
        var originalOutput=Console.Out;
        try
        {
            using var report=new StringWriter();Console.SetOut(report);
            VpnControl.PrintServerStatus(db,db.Self()!,[configuration with{Selected=true}],new(){["direct"]=direct,["relay"]=direct with{Mode="relay"}},null);
            Assert(report.ToString().Contains("awg0")&&report.ToString().Contains("51820")&&report.ToString().Contains("2\t2\t1\t1"),"Status omitted selected configuration or connection modes");
            report.GetStringBuilder().Clear();
            VpnControl.PrintServerStatus(db,db.Self()!,[configuration with{Active=false,Selected=true}],null,null);
            Assert(report.ToString().Contains("остановлен")&&report.ToString().Contains("Статистика клиентов недоступна"),"Stopped server was reported as healthy with zero clients");
            report.GetStringBuilder().Clear();
            VpnControl.PrintServerStatus(db,db.Self()!,[configuration],null,"status-timeout");
            Assert(report.ToString().Contains("status-timeout"),"Statistics failure was hidden");
        }
        finally{Console.SetOut(originalOutput);}
        var registered=db.VpnServers().Single();
        db.PutVpn(registered with{Removed=true,Version=registered.Version+1});
        db.PutVpn(registered with{Version=registered.Version+2});
        Assert(!db.VpnServers().Single().Removed,"Explicit server re-registration failed");
        var beforeRename=db.VpnServers().Single();
        await VpnControl.Command(db,cert,["server","rename","local"," Нидерланды #1 "]);
        var renamed=db.VpnServers().Single();
        Assert(renamed.Id==beforeRename.Id&&renamed.Name=="Нидерланды #1"&&renamed.Version>beforeRename.Version&&db.Self()!.Name=="local","VPN rename changed identity or cluster name");
        foreach(var bad in new[]{" ",new string('a',65),"bad\nname"})
        {
            try{await VpnControl.Command(db,cert,["server","rename",self,bad]);throw new Exception("Invalid VPN display name accepted");}catch(ArgumentException){}
        }
        var output=Path.Combine(directory,"client.pnt");
        var publishedNode = db.Self()!;
        db.Put(publishedNode with
        {
            SupportsCoordinatedDeparture = true, SoftwareVersion = "1.1.1", SoftwareRevision = new string('a',40),
            AppliedRollout = Guid.NewGuid().ToString("N"), Version = publishedNode.Version + 1
        });
        await VpnControl.Command(db,cert,["client","create","Alice","--servers","local","--out",output]);
        var profileJson = await File.ReadAllTextAsync(output);
        var signedEntrypoint = JsonNode.Parse(profileJson)!["entrypoints"]![0]!.AsObject();
        Assert(new[]{"softwareRevision","appliedRollout","softwareVersion","supportsCoordinatedDeparture"}
            .All(field => !signedEntrypoint.ContainsKey(field)), "Format 1 profile exposed cluster metadata");
        var profile=VpnClientAgent.Validate(profileJson);
        Assert(profile.ClientId==db.VpnClients().Single().Id,"Client identity mismatch");
        var discovered=db.Self()! with{Id="0123456789abcdef",Ip="127.0.0.2",Cert=new string('A',64)};
        var cached=JsonNode.Parse(profileJson)!;
        cached["discoveredEntrypoints"]=JsonSerializer.SerializeToNode(new[]{discovered},App.Json);
        var reloaded=VpnClientAgent.RuntimeProfile(cached.ToJsonString(App.Json));
        Assert(reloaded.Entrypoints.Single()==discovered,"Restart did not prefer discovered entrypoints over bootstrap nodes");
        Assert(VpnClientAgent.Validate(cached.ToJsonString(App.Json)).Entrypoints.SequenceEqual(profile.Entrypoints),"Discovery changed the signed bootstrap profile");
        Assert(VpnClientAgent.RuntimeProfile(profileJson).Entrypoints.SequenceEqual(profile.Entrypoints),"Legacy bootstrap fallback missing");
        foreach(var invalid in new[]{Array.Empty<Node>(),new[]{discovered,discovered},new[]{discovered with{Removed=true}},new[]{discovered with{Ip="invalid"}},new[]{discovered with{Cert=new string('Z',64)}}})
        {
            cached["discoveredEntrypoints"]=JsonSerializer.SerializeToNode(invalid,App.Json);
            try{VpnClientAgent.RuntimeProfile(cached.ToJsonString(App.Json));throw new Exception("Invalid discovered entrypoints accepted");}catch(ArgumentException){}
        }
        cached["discoveredEntrypoints"]=JsonSerializer.SerializeToNode(new[]{discovered},App.Json);
        cached["entrypoints"]![0]!["name"]="tampered";
        try{VpnClientAgent.RuntimeProfile(cached.ToJsonString(App.Json));throw new Exception("Discovery bypassed profile signature verification");}catch(ArgumentException){}

        foreach(var missing in new[]{new[]{"relayEnabled"},new[]{"location","relayEnabled"},
            new[]{"softwareRevision","appliedRollout","softwareVersion"}})
        {
            var legacy=JsonSerializer.SerializeToNode(profile with{Signature=""},App.Json)!;
            foreach(var node in legacy["entrypoints"]!.AsArray())foreach(var field in missing)node!.AsObject().Remove(field);
            using var signer=cert.GetECDsaPrivateKey()!;
            legacy["signature"]=Convert.ToBase64String(signer.SignData(JsonSerializer.SerializeToUtf8Bytes(legacy,App.Json),HashAlgorithmName.SHA256));
            Assert(VpnClientAgent.Validate(legacy.ToJsonString(App.Json)).ClientId==profile.ClientId,"Legacy optional node fields broke signature validation");
            legacy["entrypoints"]![0]!["name"]="tampered";
            try{VpnClientAgent.Validate(legacy.ToJsonString(App.Json));throw new Exception("Tampered legacy profile accepted");}catch(ArgumentException){}
        }

        Assert(!db.Nodes().Any(n=>n.Id==profile.ClientId),"Client added to cluster topology");
        var savedClient=db.VpnClients().Single();
        Assert(savedClient.ProtectedIdentity is not null&&!savedClient.ProtectedIdentity.Contains(profile.Identity),"Client archive is missing or unencrypted");
        async Task<string> CaptureGet(params string[] args)
        {
            using var capture=new StringWriter();Console.SetOut(capture);
            try{await VpnControl.Command(db,cert,args);return capture.ToString();}
            finally{Console.SetOut(originalOutput);}
        }
        var consoleProfile=VpnClientAgent.Validate(await CaptureGet("client","get","Alice"));
        Assert(consoleProfile.Identity==profile.Identity&&consoleProfile.ClientId==profile.ClientId,"Console export rotated client identity");
        var exported=Path.Combine(directory,"export.pnt");
        await CaptureGet("client","get",savedClient.Id,"--out",exported);
        Assert(VpnClientAgent.Validate(await File.ReadAllTextAsync(exported)).Identity==profile.Identity,"File export changed identity");
        var unchanged=await File.ReadAllTextAsync(exported);
        try{await CaptureGet("client","get","Alice","--out",exported);throw new Exception("Existing file overwritten");}catch(IOException){}
        Assert(await File.ReadAllTextAsync(exported)==unchanged,"Existing profile modified on failure");
        foreach(var bad in new[]{savedClient with{Removed=true},savedClient with{ProtectedIdentity=null},savedClient with{Id=self},savedClient with{Cert=new string('0',64)},savedClient with{Servers=[]}})
        {
            try{VpnProfiles.Export(db,cert,bad);throw new Exception("Invalid/unavailable client exported");}
            catch(Exception e) when(e is ArgumentException or IOException or System.Security.Cryptography.CryptographicException){}
        }
        using(var otherCert=Certificate.Load(Path.Combine(directory,"other.pfx")))
        using(var otherDb=new Store(Path.Combine(directory,"other.db")))
        {
            var otherId=Certificate.Id(otherCert);
            otherDb.Set("cluster","test-cluster");otherDb.Set("key_hash",new string('1',64));otherDb.Set("self",otherId);
            foreach(var node in db.Nodes())otherDb.Put(node);
            otherDb.Put(new Node(otherId,"other","127.0.0.2",Certificate.Fingerprint(otherCert),App.Now));
            VpnControl.Merge(otherDb,new Message("sync",VpnClients:[savedClient],VpnServers:db.VpnServers().ToArray()));
            var remoteProfile=VpnClientAgent.Validate(VpnProfiles.Serialize(VpnProfiles.Export(otherDb,otherCert,otherDb.VpnClients().Single())));
            Assert(remoteProfile.Identity==profile.Identity,"Profile unavailable after cluster synchronization");
            otherDb.PutVpn(savedClient with{ProtectedIdentity=null,DeviceAuthority=null,Version=savedClient.Version+1});
            Assert(otherDb.VpnClients().Single().ProtectedIdentity==savedClient.ProtectedIdentity&&otherDb.VpnClients().Single().DeviceAuthority==self,"Older node update erased saved identity/authority");
            VpnControl.Merge(otherDb,new Message("sync",VpnClients:[savedClient with{DeviceAuthority=otherId,Version=savedClient.Version+2}]));
            Assert(otherDb.VpnClients().Single().DeviceAuthority==self,"Synchronization moved binding authority");
            otherDb.Set("key_hash",new string('2',64));
            try{VpnProfiles.Export(otherDb,otherCert,savedClient);throw new Exception("Wrong cluster key decrypted identity");}catch(System.Security.Cryptography.CryptographicException){}
        }

        foreach(var file in Directory.EnumerateFiles(directory,"pnt.db*"))
        {
            using var bytes=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            using var text=new StreamReader(bytes);
            Assert(!text.ReadToEnd().Contains(profile.Identity),"Private client identity persisted to registry or WAL");
        }
        try{VpnClientAgent.Validate(VpnProfiles.Serialize(profile with{ClientId=self}));throw new Exception("Tampered profile accepted");}catch(ArgumentException){}
        var beforeClientRename=db.VpnClients().Single();
        await VpnControl.Command(db,cert,["client","rename",beforeClientRename.Id," Alice renamed "]);
        var afterClientRename=db.VpnClients().Single();
        Assert(afterClientRename.Id==beforeClientRename.Id&&afterClientRename.Cert==beforeClientRename.Cert&&afterClientRename.Servers.SequenceEqual(beforeClientRename.Servers)&&afterClientRename.ProtectedIdentity==beforeClientRename.ProtectedIdentity&&afterClientRename.DeviceAuthority==beforeClientRename.DeviceAuthority&&afterClientRename.Name=="Alice renamed"&&afterClientRename.Version>beforeClientRename.Version,"Client rename changed identity, rights or binding authority");
        Assert(VpnProfiles.Export(db,cert,afterClientRename).Identity==profile.Identity,"Client rename changed exported credentials");
        foreach(var invalidName in new[]{" ",new string('x',65),"bad\nname"})
        {
            try{await VpnControl.Command(db,cert,["client","rename",afterClientRename.Id,invalidName]);throw new Exception("Invalid client name accepted");}catch(ArgumentException){}
        }
        await VpnControl.Command(db,cert,["client","rename",afterClientRename.Id,"Alice"]);
        using var identity=X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(profile.Identity),null,X509KeyStorageFlags.Exportable);
        var service=new Service(db,cert,0);var running=service.Run();
        using var deviceA=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var deviceB=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var deviceAKey=Convert.ToBase64String(deviceA.ExportSubjectPublicKeyInfo());
        var deviceBKey=Convert.ToBase64String(deviceB.ExportSubjectPublicKeyInfo());
        async Task<Message> Request(Message request,ECDsa? device=null,bool badProof=false)
        {
            using var peer=await Peer.ConnectRaw("127.0.0.1",Certificate.Fingerprint(cert),identity,port:service.ControlPort);
            await Peer.Send(peer.Stream,request);
            var response=await Peer.Read(peer.Stream).WaitAsync(TimeSpan.FromSeconds(10))??throw new Exception("No reply");
            if(response.Type=="vpn-device-challenge")
            {
                device??=deviceA;
                var proof=new VpnDeviceProof(Convert.ToBase64String(device.ExportSubjectPublicKeyInfo()),Convert.ToBase64String(device.SignData(VpnDevices.Payload(badProof?"replayed":response.VpnPayload!,request),HashAlgorithmName.SHA256,DSASignatureFormat.Rfc3279DerSequence)));
                await Peer.Send(peer.Stream,new Message("vpn-device-proof",VpnPayload:JsonSerializer.Serialize(proof,App.Json)));
                response=await Peer.Read(peer.Stream).WaitAsync(TimeSpan.FromSeconds(10))??throw new Exception("No authenticated reply");
            }
            return response;
        }
        try
        {
            var catalog=await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"));
            Assert(catalog.Type=="vpn-result"&&catalog.VpnServers?.Single().Id==self,"Authorized catalog missing");
            Assert(catalog.VpnLoads is null, "Legacy catalog unexpectedly requested load metrics");
            var loadRequest = new Message("vpn-client", profile.ClientId, Name: "catalog", Command: VpnLoad.CatalogCommand);
            Message? catalogWithLoad = null;
            using (var warmup = new CancellationTokenSource(TimeSpan.FromSeconds(8)))
            {
                do
                {
                    catalogWithLoad = await Request(loadRequest);
                    Assert(catalogWithLoad.VpnLoads is not null, "Opt-in catalog did not advertise load support");
                    if (catalogWithLoad.VpnLoads is { Length: > 0 } || !OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) break;
                    await Task.Delay(100, warmup.Token);
                }
                while (true);
            }
            if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
                Assert(catalogWithLoad.VpnLoads is [{ Percent: >= 0 and <= 100 } measured] && measured.Node == self,
                    "Authenticated catalog did not return the authorized local exit's fresh load");
            db.ChangeVpnSplit(self, old => VpnSplit.Change(VpnSplit.Change(old, "set", ["example.com"]), "enable", ["only-listed"]));
            var splitDenied = await Request(new Message("vpn-client", profile.ClientId, Name: "ensure", Target: self));
            Assert(splitDenied.Name == "vpn-device-denied" && splitDenied.Error?.Contains("обновите PNTVPN") == true,
                "The entry point did not reject a legacy client before giving it the enforced configuration");
            db.ChangeVpnSplit(self, old => VpnSplit.Change(old, "disable", []));
            const string notificationText = "Maintenance [test] <b>plain text</b>";
            var selector = CommandSelectors.Create(db, ["vpn", "client", "notif", "send", "*", notificationText]);
            Assert(selector?.Commands().Single()[4] == profile.ClientId, "Notification selector did not resolve the client");
            await VpnControl.Command(db, cert, ["client", "notif", "send", profile.ClientId, notificationText]);
            var notice = db.VpnNotifications().Single().Value;
            var privateNotice = notice with { Id = Guid.NewGuid().ToString("N"), Client = self, Text = "Another client" };
            var notificationSync = new Message("sync", VpnNotifications: [notice, privateNotice]);
            await db.MergeState(notificationSync);
            await db.MergeState(notificationSync);
            Assert(db.VpnNotifications().Length == 2, "Notification replication duplicated a delivery");
            var inboxRequest = new Message("vpn-client", profile.ClientId, Name: "notifications");
            var inbox = await Request(inboxRequest);
            using var page = JsonDocument.Parse(inbox.VpnPayload!);
            Assert(page.RootElement.GetProperty("notifications").Deserialize<VpnNotification[]>(App.Json)!.SequenceEqual([notice]),
                "Notification request returned the wrong client's deliveries");
            var next = await Request(inboxRequest with { Target = page.RootElement.GetProperty("cursor").GetString() });
            using var nextPage = JsonDocument.Parse(next.VpnPayload!);
            Assert(nextPage.RootElement.GetProperty("notifications").GetArrayLength() == 0, "Notification cursor replayed a delivery");
            db.Put(discovered);
            db.PutVpn(new VpnServer(discovered.Id, "Private exit", App.Now));
            var removed=discovered with{Id="fedcba9876543210",Removed=true};db.Put(removed);
            var announced=await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"));
            Assert(announced.Entrypoints?.Any(n=>n.Id==discovered.Id)==true&&announced.Entrypoints.Any(n=>n.Id==self),"Catalog omitted non-VPN cluster entrypoints");
            Assert(!announced.Entrypoints!.Any(n=>n.Removed||n.Id==removed.Id),"Catalog announced removed entrypoints");
            Assert(announced.Nodes?.Length==1&&announced.VpnServers?.Length==1,"Entrypoint discovery changed exit ACLs");
            Assert((await Request(loadRequest)).VpnLoads is { } authorizedLoads && authorizedLoads.All(sample => sample.Node == self),
                "The load catalog exposed a node outside the profile's exits");
            db.Put(discovered with{Removed=true,Version=discovered.Version+1});
            var refreshed=await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"));
            Assert(refreshed.Entrypoints?.Length==1&&refreshed.Entrypoints[0].Id==self,"Removed entrypoint survived catalog refresh");

            Assert(savedClient.DeviceAuthority==self,"Client has no stable binding authority");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"),deviceB)).Type=="vpn-result","Unbound profile rejected a device before connection");
            try{db.DeviceAccess(profile.ClientId,deviceAKey,"check-device");throw new Exception("Catalog bound a device");}catch(UnauthorizedAccessException){}
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"),badProof:true)).Name=="vpn-device-denied","Replayed challenge was accepted");
            var proofRequest=new Message("vpn-client",profile.ClientId,Name:"catalog");
            var signed=new VpnDeviceProof(deviceAKey,Convert.ToBase64String(deviceA.SignData(VpnDevices.Payload("challenge",proofRequest),HashAlgorithmName.SHA256,DSASignatureFormat.Rfc3279DerSequence)));
            Assert(VpnDevices.Verify("challenge",proofRequest,signed)==deviceAKey,"Valid device signature failed");
            foreach(var altered in new[]{proofRequest with{Name="ensure"},proofRequest with{Target=self},proofRequest with{Id=self},proofRequest with{DeviceEpoch="different"}})
            {
                try{VpnDevices.Verify("challenge",altered,signed);throw new Exception("Device proof transferred to another task");}catch(UnauthorizedAccessException){}
            }
            using var replica=new Store(Path.Combine(directory,"vpn-replica.db"));
            replica.Set("self","fedcba9876543210");
            Message Snapshot(Store source)=>new("sync",VpnClients:source.VpnClients().ToArray(),VpnDevices:source.VpnDeviceSnapshot());
            await replica.MergeState(Snapshot(db));
            Assert(VpnDevices.Access(replica,savedClient,deviceAKey,"catalog-device").Key is null,
                "Replica could not authorize an unbound catalog locally");
            var isolatedBinding=VpnDevices.Access(replica,savedClient,deviceBKey,"bind-device");
            var state=VpnDevices.Access(db,savedClient,deviceAKey,"bind-device");
            var migratedPath=Path.Combine(directory,"vpn-legacy.db");
            using(var legacy=new Store(migratedPath))
            {
                legacy.Set("self",self);
                legacy.PutVpn(savedClient);
                VpnDevices.Access(legacy,savedClient,deviceAKey,"bind-device");
                using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                    new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = migratedPath, Pooling = false }.ToString());
                connection.Open();
                using var schema=connection.CreateCommand();
                schema.CommandText="ALTER TABLE vpn_devices DROP COLUMN version";
                schema.ExecuteNonQuery();
            }
            using(var migrated=new Store(migratedPath))
            using(var receiver=new Store(Path.Combine(directory,"vpn-migrated-replica.db")))
            {
                receiver.Set("self","fedcba9876543210");
                await receiver.MergeState(Snapshot(migrated));
                Assert(VpnDevices.Access(receiver,savedClient,deviceAKey,"check-device").Key==deviceAKey,
                    "Legacy binding was lost during migration to a replica");
            }
            Assert(state.Key==deviceAKey&&state.Epoch.Length==32,"First connection did not bind device");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"),deviceB)).Name=="vpn-device-denied","Copied profile authenticated on second device");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"))).Type=="vpn-result","Bound device lost access");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"stats",Target:self))).Name=="vpn-device-denied","Session without epoch was accepted");
            var operation=new VpnOperation("ensure",profile.ClientId,savedClient.Cert,DeviceKey:deviceAKey,DeviceEpoch:state.Epoch);
            VpnDevices.VerifyOperation(db,operation);
            var reset=VpnDevices.Access(db,savedClient,null,"unbind-device");
            Assert(reset.Key is null&&reset.Epoch!=state.Epoch,"Unbind retained old device authorization");
            var staleSnapshot=Snapshot(replica);
            await replica.MergeState(Snapshot(db));
            await db.MergeState(staleSnapshot);
            await replica.MergeState(staleSnapshot);
            Assert(VpnDevices.Access(replica,savedClient,null,"state-device")==reset&&
                VpnDevices.Access(db,savedClient,null,"state-device")==reset&&
                !replica.HasDeviceEpoch(savedClient.Id,isolatedBinding.Epoch),
                "Reset did not converge or a stale replica restored the old binding");
            try{VpnDevices.VerifyOperation(db,operation);throw new Exception("Old session survived unbind");}catch(UnauthorizedAccessException){}
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"stats",Target:self))).Name=="vpn-device-denied","Revoked session did not receive explicit deauthorization");
            var rebound=VpnDevices.Access(db,savedClient,deviceBKey,"bind-device");
            Assert(rebound.Key==deviceBKey&&rebound.Epoch!=reset.Epoch,"New device did not bind after unbind");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"))).Name=="vpn-device-denied","Old device retained access after rebinding");
            VpnDevices.Access(db,savedClient,null,"unbind-device");
            VpnDevices.Access(db,savedClient,deviceAKey,"bind-device");
            try{VpnDevices.VerifyOperation(db,operation);throw new Exception("Old epoch survived rebinding to the same device");}catch(UnauthorizedAccessException){}
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"stats",Target:self,DeviceEpoch:state.Epoch))).Name=="vpn-device-denied","Old epoch fetched statistics after rebind");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"ensure",Target:self,DeviceEpoch:state.Epoch))).Name=="vpn-device-denied","Old session refreshed itself after unbind");
            var race=await Task.WhenAll(new[]{deviceAKey,deviceBKey}.Select(key=>Task.Run(()=>{
                using var connection=new Store(Path.Combine(directory,"pnt.db"));
                try{connection.DeviceAccess("0123456789abcdef",key,"bind-device");return true;}catch(UnauthorizedAccessException){return false;}
            })));
            Assert(race.Count(won=>won)==1,"Two simultaneous devices both acquired the same profile");
            using(var reopened=new Store(Path.Combine(directory,"pnt.db")))
                Assert(reopened.DeviceAccess(profile.ClientId,deviceAKey,"check-device").Key==deviceAKey,"Binding lost on database reopen");

            Assert((await Request(new Message("vpn-client",self,Name:"catalog"))).Type=="error","Forged client ID accepted");
            Assert((await Request(new Message("exec",profile.ClientId,Target:self,Command:"echo forbidden"))).Type=="error","Client obtained member privileges");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"exec",Target:self))).Type=="error","Client API accepted exec");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"inventory",Target:self))).Type=="error","Unprivileged VPN client obtained installation inventory");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"clients",Target:self))).Type=="error","Unprivileged VPN client obtained other clients' statistics");
            var client=db.VpnClients().Single();db.PutVpn(client with{Servers=[],Version=client.Version+1});
            VpnControl.Merge(db,new Message("sync",VpnClients:[client with{Cert=new string('0',64),Version=client.Version+10}]));
            Assert(db.VpnClients().Single().Cert==client.Cert,"Client certificate changed through replication");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"))).VpnServers?.Length==0,"Denied server remains visible");
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"ensure",Target:self))).Type=="error","Denied server issued a VPN profile");
            db.PutVpn(client with{Removed=true,Version=client.Version+2});
            Assert((await Request(new Message("vpn-client",profile.ClientId,Name:"catalog"))).Type=="error","Revoked client authenticated");
            db.PutVpn(client with{Version=client.Version+3});Assert(db.VpnClients().Single().Removed,"Revoked client resurrected");
            await using var memory=new MemoryStream();
            var bytes=Enumerable.Range(0,65000).Select(i=>(byte)i).ToArray();
            await VpnDatagrams.Write(memory,bytes,default);await VpnDatagrams.Write(memory,new byte[]{7,8},default);memory.Position=0;
            Assert((await VpnDatagrams.Read(memory,default)).SequenceEqual(bytes),"Large UDP packet corrupted");
            Assert((await VpnDatagrams.Read(memory,default)).SequenceEqual(new byte[]{7,8}),"UDP packet boundaries lost");
            using(var unnegotiated=new MemoryStream(new byte[]{0,0}))
            {
                try{await VpnDatagrams.Read(unnegotiated,default);throw new Exception("Legacy tunnel accepted a heartbeat frame");}catch(IOException){}
            }
            using var echo=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
            var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
            try
            {
                using var input=new TcpClient();var accepting=listener.AcceptTcpClientAsync();await input.ConnectAsync(IPAddress.Loopback,((IPEndPoint)listener.LocalEndpoint).Port);
                using var exit=await accepting;using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var sessionAllowed=true;
                var exiting=VpnDatagrams.Exit(exit.GetStream(),"127.0.0.1",((IPEndPoint)echo.Client.LocalEndPoint!).Port,()=>sessionAllowed,stop.Token);
                await VpnDatagrams.Write(input.GetStream(),Encoding.UTF8.GetBytes("through-pnt"),stop.Token);
                var packet=await echo.ReceiveAsync(stop.Token);await echo.SendAsync(packet.Buffer,packet.RemoteEndPoint,stop.Token);
                Assert(Encoding.UTF8.GetString(await VpnDatagrams.Read(input.GetStream(),stop.Token))=="through-pnt","UDP tunnel roundtrip failed");
                sessionAllowed=false;await Task.Delay(1100);
                await VpnDatagrams.Write(input.GetStream(),new byte[]{9},stop.Token);
                try{await exiting.WaitAsync(stop.Token);throw new Exception("Deauthorized transport remained open");}catch(UnauthorizedAccessException){}
                Assert(!echo.Client.Poll(1000,SelectMode.SelectRead),"Deauthorized transport forwarded a packet");
                stop.Cancel();
            }
            finally{listener.Stop();}
            using var heartbeatListener=new TcpListener(IPAddress.Loopback,0);heartbeatListener.Start();
            using(var input=new TcpClient())
            {
                var accepting=heartbeatListener.AcceptTcpClientAsync();await input.ConnectAsync(IPAddress.Loopback,((IPEndPoint)heartbeatListener.LocalEndpoint).Port);
                using var exit=await accepting;using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var activity=0;
                var exiting=VpnDatagrams.Exit(exit.GetStream(),"127.0.0.1",((IPEndPoint)echo.Client.LocalEndPoint!).Port,()=>true,stop.Token,()=>activity++,true);
                await VpnDatagrams.WriteFrame(input.GetStream(),new VpnDatagrams.Frame(0,[]),stop.Token);
                var pong=await VpnDatagrams.ReadFrame(input.GetStream(),stop.Token,true);
                Assert(pong.Size==ushort.MaxValue&&activity==0&&!echo.Client.Poll(1000,SelectMode.SelectRead),"Heartbeat leaked into VPN traffic or activity");
                await VpnDatagrams.Write(input.GetStream(),new byte[]{4,5},stop.Token);
                var packet=await echo.ReceiveAsync(stop.Token);await echo.SendAsync(packet.Buffer,packet.RemoteEndPoint,stop.Token);
                Assert((await VpnDatagrams.ReadFrame(input.GetStream(),stop.Token,true)).Data.SequenceEqual(new byte[]{4,5}),"Data framing broke after heartbeat");
                var echoes=Task.Run(async()=>
                {
                    for(var i=0;i<10;i++){var received=await echo.ReceiveAsync(stop.Token);await echo.SendAsync(received.Buffer,received.RemoteEndPoint,stop.Token);}
                });
                for(var i=0;i<10;i++)
                {
                    await VpnDatagrams.Write(input.GetStream(),new byte[]{(byte)i},stop.Token);
                    await VpnDatagrams.WriteFrame(input.GetStream(),new VpnDatagrams.Frame(0,[]),stop.Token);
                }
                var dataFrames=0;var heartbeats=0;
                for(var i=0;i<20;i++)
                {
                    var frame=await VpnDatagrams.ReadFrame(input.GetStream(),stop.Token,true);
                    if(frame.Size==ushort.MaxValue)heartbeats++;
                    else{Assert(frame.Data.Length==1&&frame.Data[0]==dataFrames,"Concurrent heartbeat and data writes interleaved");dataFrames++;}
                }
                Assert(dataFrames==10&&heartbeats==10,"Heartbeat/data frames were lost");await echoes;
                stop.Cancel();try{await exiting;}catch(OperationCanceledException){}
            }
            Console.WriteLine("PASS: challenge proof, copied-profile rejection, atomic first bind, unbind/session revocation, device rebind, repeatable encrypted profile exports, cross-node export, no-clobber output, signed profiles, client identity, ACL catalog, member isolation, revoke tombstones, UDP framing and real UDP roundtrip.");
        }
        finally{service.Stop();await running;}
    }

    static async Task CheckLoadSamples()
    {
        const string Node = "0123456789abcdef";
        var now = App.Now;
        NodeMetricsResult Ready(params NodeMetricSample[] samples) => new("ready", samples, []);

        var snapshot = Ready(new(now - 15_000, 100, 99, 100, null),
            new(now - 10_000, 30, 90, 100, null), new(now - 5_000, 60, 90, 100, null), new(now, 45, 65, 100, null));
        Assert(VpnLoad.FromSnapshot(Node, snapshot, now) == new VpnLoadSample(Node, 65, now),
            "VPN exit load did not choose the busiest current resource");
        Assert(VpnLoad.FromSnapshot(Node, Ready(new(now - 5_000, 31, null, null, null), new(now, 44, null, null, null)), now)?.Percent == 38,
            "VPN exit load did not smooth CPU when RAM measurements were unavailable");
        Assert(VpnLoad.FromSnapshot(Node, Ready(new NodeMetricSample(now, null, 0, 100, null)), now)?.Percent == 0,
            "Valid zero load was confused with missing metrics");
        Assert(VpnLoad.FromSnapshot(Node, Ready(new NodeMetricSample(now, null, null, null, null)), now) is null &&
            VpnLoad.FromSnapshot(Node, Ready(new NodeMetricSample(now - 15_000, 50, 50, 100, null)), now) is null &&
            VpnLoad.FromSnapshot(Node, Ready(new NodeMetricSample(now + 5_001, 50, 50, 100, null)), now) is null,
            "Missing, stale or future load was reported as current");

        var cgroup = NodeMetrics.ReadCgroupV2(["0::/"], ["1 2 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup rw"],
            true, 2, path => Path.GetFileName(path) switch
            {
                "memory.max" => "1000",
                "memory.current" => "1000",
                "memory.stat" => "anon 400\nfile 600\ninactive_file 600",
                _ => null
            });
        Assert(cgroup.MemoryUsed == 400 && cgroup.MemoryLimit == 1000,
            "Reclaimable container file cache was counted as used RAM");

        var values = await VpnLoad.ReadCatalog([Node, "offline", "invalid", "failed"], async (node, token) =>
        {
            if (node == "offline") await Task.Delay(Timeout.InfiniteTimeSpan, token);
            if (node == "failed") throw new IOException("The sensor connection closed.");
            return new VpnLoadSample(node, node == "invalid" ? 101 : 65, App.Now);
        }, CancellationToken.None);
        Assert(values is [{ Percent: 65 } value] && value.Node == Node,
            "An offline or invalid exit hid fresh measurements in the catalog");
    }

    static async Task CheckVpnAuditGate(Store db, X509Certificate2 identity, string self)
    {
        const string leaseKey = "coordinator:local-rollout";
        var lease = new LocalCoordinatorRollout(Guid.NewGuid(), 1, Guid.NewGuid(), new string('a', 40),
            "linux-x64-debian13", new string('b', 64), new string('c', 40), CoordinatorRolloutRuntime.AuditUpdate, true, false);
        db.WriteCoordinatorRolloutNode(leaseKey, JsonSerializer.Serialize(lease, App.Json));
        var runtime = new CoordinatorRolloutRuntime(db, identity);
        var current = db.VpnServers().Single();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        async Task<Message?> Call(string action, CoordinatorRolloutRuntime? gate)
        {
            using var response = new MemoryStream();
            var request = new Message("vpn-admin", Id: self, Target: self, RequestId: Guid.NewGuid().ToString("N"),
                VpnPayload: JsonSerializer.Serialize(new VpnOperation(action), App.Json),
                VpnServers: [current with { Name = "Unsafe during update", Version = current.Version + 1 }]);
            await VpnControl.Execute(db, identity, response, request, timeout.Token, rollout: gate);
            response.Position = 0;
            return await Peer.Read(response, timeout.Token);
        }

        foreach (var action in new[] { "ensure", "udp", "start", "stop", "restart", "reconcile", "reset-device" })
        {
            Assert(await Call(action, runtime) is { Type: "error", Name: "audit-update", Error: CoordinatorRolloutRuntime.UpdatingVpn },
                $"{action} could reach the VPN provider while update audit was active");
        }
        Assert(await Call("restart", null) is { Type: "error", Name: "audit-update" },
            "An administrative endpoint without a runtime object bypassed the persisted VPN audit");
        Assert(await Call("usage", runtime) is { Type: "vpn-result" } && db.VpnServers().Single() == current,
            "Read-only VPN usage was unavailable or merged incoming settings during update audit");
        try { VpnControl.DemandRuntimeAvailable(db); throw new Exception("A local VPN control operation bypassed audit"); }
        catch (VpnAuditUpdateException) { }

        Task waiting;
        using (var runningProvider = new FileStream(db.VpnRuntimeLockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            waiting = VpnControl.WaitForRuntimeChanges(db, timeout.Token);
            Assert(!waiting.IsCompleted, "The update barrier did not wait for an active VPN provider operation");
        }
        await waiting;
        db.WriteCoordinatorRolloutNode(leaseKey, JsonSerializer.Serialize(lease with
            { Mode = CoordinatorRolloutRuntime.AuditAdministrator, Restricted = false }, App.Json));
        VpnControl.DemandRuntimeAvailable(db);
        db.WriteCoordinatorRolloutNode(leaseKey, "null");
        foreach (var action in new[] { "start", "stop", "restart", "reconcile", "unbind-device", "reset-device" })
            Assert(await Call(action, null) is { Type: "error", Error: "Изменение VPN выполняется по поручению координатора PNT." },
                $"The legacy VPN request could still execute {action}");
        Assert(db.VpnServers().Single() == current, "A direct VPN mutation merged unauthorized configuration");
        foreach (var selection in new[] { "new; hostname", "2f52c32222fc1234c4ff122a\n", "../etc/host", "F2393222222AAAAABC49AAA0" })
        {
            try
            {
                await VpnControl.ApplyCoordinatedInstall(db, JsonSerializer.SerializeToElement(new VpnInstallSelection(selection), App.Json), timeout.Token);
                throw new Exception("The typed VPN installer accepted an invalid selection");
            }
            catch (ArgumentException) { }
        }
        Console.WriteLine("PASS: VPN audit preserves usage, rejects provider changes and waits for the current VPN operation");
    }
}
