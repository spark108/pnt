using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Pnt;

static class FtpChecks
{
    sealed record LegacyJournalOperation(StorageJournalChange Change, byte[] Proof);

    static void Assert(bool value,string text){if(!value)throw new Exception(text);}
    static async Task Denied(Func<Task> action,string text){try{await action();}catch(IOException){return;}throw new Exception(text);}
    static string Portable(string path)=>OperatingSystem.IsWindows()?"/"+path.Replace(":","").Replace('\\','/'):path;

    static async Task CheckManagedFtps(string directory, Store db, X509Certificate2 identity, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(30));
        token = budget.Token;
        var node = Certificate.Id(identity);
        var data = Directory.CreateDirectory(Path.Combine(directory, "ftps-ca")).FullName;
        var names = new[] { "localhost" };
        using var ca = PntPkiAuthority.Open(data);
        using var root = X509Certificate2.CreateFromPem(ca.RootPem);
        const string profile = "ftps";
        var request = PntPkiCrypto.CreateRequest(data, node, profile, names);
        var now = DateTimeOffset.UtcNow;
        var first = ca.Issue(node, profile, request, names, now);
        var second = ca.Issue(node, profile, request, names, now.AddSeconds(1));
        SslStreamCertificateContext Context(PntPkiLeaf leaf) =>
            PntPkiCrypto.OpenEndpoint(data, node, profile, leaf, ca.RootPem, ca.RootFingerprint, names, now);

        SslStreamCertificateContext? active = null;
        string? revoked = null;
        var gateway = new FtpGateway(db, identity, 0, 49332, 49349)
        {
            PkiRequired = () => true,
            PkiCertificate = () => Volatile.Read(ref active),
            PkiCertificateUsable = context => context.TargetCertificate.SerialNumber != Volatile.Read(ref revoked)
        };
        try
        {
            await gateway.Refresh();
            Assert(string.IsNullOrEmpty(db.Get(FtpGateway.CertificateStatusKey)),
                "Pending FTPS advertised a transport certificate as the service certificate.");
            using var firstClient = new TcpClient();
            await firstClient.ConnectAsync(IPAddress.Loopback, gateway.ListeningPort, token);
            var wire = firstClient.GetStream();
            Assert((await Line(wire)).StartsWith("220 ", StringComparison.Ordinal), "Managed FTPS banner missing.");
            Assert((await Command(wire, "AUTH TLS")).StartsWith("431 ", StringComparison.Ordinal),
                "Managed FTPS offered a fallback TLS certificate while waiting for issuance.");

            Volatile.Write(ref active, Context(first));
            await gateway.Refresh();
            Assert(db.Get(FtpGateway.CertificateStatusKey) == Certificate.Fingerprint(active!.TargetCertificate),
                "FTPS status did not publish the digest of its current certificate.");
            using var firstControl = await Authenticate(wire, first.Serial);
            Assert((await Command(firstControl, "USER admin")).StartsWith("331 ", StringComparison.Ordinal), "FTPS USER failed.");
            Assert((await Command(firstControl, "PASS ftp-test-password")).StartsWith("230 ", StringComparison.Ordinal), "FTPS PASS failed.");
            Assert((await Command(firstControl, "PBSZ 0")).StartsWith("200 ", StringComparison.Ordinal) &&
                (await Command(firstControl, "PROT P")).StartsWith("200 ", StringComparison.Ordinal), "FTPS data protection unavailable.");

            Volatile.Write(ref active, Context(second));
            await gateway.Refresh();
            Assert(db.Get(FtpGateway.CertificateStatusKey) == Certificate.Fingerprint(active!.TargetCertificate),
                "FTPS status kept the fingerprint of the previous certificate.");
            using var secondClient = new TcpClient();
            await secondClient.ConnectAsync(IPAddress.Loopback, gateway.ListeningPort, token);
            var nextWire = secondClient.GetStream();
            Assert((await Line(nextWire)).StartsWith("220 ", StringComparison.Ordinal), "FTPS did not accept a new control connection after rotation.");
            using var secondControl = await Authenticate(nextWire, second.Serial);

            var passive = await Command(firstControl, "EPSV");
            var address = passive.Split('|');
            Assert(passive.StartsWith("229 ", StringComparison.Ordinal) && address.Length == 5, "EPSV was not advertised.");
            using var dataClient = new TcpClient();
            await dataClient.ConnectAsync(IPAddress.Loopback, int.Parse(address[3], System.Globalization.CultureInfo.InvariantCulture), token);
            Assert((await Command(firstControl, "NLST")).StartsWith("150 ", StringComparison.Ordinal), "FTPS data channel did not open.");
            using (var protectedData = new SslStream(dataClient.GetStream()))
            using (var listing = new MemoryStream())
            {
                await protectedData.AuthenticateAsClientAsync(ClientOptions(first.Serial), token);
                await protectedData.CopyToAsync(listing, token);
                Assert(listing.Length > 0, "Protected FTPS listing was empty.");
            }
            Assert((await Line(firstControl)).StartsWith("226 ", StringComparison.Ordinal), "FTPS did not complete the protected data transfer.");

            Volatile.Write(ref revoked, first.Serial);
            Assert((await Command(firstControl, "NOOP")).StartsWith("421 ", StringComparison.Ordinal),
                "An existing FTPS session continued using a revoked certificate.");
            Assert((await Command(secondControl, "NOOP")).StartsWith("200 ", StringComparison.Ordinal),
                "FTPS rejected a currently valid replacement certificate.");
            Console.WriteLine("PASS: FTPS uses directly root-signed certificates on control and data connections, rotates them and rejects revoked sessions.");
        }
        finally { await gateway.Stop(); }

        async Task<string> Command(Stream stream, string command)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(command + "\r\n"), token);
            return await Line(stream);
        }

        async Task<string> Line(Stream stream)
        {
            var reply = new StringBuilder();
            var value = new byte[1];
            while (await stream.ReadAsync(value, token) > 0 && value[0] != '\n') reply.Append((char)value[0]);
            return reply.ToString().TrimEnd('\r');
        }

        async Task<SslStream> Authenticate(Stream stream, string serial)
        {
            Assert((await Command(stream, "AUTH TLS")).StartsWith("234 ", StringComparison.Ordinal), "Managed FTPS AUTH TLS failed.");
            var secure = new SslStream(stream);
            try
            {
                await secure.AuthenticateAsClientAsync(ClientOptions(serial), token);
                return secure;
            }
            catch { secure.Dispose(); throw; }
        }

        SslClientAuthenticationOptions ClientOptions(string serial) => new()
        {
            TargetHost = "localhost",
            AllowTlsResume = false,
            CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { root },
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            },
            RemoteCertificateValidationCallback = (_, presented, chain, errors) =>
                errors == SslPolicyErrors.None && presented?.GetSerialNumberString() == serial &&
                chain is { ChainElements.Count: 2 } && chain.ChainElements[1].Certificate.RawData.AsSpan().SequenceEqual(root.RawData)
        };
    }

    sealed class BreakStream(byte[] bytes,Action cut):MemoryStream(bytes)
    {
        bool broken;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken token=default)
        {if(!broken&&Position>=2*FileService.BlockSize){broken=true;cut();}return base.ReadAsync(buffer,token);}
    }
    public static async Task Main()
    {
        var directory=Path.Combine(Path.GetTempPath(),"pnt-ftp-check-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(directory);
        Environment.SetEnvironmentVariable("PNT_DATA_DIR",directory);Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL","0");Environment.SetEnvironmentVariable("PNT_DISABLE_QUIC","1");
        var certs=Enumerable.Range(0,4).Select(i=>Certificate.Load(Path.Combine(directory,i+".pfx"))).ToArray();var ids=certs.Select(Certificate.Id).ToArray();var config=new FtpConfig(Guid.NewGuid().ToString("N"),true,App.Now);
        const string cluster = "953B685F9341AA767D715102DEA86628";
        var stores=Enumerable.Range(0,4).Select(own=>
        {
            var db=new Store(Path.Combine(directory,own+".db"));db.Set("self",ids[own]);db.Set("cluster",cluster);db.Set("key_hash",Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("ftp-test-password"))));db.PutFtp(config);
            for(var i=0;i<4;i++)db.Put(new Node(ids[i],"Узел "+i,"unreachable invalid host",Certificate.Fingerprint(certs[i]),App.Now,BehindNat:i==2,Platform:App.Platform));return db;
        }).ToArray();
        var storagePath=Directory.CreateDirectory(Path.Combine(directory,"storage-node")).FullName;
        var otherStoragePath=Directory.CreateDirectory(Path.Combine(directory,"storage-peer")).FullName;
        using var storage=new StorageControl(storagePath,ids[2],certs[2]);
        using var otherStorage=new StorageControl(otherStoragePath,ids[0],certs[0]);
        var services=stores.Select((db,i)=>new Service(db,certs[i],0){Storage=i==2?storage:i==0?otherStorage:null}).ToArray();var links=new List<Task>();
        var register=typeof(Service).GetMethod("RegisterMultiplex",BindingFlags.NonPublic|BindingFlags.Instance)!;foreach(var service in services)register.Invoke(service,null);
        async Task Link(int left,int right)
        {
            using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();var accepted=listener.AcceptTcpClientAsync();
            var outgoing=Peer.ConnectRaw("127.0.0.1",Certificate.Fingerprint(certs[right]),certs[left],port:((IPEndPoint)listener.LocalEndpoint).Port);
            var socket=await accepted;links.Add(Task.Run(async()=>{try{await (Task)typeof(Service).GetMethod("Handle",BindingFlags.NonPublic|BindingFlags.Instance)!.Invoke(services[right],[socket])!;}catch{socket.Dispose();}}));
            var peer=await outgoing;await Peer.Send(peer.Stream,new("mux",ids[left],Name:"service"));Assert((await Peer.Read(peer.Stream))?.Type=="mux-ready","Mux not accepted");links.Add(MultiplexPool.Adopt(peer,ids[left]));
        }
        void Routes()=>stores[0].ChangeRoutes(ids[2],_=>[new(ids[2],[ids[0],ids[1],ids[2]],10,App.Now,1,0,1,true),new(ids[2],[ids[0],ids[3],ids[2]],20,App.Now,1,0,1)]);
        using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(150));
        var gateway=new FtpGateway(stores[0],certs[0],0,49300,49331);
        async Task CheckStorage()
        {
            var volume=Directory.CreateDirectory(Path.Combine(directory,"storage-volume")).FullName;
            using(var disk=StorageDisk.Open(volume))
                if(!disk.SupportsBlocks){Console.WriteLine("SKIP: routed Storage test needs a supported data volume.");return;}
            var sourceVolume=await AddVolume(storage,storagePath,volume);
            var content=RandomNumberGenerator.GetBytes(19_500);
            var version=storage.UseFiles(files=>files.Write("general","/relay.bin",new MemoryStream(content),null,stop.Token)
                .GetAwaiter().GetResult(),stop.Token);
            var waiting=await VolumeMode(storage,storagePath,sourceVolume,new StorageNetwork(stores[2],certs[2]));
            var waitingVolume=storage.VolumeStatus(stop.Token).Volumes.Single();
            Assert(waiting?.Error is null && waitingVolume.State==StorageVolumeMode.Draining && waitingVolume.Remaining==1,
                "A volume with a unique block and no destination must keep the block readable in draining mode");
            var resumed=await VolumeMode(storage,storagePath,sourceVolume,new StorageNetwork(stores[2],certs[2]),"read-write");
            Assert(resumed?.Error is null && storage.VolumeStatus(stop.Token).Volumes.Single().Mode==StorageVolumeMode.ReadWrite,
                "A manual cancellation did not reopen the pending volume");
            var hash=Convert.ToHexStringLower(SHA256.HashData(content));
            var caller=new StorageNetwork(stores[0],certs[0]);
            await Denied(()=>caller.Probe(ids[2],stop.Token),"Unadmitted Storage peer accepted");
            storage.UseFiles(files=>{files.AllowPeer(ids[0],"general",true);return true;},stop.Token);
            var info=await caller.Probe(ids[2],stop.Token);
            Assert(info.Areas is [{ Name:"general" }],"Storage advertised unauthorized areas");
            var area=info.Areas[0].Id;
            var found=await caller.Locate(ids[2],area,version.Id,[hash,new string('0',64)],stop.Token);
            Assert(found.SequenceEqual(new[]{hash}),"Storage inventory advertised a nonexistent block");
            Assert((await caller.Download(ids[2],area,version.Id,hash,stop.Token)).SequenceEqual(content),"Routed Storage block changed");
            await Denied(()=>caller.Download(ids[2],area,Guid.NewGuid(),hash,stop.Token),"Storage served a block outside the version");
            await Denied(()=>caller.Download(ids[2],StorageMetadata.SystemArea,version.Id,hash,stop.Token),"Storage served an unauthorized area");
            storage.UseFiles(files=>{files.AllowPeer(ids[0],"general",false);return true;},stop.Token);
            await Denied(()=>caller.Download(ids[2],area,version.Id,hash,stop.Token),"Revoked Storage peer accepted");
            Console.WriteLine("PASS: signed Storage discovery, inventory, block download and revocation across a PNT relay.");

            storage.UseFiles(files=>{files.AllowPeer(ids[0],"general",true,sync:true);return true;},stop.Token);
            otherStorage.UseFiles(files=>{files.AllowPeer(ids[2],"general",true,sync:true);return true;},stop.Token);
            stores[2].ChangeRoutes(ids[0],_=>[new(ids[0],[ids[2],ids[1],ids[0]],10,App.Now,1,0,1,true)]);
            var reverse=new StorageNetwork(stores[2],certs[2]);
            await Synchronize(caller,otherStorage,ids[2],true);
            await Synchronize(caller,otherStorage,ids[2],false);
            var read=otherStorage.UseFiles(files=>files.Open("general","/relay.bin"),stop.Token);
            using(var recovered=new MemoryStream())
            {
                var reader=otherStorage.UseFiles(files=>files.ReadDistributed(read,5,29,caller,stop.Token),stop.Token);
                await foreach(var part in reader) await recovered.WriteAsync(part,stop.Token);
                Assert(recovered.ToArray().SequenceEqual(content.AsSpan(5,29).ToArray()),"Distributed range did not use original block holder");
            }

            var remotePayload=RandomNumberGenerator.GetBytes(5*1024*1024+13);
            await otherStorage.UseFilesAsync(files=>files.Write("general","/remote-only.bin",new MemoryStream(remotePayload),null,stop.Token,caller),stop.Token);
            var remoteRead=otherStorage.UseFiles(files=>files.Open("general","/remote-only.bin"),stop.Token);
            var remoteFile = otherStorage.UseFiles(files => files.Stat("general", "/remote-only.bin"), stop.Token);
            var placement = WindowsStorageProperties.Execute(otherStorage, caller, info.Areas[0], remoteFile, "info", false, stop.Token);
            Assert(placement.Contains("На этом узле\t0 %\n", StringComparison.Ordinal) &&
                placement.Contains("Отказоустойчивость\t0,00\n", StringComparison.Ordinal),
                "A file stored only on one remote node has no local data or tolerance for node failures");
            var blockPage = WindowsStorageProperties.Execute(otherStorage, caller, info.Areas[0], remoteFile, "blocks\t0", false, stop.Token);
            Assert(blockPage.Split('\n', StringSplitOptions.RemoveEmptyEntries).Skip(1).ToArray() is { Length: > 0 } rows &&
                rows.All(row => row.Split('\t') is [_, _, _, "—", var peer, "1"] && peer == ids[2]),
                "The block page did not count the single remote holder for each block");
            using(var recovered=new MemoryStream())
            {
                var reader=otherStorage.UseFiles(files=>files.ReadDistributed(remoteRead,0,null,caller,stop.Token),stop.Token);
                await foreach(var part in reader) await recovered.WriteAsync(part,stop.Token);
                Assert(recovered.ToArray().SequenceEqual(remotePayload),"Write through a zero-capacity coordinator was not readable before synchronization");
            }

            var changed=await otherStorage.UseFilesAsync(files=>files.Write("general","/remote-only.bin",new MemoryStream([42]),
                remoteRead.Version.Id,stop.Token,caller),stop.Token);
            var rollback=await otherStorage.UseFilesAsync(files=>files.RestoreDistributed("general",remoteRead.Version.Id,
                "/remote-only.bin",caller,stop.Token),stop.Token);
            Assert(rollback.Size==remotePayload.Length && rollback.Parents.SequenceEqual(new[]{changed.Id}),
                "Rollback did not publish a new version using remote blocks");

            await AddVolume(otherStorage,otherStoragePath,Directory.CreateDirectory(Path.Combine(directory,"other-volume")).FullName);
            var restoredFile=otherStorage.UseFiles(files=>files.Stat("general","/remote-only.bin"),stop.Token);
            var restoredBlocks=otherStorage.UseFiles(files=>files.InspectBlocks(restoredFile.Entry.Id,rollback.Id,0),stop.Token);
            var firstBlock=restoredBlocks[0].Extent;
            await otherStorage.UseFilesAsync(files=>files.AcceptPlacement(ids[2],area,
                remotePayload.AsSpan((int)firstBlock.Offset,firstBlock.Length).ToArray(),stop.Token,caller),stop.Token);
            otherStorage.Attach(caller);
            var uniqueBlocks=restoredBlocks.Select(block=>block.Extent.Hash).Distinct().Count();
            var fractionalPlacement=WindowsStorageProperties.Execute(otherStorage,caller,info.Areas[0],restoredFile,"info",false,stop.Token);
            Assert(uniqueBlocks>1 && fractionalPlacement.Contains($"Отказоустойчивость\t0,{100/uniqueBlocks:D2}\n",StringComparison.Ordinal),
                "One additional stable copy must show fractional resilience in the file properties response");
            stores[0].ChangeNodePlacement(ids[2],ids[0]);
            try
            {
                var sameHostPlacement=WindowsStorageProperties.Execute(otherStorage,caller,info.Areas[0],restoredFile,"info",false,stop.Token);
                Assert(sameHostPlacement.Contains("Отказоустойчивость\t0,00\n",StringComparison.Ordinal),
                    "A parent and child must count as one independent group in the file properties response");
            }
            finally { stores[0].ChangeNodePlacement(ids[2],null); }

            var hotBytes=new byte[]{78,9,33,44};
            var hot=await storage.UseFilesAsync(files=>files.Write("general","/hot.bin",new MemoryStream(hotBytes),null,stop.Token),stop.Token);
            await caller.Sync(otherStorage,ids[2],stop.Token);
            var hotRead=otherStorage.UseFiles(files=>files.Open("general","/hot.bin"),stop.Token);
            for(var attempt=0;attempt<2;attempt++)
                await foreach(var part in otherStorage.UseFiles(files=>files.ReadDistributed(hotRead,0,null,caller,stop.Token),stop.Token))
                    Assert(part.Span.SequenceEqual(hotBytes),"Repeated read changed the file contents");
            var hotHash=Convert.ToHexStringLower(SHA256.HashData(hotBytes));
            Assert(await reverse.HasBlock(ids[0],area,hot.Id,hotHash,stop.Token) &&
                !await reverse.HasBlock(ids[0],area,hot.Id,hotHash,stop.Token,stable:true),
                "Repeated reads failed to cache a disposable local copy");
            Console.WriteLine("PASS: remote revision rollback and local on-demand replica placement.");
            gateway.Storage=new FtpStorage(otherStorage,caller);
            var repaired=await otherStorage.UseFilesAsync(files=>files.Replicate(caller,"general","/relay.bin",true,stop.Token),stop.Token);
            Assert(repaired is [{ Saved:1,Insufficient:0 }],"Storage failed to restore an independent replica");
            Assert((await caller.Sync(otherStorage,ids[2],stop.Token)).Single().Received==0,"Replication altered synchronized file metadata");
            using(var local=new MemoryStream())
            {
                foreach(var part in otherStorage.UseFiles(files=>files.Read(read,0,null,stop.Token),stop.Token)) local.Write(part.Span);
                Assert(local.ToArray().SequenceEqual(content),"Repaired replica was not durable locally");
            }

            Write(otherStorage,"different writer");
            Write(storage,"original writer");
            await Synchronize(caller,otherStorage,ids[2],true);
            await Synchronize(reverse,storage,ids[0],true);
            var a=otherStorage.UseFiles(files=>files.Stat("general","/relay.bin").Heads.Select(head=>head.Id).Order().ToArray(),stop.Token);
            var b=storage.UseFiles(files=>files.Stat("general","/relay.bin").Heads.Select(head=>head.Id).Order().ToArray(),stop.Token);
            Assert(a.Length==2 && a.SequenceEqual(b),"Concurrent versions did not converge");

            const string deleteEdit = "/delete-edit.bin";
            const string ordinaryDelete = "/ordinary-delete.bin";
            var shared = await storage.UseFilesAsync(files => files.Write("general", deleteEdit,
                new MemoryStream([1]), null, stop.Token), stop.Token);
            var deletedWithoutEdit = await storage.UseFilesAsync(files => files.Write("general", ordinaryDelete,
                new MemoryStream([2]), null, stop.Token), stop.Token);
            await Synchronize(caller, otherStorage, ids[2], true);
            await otherStorage.UseFilesAsync(files => files.Write("general", ordinaryDelete,
                new MemoryStream([4]), deletedWithoutEdit.Id, stop.Token), stop.Token);
            await Synchronize(reverse, storage, ids[0], true);
            StorageJournalCursor Latest(StorageControl core, string author) => core.UseFiles(files => files.SnapshotFrontier(area)
                .Single(cursor => cursor.Author == author), stop.Token);
            StorageJournalOperation LastOperation(StorageControl core, StorageJournalCursor cursor) => core.UseFiles(files =>
                files.SnapshotPage(area, cursor with { Sequence = cursor.Sequence - 1 }).Records.Single(), stop.Token);
            storage.UseFiles(files =>
            {
                for (var index = 0; index < 4; index++) files.Mkdir("general", "/deletion-clock-" + index);
                files.Remove("general", deleteEdit, false);
                return true;
            }, stop.Token);
            var edited = await otherStorage.UseFilesAsync(files => files.Write("general", deleteEdit,
                new MemoryStream([3, 5, 8]), shared.Id, stop.Token), stop.Token);
            var deletion = LastOperation(storage, Latest(storage, ids[2]));
            var edit = LastOperation(otherStorage, Latest(otherStorage, ids[0]));
            Assert(deletion.Change.Entry?.Id == shared.File && edit.Change.Version?.Id == edited.Id &&
                edit.Change.Clock < deletion.Change.Clock && deletion.Deletion is not null,
                "Expected a lower-clock edit than the concurrent signed deletion");
            var legacyDeletion = JsonSerializer.Deserialize<LegacyJournalOperation>(JsonSerializer.Serialize(deletion, App.Json), App.Json)!;
            var oldMember = stores[0].Resolve(ids[2])!;
            var oldKey = certs[2].RawData;
            Assert(StorageJournal.Verify(new(legacyDeletion.Change, legacyDeletion.Proof), oldMember, oldKey),
                "A reader that ignores the deletion sidecar cannot verify the legacy operation");
            await Synchronize(caller, otherStorage, ids[2], true);
            await Synchronize(reverse, storage, ids[0], true);

            storage.UseFiles(files => { files.Remove("general", ordinaryDelete, false); return true; }, stop.Token);
            var observed = LastOperation(storage, Latest(storage, ids[2]));
            var forged = observed with { Deletion = observed.Deletion! with { Seen = [] } };
            Assert(StorageJournal.Verify(forged, oldMember, oldKey) && !StorageJournal.VerifyDeletion(forged, oldKey),
                "A forged causal context affected legacy verification or verified on its own");
            var imported = otherStorage.UseFiles(files => files.Import(area, ids[2], ids[2], [forged], oldKey), stop.Token);
            Assert(imported == 1 && LastOperation(otherStorage, observed.Change.Cursor).Deletion is null,
                "A forged causal context was retained with the valid deletion");
            var replay = otherStorage.UseFiles(files => files.Import(area, ids[2], ids[2], [observed, observed], oldKey), stop.Token);
            Assert(replay == 0 && LastOperation(otherStorage, observed.Change.Cursor).Deletion is { Seen.Length: > 0 },
                "An authenticated replay could not enrich a legacy deletion, or duplicated the base record");
            foreach (var core in new[] { storage, otherStorage })
            {
                var report = core.UseFiles(files => files.ReviewConflicts(), stop.Token);
                Assert(report.Files.Single(item => item.File == shared.File) is
                    { Kind: "deleted-and-edited", Versions: [var kept] } && kept == edited.Id &&
                    report.Files.All(item => item.File != deletedWithoutEdit.File),
                    "The signed journal did not distinguish an edit racing a deletion from a plain deletion");
                Assert(core.UseFiles(files => files.Versions("general", deleteEdit, deleted: true), stop.Token).Any(item => item.Id == edited.Id),
                    "The edit was lost from tombstoned history");
            }
            using (var response = new MemoryStream())
            {
                await storage.Serve(response, new Message(StorageControl.Request, Secret: StorageControl.ReadLocalAuthority(storagePath),
                    StoreData: System.Text.Json.JsonSerializer.SerializeToElement(new[] { "status" }, App.Json)), stop.Token);
                response.Position = 0;
                var status = (await Peer.Read(response))?.StoreData?.Deserialize<StorageStatus>(App.Json);
                Assert(status?.Conflicts?.Files.Any(item => item.File == shared.File) == true,
                    "Storage status RPC lost a retained edit from the conflict review");
            }
            var editedBlock = StorageBlockFile.Identify(area, [3, 5, 8]);
            Assert(!File.Exists(StorageBlockFile.Name(volume, editedBlock)), "The selected edit was already local to the resolver.");
            async Task<Message> ResolveOverCore(StorageNetwork? network)
            {
                using var stream = new MemoryStream();
                var args = new[] { "versions", "resolve", deleteEdit, "--use", edited.Id.ToString() };
                await storage.Serve(stream, new Message(StorageControl.Request, Secret: StorageControl.ReadLocalAuthority(storagePath),
                    StoreData: JsonSerializer.SerializeToElement(args, App.Json)), stop.Token, network);
                stream.Position = 0;
                return (await Peer.Read(stream))!;
            }
            var unavailable = await ResolveOverCore(null);
            Assert(unavailable.Error is not null && storage.UseFiles(files => files.ReviewConflicts().Files.Any(file => file.File == shared.File), stop.Token),
                "An unavailable selection changed the tombstone or marked the conflict resolved.");
            await Denied(() => storage.UseFilesAsync(files => files.ResolveDistributed("general", ordinaryDelete,
                deletedWithoutEdit.Id, reverse, stop.Token), stop.Token), "An ordinary deletion was treated as a conflict");
            var occupant = await storage.UseFilesAsync(files => files.Write("general", deleteEdit, new MemoryStream([7]), null, stop.Token), stop.Token);
            Assert((await ResolveOverCore(reverse)).Error is not null &&
                storage.UseFiles(files => files.Open("general", deleteEdit).Version.Id, stop.Token) == occupant.Id,
                "Conflict resolution overwrote an unrelated file using the old name.");
            storage.UseFiles(files => files.Move("general", deleteEdit, "/preserved-occupant.bin"), stop.Token);
            var resolved = await ResolveOverCore(reverse);
            var recoveredEdit = resolved.StoreData?.Deserialize<StorageVersion>(App.Json);
            Assert(resolved.Error is null && recoveredEdit is { Size: 3, Parents: [var sourceVersion] } && sourceVersion == edited.Id &&
                recoveredEdit.File != shared.File && File.Exists(StorageBlockFile.Name(volume, editedBlock)),
                "No restored file preserving the selected remote manifest was published: " + resolved.Error);
            await Synchronize(caller, otherStorage, ids[2], true);
            foreach (var core in new[] { storage, otherStorage })
            {
                var history = core.UseFiles(files => files.Versions("general", deleteEdit, deleted: false), stop.Token);
                Assert(history.Select(item => item.Id).ToHashSet().SetEquals([shared.Id, edited.Id, recoveredEdit!.Id]) &&
                    history.Single(item => item.Head).Id == recoveredEdit.Id &&
                    core.UseFiles(files => files.Open("general", deleteEdit, shared.Id).Version.Id, stop.Token) == shared.Id &&
                    core.UseFiles(files => files.ReviewConflicts().Files.All(item => item.File != shared.File), stop.Token),
                    "A replicated resolution lost prior history or left the deletion conflict open.");
            }
            Console.WriteLine("PASS: routed delete/edit conflict resolves a remote-only version, preserves and replicates history, and protects occupied paths.");

            storage.UseFiles(files=>{files.Mkdir("general","/one");files.Mkdir("general","/two");return true;},stop.Token);
            await Synchronize(caller,otherStorage,ids[2],true);
            otherStorage.UseFiles(files=>files.Move("general","/two","/one/two"),stop.Token);
            storage.UseFiles(files=>files.Move("general","/one","/two/one"),stop.Token);
            await Synchronize(caller,otherStorage,ids[2],true);
            await Synchronize(reverse,storage,ids[0],true);
            string[] Tree(StorageControl core)=>core.UseFiles(files=>files.List("general","/").Where(file=>file.Entry.Directory)
                .SelectMany(parent=>files.List("general","/"+parent.Entry.Name).Select(child=>parent.Entry.Name+"/"+child.Entry.Name)).ToArray(),stop.Token);
            var tree=Tree(storage);
            Assert(tree.Length==1 && tree.SequenceEqual(Tree(otherStorage)),"Concurrent directory moves caused a cycle or divergence");
            Console.WriteLine("PASS: signed journal synchronization, duplicate transfer, remote range, concurrent versions and cycle-free merge.");

            storage.UseFiles(files =>
            {
                files.Mkdir("general", "/priority-fixture");
                files.SetPriority("general", "/priority-fixture", StoragePriority.High);
                files.Mkdir("general", "/priority-fixture/subdirectory");
                return true;
            }, stop.Token);
            await Synchronize(caller,otherStorage,ids[2],true);
            Assert(caller.PriorityMetadataReady([new(ids[2], area)]) &&
                otherStorage.UseFiles(files => files.Priority("general", "/priority-fixture/subdirectory"), stop.Token)==StoragePriority.High,
                "A routed priority stream did not preserve the new directory's assigned priority");
            otherStorage.UseFiles(files => files.SetPriority("general", "/priority-fixture", StoragePriority.Low, recursive: true), stop.Token);
            await Synchronize(reverse,storage,ids[0],true);
            Assert(storage.UseFiles(files => files.Priority("general", "/priority-fixture/subdirectory"), stop.Token)==StoragePriority.Low,
                "A recursive priority change from another author did not propagate through the relay");
            await Synchronize(caller,otherStorage,ids[2],false);
            Console.WriteLine("PASS: routed priority inheritance, independent signed streams and recursive priority updates from another author.");

            using var snapshotResponse=new MemoryStream();
            var storageSecret=Convert.ToBase64String(await File.ReadAllBytesAsync(Path.Combine(storagePath,"storage","authority.key")));
            await storage.Serve(snapshotResponse,new Message(StorageControl.Request,Secret:storageSecret,
                StoreData:System.Text.Json.JsonSerializer.SerializeToElement(new[]{"sync","snapshot","-"})),stop.Token);
            snapshotResponse.Position=0;
            Assert((await Peer.Read(snapshotResponse))?.Type=="storage-local-ready","Snapshot stream was not started");
            using var snapshot=new MemoryStream();
            await new StorageFrames(snapshotResponse).CopyToAsync(snapshot,stop.Token);
            Assert((await Peer.Read(snapshotResponse)) is { Error:null },"Snapshot export failed");
            var restoreRoot=Directory.CreateDirectory(Path.Combine(directory,"storage-restored")).FullName;
            using var restored=new StorageControl(restoreRoot,ids[3],certs[3]);
            restored.UseFiles(files=>{files.AllowPeer(ids[0],"general",true,sync:true);files.AllowPeer(ids[2],"general",true,sync:true);return true;},stop.Token);
            var snapshotNetwork=new StorageNetwork(stores[3],certs[3]);
            var altered=snapshot.ToArray();
            altered[^2]=(byte)'!';
            try
            {
                await restored.UseFilesAsync(files=>StorageSnapshot.Restore(files,snapshotNetwork,new MemoryStream(altered),restoreRoot,stop.Token),stop.Token);
                throw new Exception("Storage accepted a damaged snapshot");
            }
            catch(Exception e) when(e is InvalidDataException or System.Text.Json.JsonException) { }
            Assert(restored.UseFiles(files=>files.List("general","/").Length,stop.Token)==0,"Damaged snapshot changed the live namespace");
            snapshot.Position=0;
            var applied=await restored.UseFilesAsync(files=>StorageSnapshot.Restore(files,snapshotNetwork,snapshot,restoreRoot,stop.Token),stop.Token);
            Assert(applied>0&&restored.UseFiles(files=>files.Stat("general","/relay.bin").Heads.Length,stop.Token)==2,
                "Verified snapshot did not recover the namespace and its conflicting heads");
            snapshot.Position=0;
            Assert(await restored.UseFilesAsync(files=>StorageSnapshot.Restore(files,snapshotNetwork,snapshot,restoreRoot,stop.Token),stop.Token)==0,
                "Replaying a snapshot duplicated metadata");
            Console.WriteLine("PASS: signed metadata snapshot, damaged archive rejection, restore and idempotent replay.");

            var cachePath=Directory.CreateDirectory(Path.Combine(directory,"bootstrap-cache")).FullName;
            using var bootstrapMembers=new Store(Path.Combine(directory,"bootstrap-members.db"));
            bootstrapMembers.Set("self",ids[0]);
            var cache=new ComponentCache(bootstrapMembers,certs[0],cachePath);
            cache.BindStorage(otherStorage);
            var revision=new string('a',40);
            var artifact=Path.Combine(directory,"bootstrap.bin");
            await File.WriteAllBytesAsync(artifact,content,stop.Token);
            var component=await cache.Publish("pnt-release-"+revision+"-linux-x64-debian12",artifact,stop.Token);
            Assert(await cache.MirrorBootstrappingComponents(stop.Token)==1,"Signed bootstrap component was not mirrored");
            File.Delete(Path.Combine(cachePath,component.Sha256+".blob"));
            var reopened=new ComponentCache(bootstrapMembers,certs[0],cachePath);
            reopened.BindStorage(otherStorage);
            Assert(await reopened.MirrorBootstrappingComponents(stop.Token)==0,"Restart duplicated a component version");
            using var componentResponse=new MemoryStream();
            await reopened.Serve(componentResponse,new Message(ComponentCache.Download,Host:component.Sha256),stop.Token);
            componentResponse.Position=0;
            Assert((await Peer.Read(componentResponse))?.Type=="component-data","Storage component was not served without the legacy blob");
            using var componentBytes=new MemoryStream();
            await componentResponse.CopyToAsync(componentBytes,stop.Token);
            Assert(componentBytes.ToArray().SequenceEqual(content),"The bootstrap component changed in Storage");
            Console.WriteLine("PASS: signed bootstrap component in system, reopen and download without the legacy blob.");

            var distributionName="pnt-release-"+revision+"-linux-x64-debian13-offline";
            var bytesBefore=otherStorage.UseFiles(files=>files.UniqueBytes(),stop.Token);
            CachedComponent signedDistribution;
            using(var distribution=new ComponentCache(stores[0],certs[0]))
            {
                distribution.BindStorage(otherStorage);
                signedDistribution=await distribution.Publish(distributionName,artifact,stop.Token);
                var record=otherStorage.UseFiles(files=>files.Distribution(distributionName,signedDistribution.Sha256),stop.Token);
                Assert(record?.Path.StartsWith(StorageFileSystem.DistributionRoot+"releases/",StringComparison.Ordinal)==true,
                    "Distribution is absent from the system area.");
                var legacyDirectory=Path.Combine(directory,"distribution-legacy");
                using var legacy=new ComponentCache(stores[0],certs[0],legacyDirectory);
                var old=await legacy.Publish("fixture-migrated-component",artifact,stop.Token);
                Assert(await distribution.MigrateDistribution(stop.Token,legacyDirectory)==1 && !Directory.EnumerateFiles(legacyDirectory).Any(),
                    "Verified legacy distribution was not retired after migration.");
                Assert(otherStorage.UseFiles(files=>files.Distribution(old.Name,old.Sha256),stop.Token) is not null,
                    "Legacy distribution was removed before the Storage copy was readable.");
            }
            using(var listener=new TcpListener(IPAddress.Loopback,0))
            {
                listener.Start();
                var port=((IPEndPoint)listener.LocalEndpoint).Port;
                var handle=typeof(Service).GetMethod("Handle",BindingFlags.NonPublic|BindingFlags.Instance)!;
                async Task AcceptStorage()
                {
                    using var socket=await listener.AcceptTcpClientAsync(stop.Token);
                    await (Task)handle.Invoke(services[0],[socket])!;
                }
                var upload=AcceptStorage();
                using(var input=new MemoryStream(content))
                    await StorageControl.PutDistribution(otherStoragePath,certs[0],signedDistribution,input,stop.Token,port);
                await upload;
                var download=AcceptStorage();
                using var result=new MemoryStream();
                var verified=await StorageControl.GetDistribution(otherStoragePath,certs[0],distributionName,null,
                    (_,input)=>input.CopyToAsync(result,stop.Token),stop.Token,port);
                await download;
                Assert(verified?.Sha256==signedDistribution.Sha256 && result.ToArray().SequenceEqual(content),
                    "Authenticated local distribution IPC did not return the committed bytes.");
            }
            string exported;
            var distributionRoot=Directory.CreateDirectory(Path.Combine(directory,"distribution-node")).FullName;
            var distributionVolume=Directory.CreateDirectory(Path.Combine(directory,"distribution-volume")).FullName;
            using var cloneStorage=new StorageControl(distributionRoot,ids[2],certs[2]);
            await AddVolume(cloneStorage,distributionRoot,distributionVolume);
            using(var distribution=new ComponentCache(stores[2],certs[2]))
            {
                distribution.BindStorage(cloneStorage);
                exported=await distribution.GetNamed(distributionName,stop.Token) ?? throw new IOException("Storage clone not found.");
                Assert((await File.ReadAllBytesAsync(exported,stop.Token)).SequenceEqual(content),"Routed clone changed distribution data.");
                Assert(cloneStorage.UseFiles(files=>files.Distribution(distributionName,signedDistribution.Sha256),stop.Token) is not null,
                    "Receiver did not store the clone in its system area.");
            }
            Assert(!File.Exists(exported),"Distribution export survived the transfer scope.");
            Assert(otherStorage.UseFiles(files=>files.UniqueBytes(),stop.Token)==bytesBefore,"A second name duplicated the physical distribution blocks.");
            using var webCoordinator = new Store(Path.Combine(directory, "web-coordinator.db"));
            using var webReceiver = new Store(Path.Combine(directory, "web-receiver.db"));
            webCoordinator.Set("self", ids[0]);
            webReceiver.Set("self", ids[2]);
            foreach (var webStore in new[] { webCoordinator, webReceiver })
            {
                webStore.Set("cluster", cluster);
                foreach (var member in stores[0].Nodes()) webStore.Put(member);
            }
            webReceiver.ChangeRoutes(ids[0], _ => [new(ids[0], [ids[2], ids[1], ids[0]], 10, App.Now, 1, 0, 1, true)]);
            var webAuthority = CoordinatorState.Bootstrap(webCoordinator, certs[0], revision);
            CoordinatorState.Import(webReceiver, webAuthority, ids[0]);
            otherStorage.CanPublishWebFiles = () => true;
            var webIndex = Encoding.UTF8.GetBytes("<html>PNT Storage web file</html>");
            await otherStorage.PublishWebFiles(revision, new Dictionary<string, byte[]>
                { ["index.html"] = webIndex, ["assets/acp.css"] = Encoding.UTF8.GetBytes("body {}") }, stop.Token);
            using (var receiver = new ComponentCache(webReceiver, certs[2]))
            {
                receiver.BindStorage(cloneStorage);
                Assert(await cloneStorage.ReadWebAsset(revision, "index.html", stop.Token) is null,
                    "The receiver had a web file before the first read.");
                var bytes = await receiver.FetchWebAsset(revision, "index.html", stop.Token);
                Assert(bytes is not null && bytes.SequenceEqual(webIndex), "The coordinator did not serve the authenticated web file.");
                Assert((await cloneStorage.ReadWebAsset(revision, "index.html", stop.Token))?.SequenceEqual(webIndex) == true &&
                    await cloneStorage.ReadWebAsset(revision, "assets/acp.css", stop.Token) is null,
                    "The requested file was not persisted or an unrequested file was fetched.");
                Assert(cloneStorage.UseFiles(files => files.Open("system", StorageFileSystem.ActiveWebRoot + "/index.html").Content is null,
                    stop.Token), "The replicated file is not backed by regular Storage blocks.");
                cloneStorage.WebAssetReader = (path, token) => receiver.FetchWebAsset(revision, path, token);
                using var css = new MemoryStream();
                var webFtp = new FtpStorage(cloneStorage, reverse);
                await webFtp.Transfer("system", StorageFileSystem.ActiveWebRoot + "/assets/acp.css", css, 0, upload: false, stop.Token);
                Assert(css.ToArray().AsSpan().SequenceEqual("body {}"u8) &&
                    await cloneStorage.ReadWebAsset(revision, "assets/acp.css", stop.Token) is not null,
                    "First FTPS read did not retain the requested web file.");
                cloneStorage.WebAssetReader = null;
            }
            Console.WriteLine("PASS: first routed web request copies a signed file into regular local Storage blocks.");
            Console.WriteLine("PASS: system distribution publication, authenticated routed clone, block deduplication and temporary export cleanup.");

            var evacuated=RandomNumberGenerator.GetBytes(40_001);
            var unique=await storage.UseFilesAsync(files=>files.Write("general","/evacuated.bin",new MemoryStream(evacuated),null,stop.Token),stop.Token);
            var uniqueHash=Convert.ToHexStringLower(SHA256.HashData(evacuated));
            var detached=await VolumeMode(storage,storagePath,sourceVolume,reverse);
            Assert(detached?.Error is null && storage.VolumeStatus(stop.Token).Volumes.Single().Mode==StorageVolumeMode.Offline,
                "Offline did not detach after remote placement: "+detached?.Error);
            var physicalBlock=new StorageBlockId(area,uniqueHash);
            Assert(!File.Exists(StorageBlockFile.Name(volume,physicalBlock)) &&
                (await caller.Download(ids[2],area,unique.Id,uniqueHash,stop.Token)).SequenceEqual(evacuated),
                "The migrated block was not readable through its original Storage node");
            await Synchronize(caller,otherStorage,ids[2],true);
            Assert(await reverse.HasBlock(ids[0],area,unique.Id,uniqueHash,stop.Token,stable:true),
                "The transfer did not create a stable verified copy on the destination node");
            Console.WriteLine("PASS: volume detachment waits without a destination, transfers, frees the source and preserves routed reads.");

            async Task<Message?> VolumeMode(StorageControl core,string root,Guid id,StorageNetwork network,string mode="offline")
            {
                using var response=new MemoryStream();
                var authority=Convert.ToBase64String(await File.ReadAllBytesAsync(Path.Combine(root,"storage","authority.key")));
                await core.Serve(response,new Message(StorageControl.Request,Secret:authority,
                    StoreData:System.Text.Json.JsonSerializer.SerializeToElement(new[]{"volume","mode",id.ToString(),mode})),stop.Token,network);
                response.Position=0;
                return await Peer.Read(response);
            }

            async Task<Guid> AddVolume(StorageControl core,string root,string path)
            {
                using var response=new MemoryStream();
                var authority=Convert.ToBase64String(await File.ReadAllBytesAsync(Path.Combine(root,"storage","authority.key")));
                await core.Serve(response,new Message(StorageControl.Request,Secret:authority,
                    StoreData:System.Text.Json.JsonSerializer.SerializeToElement(new[]{"volume","add",path})),stop.Token);
                response.Position=0;
                var reply=await Peer.Read(response);
                Assert(reply is { Error:null },"Storage volume was not added");
                return reply!.StoreData!.Value.GetProperty("id").GetGuid();
            }

            async Task Synchronize(StorageNetwork transport,StorageControl core,string target,bool changed)
            {
                var reply=(await transport.Sync(core,target,stop.Token)).Single();
                Assert(reply.Error is null,reply.Error??"Storage sync failed");
                Assert((reply.Received>0)==changed,"Unexpected count of synchronized records");
            }

            void Write(StorageControl core,string text)=>core.UseFiles(files=>files.Write("general","/relay.bin",
                new MemoryStream(Encoding.UTF8.GetBytes(text)),version.Id,stop.Token).GetAwaiter().GetResult(),stop.Token);
        }
        try
        {
            await CheckManagedFtps(directory, stores[0], certs[0], stop.Token);
            await Link(0,1);await Link(1,2);await Link(0,3);await Link(3,2);Routes();
            await CheckStorage();
            var db=stores[2];var target=Path.Combine(directory,"atomic.bin");await File.WriteAllTextAsync(target,"original");var path=Portable(target);var transfer=Guid.NewGuid().ToString("N");
            FileRequest Request(string op,long offset=0,int count=0,string? hash=null)=>new(op,path,Offset:offset,Count:count,Transfer:transfer,Hash:hash,Settings:config.Id);
            var payload=Encoding.UTF8.GetBytes("new-data");var digest=Convert.ToHexString(SHA256.HashData(payload));
            await FileService.Execute(db,Request("begin"),null,stop.Token);
            await Denied(async()=>{await FileService.Execute(db,Request("write",0,payload.Length,"bad"),payload,stop.Token);},"Bad checksum accepted");
            await FileService.Execute(db,Request("write",0,payload.Length,digest),payload,stop.Token);
            Assert(await File.ReadAllTextAsync(target)=="original","Incomplete upload replaced original");
            await FileService.Execute(db,Request("write",0,payload.Length,digest),payload,stop.Token);
            await Denied(async()=>{await FileService.Execute(db,Request("commit",payload.Length,hash:"bad"),null,stop.Token);},"Bad final checksum accepted");
            var staging=Path.Combine(directory,".pnt-upload-"+transfer+".part");await File.WriteAllTextAsync(staging,"corrupt!");
            await Denied(async()=>{await FileService.Execute(db,Request("commit",payload.Length,hash:digest),null,stop.Token);},"Changed staging file accepted");await File.WriteAllBytesAsync(staging,payload);
            await FileService.Execute(db,Request("commit",payload.Length,hash:digest),null,stop.Token);await FileService.Execute(db,Request("commit",payload.Length,hash:digest),null,stop.Token);
            Assert((await File.ReadAllBytesAsync(target)).SequenceEqual(payload),"Atomic commit failed");
            await Denied(async()=>{await FileService.Execute(db,new("read",path,Count:10,Settings:"old"),null,stop.Token);},"Old config retained access");
            var changed=await FileService.Execute(db,new("read",path,Count:2,Settings:config.Id),null,stop.Token);await File.AppendAllTextAsync(target,"changed");
            await Denied(async()=>{await FileService.Execute(db,new("read",path,Count:2,Version:changed.Reply.Version,Settings:config.Id),null,stop.Token);},"Changed file accepted for resume");
            await gateway.Refresh();
            var script=Path.Combine(Directory.GetCurrentDirectory(),"tests","FtpChecks","client.py");
            var python=new ProcessStartInfo(OperatingSystem.IsWindows()?"python":"python3"){UseShellExecute=false,RedirectStandardError=true,RedirectStandardOutput=true,CreateNoWindow=true};
            foreach(var arg in new[]{script,gateway.ListeningPort.ToString(),"Узел 2 ["+ids[2]+"]",Portable(directory),gateway.Storage is null?"native":"storage"})python.ArgumentList.Add(arg);
            using(var process=Process.Start(python)!){var stdout=process.StandardOutput.ReadToEndAsync();var stderr=process.StandardError.ReadToEndAsync();await process.WaitForExitAsync(stop.Token);var output=await stdout+await stderr;Console.WriteLine(output);Assert(process.ExitCode==0,"Standard FTPS client failed");}
            Routes();var large=RandomNumberGenerator.GetBytes(5*FileService.BlockSize+73);var routedPath=Portable(Path.Combine(directory,"rerouted.bin"));
            using(var remote=new FileRemote(stores[0],certs[0],ids[2],config.Id,stop.Token))
            using(var input=new BreakStream(large,()=>MultiplexPool.CloseLocal(ids[1])))await remote.Upload(input,routedPath,0);
            Assert((await File.ReadAllBytesAsync(Path.Combine(directory,"rerouted.bin"))).SequenceEqual(large),"Route recovery corrupted upload");
            using(var remote=new FileRemote(stores[0],certs[0],ids[2],config.Id,stop.Token))
            using(var output=new MemoryStream()){await remote.Download(output,routedPath,123);Assert(output.ToArray().SequenceEqual(large.Skip(123)),"Routed download resume failed");}
            Assert(stores[0].Routes(ids[2]).Any(r=>r.Path.Contains(ids[3])&&r.Updated>0),"Backup route was not used");
            Environment.SetEnvironmentVariable("PNT_DISABLE_QUIC",null);
            if(QuicTransport.Supported)
            {
                bool Authorized(string id,string fingerprint)=>db.Resolve(id)?.Cert==fingerprint;
                using var udpStop=new CancellationTokenSource();var udp=await QuicTransport.Listen(certs[2],new IPEndPoint(IPAddress.Loopback,0),Authorized,udpStop.Token)??throw new Exception("QUIC listener missing");
                var accepting=QuicTransport.AcceptLoop(udp,ids[2],Authorized,(_,_)=>{},udpStop.Token);
        try
                {
                    using var peer=await Peer.Connect("127.0.0.1",Certificate.Fingerprint(certs[2]),certs[0],stop.Token,udp.LocalEndPoint.Port);Assert(peer.Transport=="quic","File channel did not select UDP");var requestId=Guid.NewGuid().ToString("N");
                    await Peer.Send(peer.Stream,new("file-session",ids[0],Target:ids[2],Secret:config.Id,RequestId:requestId));Assert((await Peer.Read(peer.Stream))?.Type=="file-ready","UDP file session rejected");
                    await Peer.Send(peer.Stream,new("file-request",RequestId:requestId,File:new("read",routedPath,Count:FileService.BlockSize,Settings:config.Id)));var result=await Peer.Read(peer.Stream);Assert(result?.Type=="file-result","UDP file read failed");var chunk=new byte[result!.Files!.Count];await peer.Stream.ReadExactlyAsync(chunk,stop.Token);Assert(chunk.SequenceEqual(large.Take(chunk.Length)),"UDP file data corrupted");
                    Console.WriteLine("PASS: binary file service over QUIC/UDP.");
                }
                finally{udpStop.Cancel();await udp.DisposeAsync();await accepting;}
            }
            var limited=new FtpGateway(stores[0],certs[0],0);for(var i=0;i<5;i++)Assert(!limited.Authenticate("admin","wrong",IPAddress.Loopback),"Wrong password accepted");Assert(!limited.Authenticate("admin","ftp-test-password",IPAddress.Loopback),"Rate limit bypassed");
            using var connected=new TcpClient();await connected.ConnectAsync(IPAddress.Loopback,gateway.ListeningPort,stop.Token);var wire=connected.GetStream();
            async Task<string> Line(Stream stream){var result=new StringBuilder();var one=new byte[1];while(await stream.ReadAsync(one,stop.Token)>0){if(one[0]==10)return result.ToString();result.Append((char)one[0]);}return result.ToString();}
            Assert((await Line(wire)).StartsWith("220"),"FTPS banner missing");await wire.WriteAsync(Encoding.ASCII.GetBytes("AUTH TLS\r\n"),stop.Token);Assert((await Line(wire)).StartsWith("234"),"AUTH TLS failed");
            using var secured=new SslStream(wire,false,(_,_,_,_)=>true);await secured.AuthenticateAsClientAsync("pnt-node");await secured.WriteAsync(Encoding.ASCII.GetBytes("USER admin\r\n"),stop.Token);Assert((await Line(secured)).StartsWith("331"),"USER failed");await secured.WriteAsync(Encoding.ASCII.GetBytes("PASS ftp-test-password\r\n"),stop.Token);Assert((await Line(secured)).StartsWith("230"),"PASS failed");
            var disabled=config with{Id=Guid.NewGuid().ToString("N"),Enabled=false,Version=App.Now+1};stores[0].PutFtp(disabled);await gateway.Refresh();Assert(gateway.ListeningPort==0,"Disabled listener remains open");
            try{var closing=await Line(secured).WaitAsync(TimeSpan.FromSeconds(3));Assert(closing.Length==0||closing.StartsWith("421"),"Unexpected disable response");if(closing.StartsWith("421"))Assert((await Line(secured).WaitAsync(TimeSpan.FromSeconds(3))).Length==0,"Disabled authenticated session remains open");}catch(IOException){}
            db.PutFtp(disabled);await Denied(async()=>{await FileService.Execute(db,new("stat",path,Settings:config.Id),null,stop.Token);},"Disabled backend retained access");
            Environment.SetEnvironmentVariable("PNT_DISABLE_QUIC", "1");
            await Link(0, 1); await Link(1, 2); await Link(1, 3);
            Routes();
            var router = new RouteTransport(stores[0], certs[0]);
            using (var initial = await router.Connect(ids[2], cancellation: stop.Token))
                Assert(initial.RouteReady!.Hops!.Contains(ids[1]), "The preferred relay was unavailable before revocation.");
            using var administrator = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var revocation = CoordinatorRevocation.Sign(new(cluster, Guid.NewGuid(), ids[1], Certificate.Fingerprint(certs[1])), administrator);
            Assert(stores[0].RecordCoordinatorRevocations("coordinator:revocations", _ => JsonSerializer.Serialize(new[] { revocation }, App.Json)),
                "Failed to store the signed revocation for route selection.");
            using (var alternate = await router.Connect(ids[2], cancellation: stop.Token))
                Assert(alternate.RouteReady!.Hops!.SequenceEqual([ids[0], ids[3], ids[2]]), "A revoked cached relay was used.");
            var discovered = await router.Search(new Message("route-search", ids[0], Target: ids[2], Hops: [],
                RequestId: Guid.NewGuid().ToString("N"), Deadline: App.Now + 10_000));
            Assert(discovered.Length != 0 && discovered.All(route => !route.Contains(ids[1])), "New discovery returned a revoked relay.");
            Console.WriteLine("PASS: cached and newly discovered PNT routes exclude the administrator-revoked relay.");
            Console.WriteLine("PASS: explicit FTPS interoperability, TLS-only auth/data, virtual nodes, Unicode, list/stat/upload/download/resume/rename/delete, SHA-256, atomic writes, stale-file rejection, relay/NAT routes, interrupted-route recovery, rate limits and disable.");
        }
        finally
        {
            await gateway.Stop();foreach(var service in services)service.Stop();foreach(var id in ids)MultiplexPool.CloseLocal(id);try{await Task.WhenAll(links).WaitAsync(TimeSpan.FromSeconds(5));}catch{}foreach(var db in stores)db.Dispose();foreach(var cert in certs)cert.Dispose();
        }
    }
}
