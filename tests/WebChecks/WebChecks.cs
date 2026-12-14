using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Pnt;

static class WebChecks
{
    const string MasterToken="private-primary-ion-token-0123456789";
    static void Assert(bool condition,string message){if(!condition)throw new Exception(message);}
    sealed class GeoHandler : HttpMessageHandler
    {
        public int Calls;
        public Func<Task>? Before;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
        {
            Calls++;if(Before is not null)await Before();
            return new(HttpStatusCode.OK){Content=new StringContent("{\"success\":true,\"ip\":\"8.8.8.8\",\"latitude\":52.37,\"longitude\":4.89,\"city\":\"Amsterdam\",\"country\":\"Netherlands\"}")};
        }
    }
    sealed class TileHandler : HttpMessageHandler
    {
        public int Calls;
        public string Type="image/jpeg";
        public string? Requested;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
        {
            Calls++;Requested=request.RequestUri!.ToString();
            var content=new ByteArrayContent([255,216,255,217]);content.Headers.ContentType=new MediaTypeHeaderValue(Type);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=content});
        }
    }
    sealed class IonHandler : HttpMessageHandler
    {
        public HttpStatusCode Status=HttpStatusCode.OK;
        public bool Leak;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
        {
            Assert(request.RequestUri!.Host=="api.cesium.com"&&request.RequestUri.Query.Contains(MasterToken),"Primary token was not sent only to ion API");
            var id=long.Parse(request.RequestUri.Segments[^2].Trim('/'));
            var type=id switch{1 or 2=>"TERRAIN",11=>"3DTILES",12=>"IMAGERY",13=>"GEOJSON",14=>"CZML",_=>"KML"};
            var file=type switch{"3DTILES"=>"tileset.json","GEOJSON"=>"data.geojson","CZML"=>"data.czml","KML"=>"data.kml",_=>""};
            var text=JsonSerializer.Serialize(new{type,url=$"https://assets.cesium.com/{id}/"+file,accessToken=Leak?MasterToken:"temporary-asset-only-key",attributions=new[]{new{html="Cesium test credit",collapsible=false}}},App.Json);
            return Task.FromResult(new HttpResponseMessage(Status){Content=new StringContent(text,Encoding.UTF8,"application/json")});
        }
    }
    public static async Task Main(string[] args)
    {
        var folder=Path.Combine(Path.GetTempPath(),"pnt-web-check-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(folder);
        Environment.SetEnvironmentVariable("PNT_DATA_DIR",folder);Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL","0");
        using var cert=Certificate.Load(Path.Combine(folder,"node.pfx"));
        using var db=new Store(Path.Combine(folder,"pnt.db"));var self=Certificate.Id(cert);db.Set("self",self);db.Set("cluster","test");
        CheckLegacySystemCatalog(folder, self);
        CheckWebBundleProfile(folder);
        using(var tiles=new TileHandler())
        using(var tileHttp=new HttpClient(tiles))
        using(var imagery=new NasaImagery(tileHttp))
        {
            var image=await imagery.Get(2,1,2,default);
            Assert((await imagery.Get(2,1,2,default)).SequenceEqual(image)&&tiles.Calls==1,"NASA tile cache failed");
            Assert(tiles.Requested=="https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/BlueMarble_ShadedRelief_Bathymetry/default/GoogleMapsCompatible_Level8/2/1/2.jpeg","Wrong upstream tile coordinates");
            foreach(var (z,y,x) in new[]{(-1,0,0),(9,0,0),(0,1,0),(2,-1,0),(2,0,4)})
            {
                try{await imagery.Get(z,y,x,default);throw new Exception("Invalid tile requested");}catch(ArgumentOutOfRangeException){}
            }
            Assert(tiles.Calls==1,"Invalid tiles contacted upstream");
            tiles.Type="text/html";
            try{await imagery.Get(2,1,3,default);throw new Exception("Non-image tile accepted");}catch(IOException){}
            tiles.Type="image/jpeg";await imagery.Get(2,1,3,default);Assert(tiles.Calls==3,"Failed tile was cached");
            using var cancel=new CancellationTokenSource();cancel.Cancel();
            try{await imagery.Get(3,1,2,cancel.Token);throw new Exception("Tile cancellation ignored");}catch(OperationCanceledException){}
        }
        db.Put(new Node(self,"Amsterdam","8.8.8.8",Certificate.Fingerprint(cert),App.Now));
        await CheckLegacyWebArchiveMigration(folder, db, cert);
        db.PutVpn(new VpnServer("bbbbbbbbbbbbbbbb","VPN Frankfurt",App.Now));
        using var handler=new GeoHandler();using var http=new HttpClient(handler);var geo=new GeoLocations(db,http);
        Assert(!GeoLocations.Public("192.168.1.1")&&!GeoLocations.Public("100.64.0.1")&&!GeoLocations.Public("::1")&&GeoLocations.Public("8.8.8.8"),"Private IP classification failed");
        await geo.Refresh(default);Assert(handler.Calls==1&&db.Self()!.Location?.Latitude==52.37,"Automatic geo lookup failed");
        await geo.Refresh(default);Assert(handler.Calls==1,"Geolocation was not cached");
        var located = db.Self()!;
        db.Put(located with{Location=new(10,20,true),Version=located.Version+1});
        await geo.Refresh(default);Assert(handler.Calls==1&&geo.Get(db.Self()!)?.Latitude==10,"Manual location overwritten");
        var manual = db.Self()!;
        db.Set("geo:8.8.8.8","null");db.Put(manual with{Location=null,Version=manual.Version+1});
        handler.Before=()=>{var latest=db.Self()!;db.Put(latest with{Location=new(52.37,4.89,true),Version=latest.Version+1});return Task.CompletedTask;};
        await geo.Refresh(default);Assert(db.Self()!.Location?.Manual==true,"In-flight lookup overwrote manual location");
        db.Put(new Node("bbbbbbbbbbbbbbbb","Frankfurt","1.1.1.1","test",App.Now,Location:new(50.11,8.68,true)));
        db.Put(new Node("cccccccccccccccc","London","9.9.9.9","test",App.Now,Location:new(51.51,-.13,true),
            SoftwareVersion:"1.1.1", SoftwareRevision:new string('c', 40)));
        db.Put(new Node("dddddddddddddddd","NAT node","192.168.31.72","test",App.Now,BehindNat:true));
        db.ChangeNodePlacement("cccccccccccccccc", "bbbbbbbbbbbbbbbb");
        using(var replica=new Store(Path.Combine(folder,"replica.db")))
        {
            var merge=typeof(Service).GetMethod("Merge",BindingFlags.NonPublic|BindingFlags.Instance)!;
            var replicaService=new Service(replica,cert);
            await (Task)merge.Invoke(replicaService,[new Message("sync",Nodes:db.Nodes().ToArray())])!;
            Assert(replica.Resolve(self)?.Location is {Manual:true,Latitude:52.37},"Membership synchronization lost manual location");
            var known=replica.Resolve(self)!;
            await (Task)merge.Invoke(replicaService,[new Message("sync",Nodes:[known with{Location=new(999,0,true),Version=known.Version+1}])])!;
            Assert(replica.Resolve(self)?.Location?.Latitude==52.37,"Invalid replicated location accepted");
        }
        db.PutTraffic(new(self,"bbbbbbbbbbbbbbbb",250000,125000,App.Now,5000));
        db.PutLink(new(self,"bbbbbbbbbbbbbbbb",22.5,App.Now,true));db.PutLink(new("bbbbbbbbbbbbbbbb","cccccccccccccccc",18.1,App.Now,true));
        var salt=RandomNumberGenerator.GetBytes(32);var hash=Rfc2898DeriveBytes.Pbkdf2("web-test-password",salt,210_000,HashAlgorithmName.SHA256,32);
        db.PutWeb(new(Guid.NewGuid().ToString("N"),true,Convert.ToHexString(salt),Convert.ToHexString(hash),App.Now));
        using var ionHandler=new IonHandler();using var ionHttp=new HttpClient(ionHandler);
        var originalOut=Console.Out;using var captured=new StringWriter();
        try
        {
            Console.SetOut(captured);
            await CesiumControl.Command(db,["token",MasterToken],ionHttp);
            var tokenRevision=db.Cesium()!.Id;
            try{await CesiumControl.Command(db,["token",""],ionHttp);throw new Exception("Empty token cleared credentials");}catch(ArgumentException){}
            Assert(db.Cesium()!.Id==tokenRevision,"Empty token input changed stored credentials");
            await CesiumControl.Command(db,["add","1","Terrain one"],ionHttp);
            await CesiumControl.Command(db,["add","2","Terrain two"],ionHttp);
            Assert(db.Cesium()!.Assets.Single(a=>a.Id==2).Enabled&&!db.Cesium()!.Assets.Single(a=>a.Id==1).Enabled,"Multiple terrain datasets enabled");
            await CesiumControl.Command(db,["enable","1"],ionHttp);await CesiumControl.Command(db,["disable","1"],ionHttp);
            foreach(var (id,name) in new[]{("11","Buildings"),("12","Imagery"),("13","Vector")})await CesiumControl.Command(db,["add",id,name],ionHttp);
            await CesiumControl.Command(db,["status"],ionHttp);await CesiumControl.Command(db,["list"],ionHttp);
            Assert(!captured.ToString().Contains(MasterToken),"CLI leaked the primary token");
            var before=db.Cesium()!;
            ionHandler.Status=HttpStatusCode.Forbidden;
            try{await CesiumControl.Command(db,["add","14"],ionHttp);throw new Exception("Forbidden asset added");}catch(IOException e){Assert(!e.Message.Contains(MasterToken),"API error leaked primary token");}
            ionHandler.Status=HttpStatusCode.OK;ionHandler.Leak=true;
            try{await CesiumControl.Command(db,["add","14"],ionHttp);throw new Exception("Primary token response accepted");}catch(IOException){}
            ionHandler.Leak=false;Assert(db.Cesium()!.Id==before.Id,"Failed API request modified configuration");
            using var replica=new Store(Path.Combine(folder,"ion-replica.db"));var replicaService=new Service(replica,cert);
            var sync=(Message)typeof(Service).GetMethod("Sync",BindingFlags.NonPublic|BindingFlags.Instance)!.Invoke(new Service(db,cert),null)!;
            await (Task)typeof(Service).GetMethod("Merge",BindingFlags.NonPublic|BindingFlags.Instance)!
                .Invoke(replicaService,[JsonSerializer.Deserialize<Message>(JsonSerializer.Serialize(sync,App.Json),App.Json)!])!;
            Assert(replica.Cesium()?.Token==MasterToken&&replica.Cesium()!.Assets.Length==5,"Cluster did not replicate ion configuration");
            replica.Set("self",self);
            await CesiumControl.Command(replica,["token","clear"],ionHttp);replica.PutCesium(before);
            Assert(replica.Cesium()!.Token.Length==0,"Stale gossip resurrected a removed token");
        }
        finally{Console.SetOut(originalOut);}
        var proxyHosts = Path.Combine(folder, "proxy.hosts");
        File.WriteAllText(proxyHosts, "127.0.0.1 localhost\n");
        const string activationError = "Тестовая ошибка запуска прокси.";
        var proxy = new ProxyService(db, cert, new((_, _) => Task.FromException<ProxyRuntime>(new IOException(activationError)),
            proxyHosts, TimeSpan.FromSeconds(15), () => db.Nodes().Select(node => IPAddress.Parse(node.Ip)).ToArray()));
        await PkiWebChecks.Run(db, cert, proxy, self);
        var revision=new string('a',40);
        using var storage=new StorageControl(folder,self,cert,installationDirectory:folder);
        storage.CanPublishWebFiles = () => true;
        var storageNetwork = new StorageNetwork(db, cert);
        storage.Attach(storageNetwork);
        var sensors = new NodeMetrics();
        sensors.Sample();
        NodeMetricsResult SensorSnapshot(string node) => node == self ? sensors.Read() : NodeMetricsResult.Empty("unsupported");
        var mappedFile = Path.Combine(folder, "local-device.txt");
        await File.WriteAllTextAsync(mappedFile, "local source");
        storage.Devices =
        [
            new("sensors", true, () => StorageDeviceSnapshot.Json(sensors.Read()),
                node => StorageDeviceSnapshot.Json(SensorSnapshot(node)),
                (node, _) => Task.FromResult(StorageDeviceSnapshot.Json(SensorSnapshot(node)))),
            StorageDevice.MapLocalFile("test-local", mappedFile)
        ];
        await CheckSystemWriter(storage, self);
        using var components=new ComponentCache(db,cert);
        components.BindStorage(storage);
        const string webRoot = StorageFileSystem.ActiveWebRoot;
        Assert(storage.UseFiles(files =>
        {
            var root = files.List("system", "/var/www").Single(file => file.Entry.Name == "html");
            var folders = files.List(root.Entry.Id);
            return root.Entry.Directory && folders.All(file => file.Entry.Directory) &&
                folders.Any(file => file.Entry.Name == "assets");
        }, default), "The active web root should contain only its standard directories before a bundle is available.");
        var storageOperations = new CoordinatorNodeOperations(db, cert, null, new RouteTransport(db, cert),
            (operation, token) => operation.Kind == WebStorage.Operation
                ? storage.ApplyWebStorage(operation.Payload, storageNetwork, token)
                : throw new ArgumentException("Unexpected operation in the Storage web fixture."));
        var panel=new WebPanel(db,cert,proxy,0,ionHttp)
        {
            ReadSensorFile = storage.ReadSensorFile,
            Storage = storage,
            SubmitNodeOperation = storageOperations.Submit,
            ReadPki = _ => Task.FromResult(PkiWebChecks.Fixture(self)),
            PkiCoordinator = () => self
        };
        await panel.Refresh();
        using var client=new HttpClient(new HttpClientHandler{ServerCertificateCustomValidationCallback=(_,_,_,_)=>true}){BaseAddress=new Uri("https://127.0.0.1:"+panel.ListeningPort)};
        const string sensorApi = "/api/storage/system/dev/cluster/sensors/";
        const string sensorDirectory = "/dev/cluster/sensors";
        var generalTrash = "/api/storage/areas/" + StorageMetadata.General + "/trash";
        try
        {
            Assert((await client.GetAsync("/api/state")).StatusCode==HttpStatusCode.Unauthorized,"Web authentication bypassed");
            Assert((await client.GetAsync("/api/proxy")).StatusCode==HttpStatusCode.Unauthorized,"Proxy API bypassed web authentication");
            Assert((await client.GetAsync("/api/imagery/nasa/0/0/0.jpg")).StatusCode==HttpStatusCode.Unauthorized,"Tile proxy bypassed authentication");
            Assert((await client.GetAsync("/api/cesium/ion/v1/assets/11/endpoint")).StatusCode==HttpStatusCode.Unauthorized,"Ion endpoint bypassed authentication");
            client.DefaultRequestHeaders.Authorization=new AuthenticationHeaderValue("Basic",Convert.ToBase64String(Encoding.UTF8.GetBytes("admin:web-test-password")));
            Assert((await client.GetAsync("/")).StatusCode==HttpStatusCode.ServiceUnavailable,"Unpublished web assets unexpectedly served.");
            using (var unauthenticatedStorage = new HttpRequestMessage(HttpMethod.Get, "/api/storage/areas"))
            {
                unauthenticatedStorage.Headers.Authorization = new AuthenticationHeaderValue("Basic", "invalid");
                Assert((await client.SendAsync(unauthenticatedStorage)).StatusCode == HttpStatusCode.Unauthorized,
                    "Storage inventory bypassed web authentication");
            }
            using (var unauthenticatedTrash = new HttpRequestMessage(HttpMethod.Get, generalTrash))
            {
                unauthenticatedTrash.Headers.Authorization = new AuthenticationHeaderValue("Basic", "invalid");
                Assert((await client.SendAsync(unauthenticatedTrash)).StatusCode == HttpStatusCode.Unauthorized,
                    "Storage trash bypassed authentication");
            }
            using (var unauthenticatedSensor = new HttpRequestMessage(HttpMethod.Get, sensorApi + self))
            {
                unauthenticatedSensor.Headers.Authorization = new AuthenticationHeaderValue("Basic", "invalid");
                Assert((await client.SendAsync(unauthenticatedSensor)).StatusCode == HttpStatusCode.Unauthorized,
                    "Sensor device bypassed web authentication");
            }
            var state=await client.GetFromJsonAsync<JsonElement>("/api/state");var csrf=state.GetProperty("csrfToken").GetString()!;
            var london = state.GetProperty("nodes").EnumerateArray().Single(node => node.GetProperty("id").GetString() == "cccccccccccccccc");
            Assert(london.GetProperty("parent").GetString() == "bbbbbbbbbbbbbbbb" && london.GetProperty("version").GetString() == "1.1.1" &&
                london.GetProperty("commit").GetString() == new string('c', 40) && london.TryGetProperty("tapIp", out _), "ACP node metadata was omitted.");
            sensors.Sample();
            var listedSensors = storage.UseFiles(files => files.List("system", sensorDirectory).Select(item => item.Entry.Name).ToArray(), default);
            Assert(listedSensors.Contains(self) && listedSensors.Contains("bbbbbbbbbbbbbbbb"), "The cluster sensor directory does not list enrolled nodes.");
            Assert(Encoding.UTF8.GetString(await storage.ReadLocalDevice("test-local", default)) == "local source" &&
                !storage.UseFiles(files => files.List("system", "/dev/cluster").Any(item => item.Entry.Name == "test-local") ||
                    files.List("system", "/dev", includeLocal: false).Any(item => item.Entry.Name == "test-local"), default),
                "A mapped local file escaped the local device namespace.");
            try
            {
                await storage.ReadLocalDevice("test-local", default, requireClusterReadable: true);
                throw new Exception("The cluster device reader accepted a local-only file.");
            }
            catch (FileNotFoundException) { }
            try
            {
                storage.UseFiles(files => files.Open("system", "/dev/test-local", includeLocal: false), default);
                throw new Exception("A remote Storage session opened a mapped local-only file.");
            }
            catch (FileNotFoundException) { }
            var localSensor = storage.UseFiles(files => files.Open("system", "/dev/sensors").Content!, default);
            var ownSensor = await client.GetByteArrayAsync(sensorApi+self);
            Assert(localSensor.SequenceEqual(ownSensor), "The ACP response differs from the local virtual sensor file.");
            var reading = JsonSerializer.Deserialize<NodeMetricsResult>(ownSensor, App.Json);
            Assert(reading is { Status: "ready", Series.Length: > 0, OsVersion.Length: > 0 } && reading.Series[^1].RamTotalBytes > 0,
                "Local sensor file omitted real operating system metrics.");
            var remoteSensor = await client.GetByteArrayAsync(sensorApi+"bbbbbbbbbbbbbbbb");
            Assert(remoteSensor.SequenceEqual(storage.UseFiles(files => files.Open("system", sensorDirectory+"/bbbbbbbbbbbbbbbb").Content!, default)) &&
                JsonSerializer.Deserialize<NodeMetricsResult>(remoteSensor, App.Json)?.Status == "unsupported", "Unavailable peer's sensor file was not served consistently.");
            Assert((await client.GetAsync(sensorApi+"0000000000000000")).StatusCode==HttpStatusCode.NotFound,"A nonexistent node received a sensor file.");
            using(var web=WebBundle.Pack(Path.Combine(AppContext.BaseDirectory,"web"))!)
            {
                storage.CanPublishWebFiles = () => false;
                try
                {
                    await components.Publish(WebBundle.Name(revision), web, default);
                    throw new Exception("An ordinary node published a web release.");
                }
                catch (UnauthorizedAccessException) { }
                storage.CanPublishWebFiles = () => true;
                web.Position = 0;
                await components.Publish(WebBundle.Name(revision), web, default);
            }
            Assert(storage.UseFiles(files=>files.Distribution(WebBundle.Name(revision),null),default) is null,
                "A new web archive was stored in the distribution catalog.");
            panel.Assets = new WebAssets(storage, components, revision);
            var expectedHtml = await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "web", "index.html"));
            var visibleHtml = storage.UseFiles(files =>
            {
                var root = files.List("system", "/var/www").Single(file => file.Entry.Name == "html");
                var assets = files.List(root.Entry.Id).Single(file => file.Entry.Name == "assets");
                var cesium = files.List(assets.Entry.Id).Single(file => file.Entry.Name == "cesium");
                Assert(files.List(cesium.Entry.Id).Any(file => file.Entry.Name == "Cesium.js"),
                    "The directory listing by ID lost nested Cesium files.");
                var page = files.Open("system", webRoot + "/index.html", includeLocal: false);
                Assert(files.Stat("system", webRoot + "/index.html").Heads.Single().Size == expectedHtml.Length,
                    "The active index metadata did not describe the mounted file.");
                Assert(page.Content is null && files.Open("system", "/web/html/index.html").Version.Id == page.Version.Id,
                    "The web file is virtual or the legacy path cannot resolve the same stored version.");
                return files.Read(page, 0, null, default).Single().ToArray();
            }, default);
            Assert(visibleHtml.SequenceEqual(expectedHtml) && (await client.GetByteArrayAsync("/")).SequenceEqual(visibleHtml),
                "The mounted view and HTTP did not serve matching files for the installed revision.");
            using (var transfer = new MemoryStream())
            {
                var ftp = new FtpStorage(storage, new StorageNetwork(db, cert));
                await ftp.Transfer("system", webRoot + "/index.html", transfer, 0, upload: false, default);
                Assert(transfer.ToArray().SequenceEqual(visibleHtml), "FTPS did not see the same active index file.");
            }
            await storage.PublishWebFiles(new string('b', 40), new Dictionary<string, byte[]>
                { ["index.html"] = System.Text.Encoding.UTF8.GetBytes("Web panel for a different PNT revision") }, default);
            Assert((await client.GetByteArrayAsync("/")).SequenceEqual(visibleHtml), "The old binary served files of a different revision.");
            Console.WriteLine("PASS: real ACP files through Storage, HTTPS and FTPS, with HTTP pinned to the installed revision.");
            Assert(state.GetProperty("traffic")[0].GetProperty("sentBytesPerSecond").GetDouble()==250000,"Web state omitted link throughput");
            Assert(state.GetProperty("nodes").EnumerateArray().Single(n=>n.GetProperty("id").GetString()=="bbbbbbbbbbbbbbbb").GetProperty("vpn").GetBoolean(),"VPN marker missing from state");
            Assert(state.GetProperty("cesium").GetProperty("configured").GetBoolean()&&!state.GetRawText().Contains(MasterToken),"State leaked master token");
            Assert((await client.GetAsync("/api/cesium/ion/v1/assets/1/endpoint")).StatusCode==HttpStatusCode.NotFound,"Disabled ion asset was accessible");
            Assert((await client.GetAsync("/api/cesium/ion/v1/assets/999/endpoint")).StatusCode==HttpStatusCode.NotFound,"Unregistered ion asset was accessible");
            var ion=await client.GetStringAsync("/api/cesium/ion/v1/assets/11/endpoint");
            Assert(ion.Contains("temporary-asset-only-key")&&!ion.Contains(MasterToken),"Asset endpoint leaked primary token");
            await CesiumControl.Command(db,["token","clear"],ionHttp);
            Assert((await client.GetAsync("/api/cesium/ion/v1/assets/11/endpoint")).StatusCode==HttpStatusCode.NotFound,"Removed token still served asset keys");
            await CesiumControl.Command(db,["token",MasterToken],ionHttp);
            Assert(state.GetProperty("nodes")[0].TryGetProperty("location",out _),"State omitted locations");
            Assert((await client.GetAsync("/assets/cesium/Cesium.js")).Content.Headers.ContentType?.MediaType=="text/javascript","Cesium asset unavailable");
            Assert((await client.GetAsync("/assets/cesium/Assets/Textures/NaturalEarthII/tilemapresource.xml")).IsSuccessStatusCode,"Offline base map missing");
            var geography=await client.GetFromJsonAsync<JsonElement>("/assets/geography.json");
            Assert(geography.GetProperty("countries").GetArrayLength()>=200&&geography.GetProperty("cities").GetArrayLength()>=500,"Bundled country/city overlay missing");
            Assert(geography.GetProperty("countries").EnumerateArray().Any(c=>c.GetProperty("name").GetString()=="Россия"),"Russian country labels missing");
            Assert((await client.GetAsync("/api/imagery/nasa/9/0/0.jpg")).StatusCode==HttpStatusCode.BadRequest,"Tile endpoint did not validate coordinates");
            var endpoint="/api/nodes/bbbbbbbbbbbbbbbb/location";
            Assert((await client.PutAsJsonAsync(endpoint,new{latitude=90,longitude=180})).StatusCode==HttpStatusCode.Forbidden,"Location CSRF bypassed");
            const string proxyRules = "/api/proxy/rules";
            const string proxyPriority = proxyRules + "/priority/";
            const string proxyToggle = "/api/proxy/enabled";
            const string proxyGroups = "/api/proxy/groups";
            const string managedGroup = "Team / Lab & Tools";
            var groupQuery = "?group=" + Uri.EscapeDataString(managedGroup);
            var rule = new { destination = "*.example.org", exit = "bbbbbbbbbbbbbbbb" };
            Assert((await client.PostAsJsonAsync(proxyRules, rule)).StatusCode == HttpStatusCode.Forbidden, "Proxy API bypassed CSRF");
            Assert((await client.PostAsJsonAsync(proxyPriority + "up", rule)).StatusCode == HttpStatusCode.Forbidden, "Priority API bypassed CSRF");
            Assert((await client.PostAsJsonAsync(proxyGroups, new { name = managedGroup })).StatusCode == HttpStatusCode.Forbidden, "Group API bypassed CSRF");
            Assert((await client.PostAsJsonAsync("/api/storage/areas", new { name = "web-check" })).StatusCode == HttpStatusCode.Forbidden,
                "Storage mutation bypassed CSRF");
            Assert((await client.DeleteAsync(generalTrash)).StatusCode == HttpStatusCode.Forbidden,
                "Emptying Storage trash bypassed CSRF");
            client.DefaultRequestHeaders.Add("X-PNT-CSRF",csrf);
            foreach (var page in new[] { "/", "/nodes", "/nodes/" + self, "/routes", "/map", "/proxy", "/proxy/groups", "/forwards",
                "/settings", "/storage", "/storage/area/" + StorageMetadata.General,
                "/storage/area/" + StorageMetadata.General + "/trash", "/node/" + self + "/overview",
                "/node/" + self + "/proxy/groups", "/node/" + self + "/storage/blocks" })
                Assert((await client.GetByteArrayAsync(page)).SequenceEqual(expectedHtml), "The ACP shell is unavailable at " + page);
            foreach (var asset in WebBundle.AcpAssets)
            {
                using var response = await client.GetAsync("/assets/" + asset);
                var type = asset.EndsWith(".css", StringComparison.Ordinal) ? "text/css" : "text/javascript";
                Assert(response.IsSuccessStatusCode && response.Content.Headers.ContentType?.MediaType == type, "Missing ACP asset " + asset);
            }
            await CheckStorageHttp(folder, storage, client, self);
            await CheckStorageTrashHttp(storage, client);
            var proxyState = await client.GetFromJsonAsync<JsonElement>("/api/proxy");
            var clusterProxy = await client.GetFromJsonAsync<JsonElement>(proxyGroups);
            Assert(clusterProxy.GetProperty("status").ValueKind == JsonValueKind.Null &&
                clusterProxy.GetProperty("groups").ValueKind == JsonValueKind.Array, "Cluster proxy view attempted to read a node's proxy");
            Assert((await client.GetAsync("/api/proxy?target=not-a-node")).StatusCode == HttpStatusCode.BadRequest,
                "An invalid selected target fell back to the panel's own proxy");
            Assert(proxyState.GetProperty("node").GetProperty("id").GetString() == self &&
                proxyState.GetProperty("exits").EnumerateArray().All(node => node.GetProperty("id").GetString() != self) &&
                !proxyState.GetProperty("status").GetProperty("enabled").GetBoolean(), "Wrong proxy node or initial status");
            Assert((await client.PostAsJsonAsync(proxyRules, new { destination = "www.*.example.org", rule.exit })).StatusCode ==
                HttpStatusCode.BadRequest, "Invalid wildcard accepted by web");
            Assert((await client.PostAsJsonAsync(proxyRules, new { rule.destination, exit = self })).StatusCode ==
                HttpStatusCode.BadRequest, "Self accepted as proxy exit");
            using (var add = await client.PostAsJsonAsync(proxyRules, rule))
                Assert(add.IsSuccessStatusCode && (await add.Content.ReadFromJsonAsync<ProxyStatus>())?.Rules
                    is [{ Destination: "*.example.org", Exit: "bbbbbbbbbbbbbbbb", Priority: 1 }], "Proxy rule not saved");
            Assert((await client.PostAsJsonAsync(proxyRules, rule)).StatusCode == HttpStatusCode.BadRequest, "Duplicate rule accepted");
            const string backup = "cccccccccccccccc";
            var backupRule = new { rule.destination, exit = backup };
            using (var add = await client.PostAsJsonAsync(proxyRules, backupRule))
                Assert(add.IsSuccessStatusCode && (await add.Content.ReadFromJsonAsync<ProxyStatus>())?.Rules
                    is [{ Priority: 1 }, { Destination: "*.example.org", Exit: backup, Priority: 2 }], "Backup proxy exit not saved");
            var originalOrder = ProxyControl.Read(db).Rules;
            foreach (var (direction, selection) in new[] { ("up", rule), ("down", backupRule) })
            {
                using var edge = await client.PostAsJsonAsync(proxyPriority + direction, selection);
                Assert(edge.IsSuccessStatusCode && ProxyControl.Read(db).Rules.SequenceEqual(originalOrder), "Priority changed at the edge");
            }
            using (var invalid = await client.PostAsJsonAsync(proxyPriority + "remove", rule))
                Assert(invalid.StatusCode == HttpStatusCode.BadRequest && ProxyControl.Read(db).Rules.SequenceEqual(originalOrder),
                    "Unknown priority direction changed the rules");
            using (var up = await client.PostAsJsonAsync(proxyPriority + "up", backupRule))
                Assert(up.IsSuccessStatusCode && (await up.Content.ReadFromJsonAsync<ProxyStatus>())?.Rules
                    is [{ Exit: backup, Priority: 1 }, { Exit: "bbbbbbbbbbbbbbbb", Priority: 2 }], "Web promotion did not swap priorities");
            using (var down = await client.PostAsJsonAsync(proxyPriority + "down", backupRule))
                Assert(down.IsSuccessStatusCode && ProxyControl.Read(db).Rules.SequenceEqual(originalOrder), "Web demotion did not restore the order");
            using (var enable = await client.PutAsJsonAsync(proxyToggle, new { enabled = true }))
                Assert(enable.IsSuccessStatusCode && (await enable.Content.ReadFromJsonAsync<ProxyStatus>()) is
                    { Enabled: true, Active: 0, Error: activationError }, "Activation error missing from proxy status");
            using (var disable = await client.PutAsJsonAsync(proxyToggle, new { enabled = false }))
                Assert(disable.IsSuccessStatusCode && (await disable.Content.ReadFromJsonAsync<ProxyStatus>()) is
                    { Enabled: false, Rules.Length: 2, Error: null }, "Disabling proxy did not retain the rules");
            using (var remove = await client.DeleteAsync(proxyRules + "?destination=%2A.example.org&exit=" + rule.exit))
                Assert(remove.IsSuccessStatusCode && ProxyControl.Read(db).Rules is [{ Exit: backup, Priority: 1 }], "Removal did not preserve the backup exit");
            using (var remove = await client.DeleteAsync(proxyRules + "?destination=%2A.example.org&exit=" + backup))
                Assert(remove.IsSuccessStatusCode && ProxyControl.Read(db).Rules.Length == 0, "Proxy rule not removed");
            using (var bulk = await client.PostAsJsonAsync(proxyRules, new { destination = "*.example.org, godish.ru", rule.exit }))
                Assert(bulk.IsSuccessStatusCode && (await bulk.Content.ReadFromJsonAsync<ProxyStatus>())?.Rules
                    is [{ Destination: "*.example.org" }, { Destination: "godish.ru" }], "Batch web add did not store both rules");
            foreach (var destination in new[] { "%2A.example.org", "godish.ru" })
            {
                using var remove = await client.DeleteAsync(proxyRules + "?destination=" + destination + "&exit=" + rule.exit);
                Assert(remove.IsSuccessStatusCode, "Batch web rule could not be removed");
            }
            const string group = "Example";
            await proxy.GroupCommand(new(ProxyControl.Local, Name: group, Command: "group-create"), CancellationToken.None);
            foreach (var exit in new[] { rule.exit, backup })
                await proxy.GroupCommand(new(ProxyControl.Local, Name: group, Via: exit, Command: "group-node-add"), CancellationToken.None);
            using (var up = await client.PostAsJsonAsync(proxyPriority + "up", new { destination = "Group: Example", exit = backup, group }))
                Assert(up.IsSuccessStatusCode && (await up.Content.ReadFromJsonAsync<ProxyStatus>())?.Rules
                    is [{ Group: group, Exit: backup, Priority: 1 }, { Group: group, Priority: 2 }], "Group priority was not updated from the web");
            using (var remove = await client.DeleteAsync(proxyRules + "?destination=Group%3A%20Example&exit=" + backup + "&group=" + group))
                Assert(remove.IsSuccessStatusCode && (await remove.Content.ReadFromJsonAsync<ProxyStatus>())?.Rules
                    is [{ Group: group, Exit: "bbbbbbbbbbbbbbbb", Priority: 1 }], "Web removal did not detach a group exit");
            await proxy.GroupCommand(new(ProxyControl.Local, Name: group, Command: "group-remove"), CancellationToken.None);
            async Task<JsonElement> ProxySnapshot(HttpResponseMessage response)
            {
                using (response)
                {
                    Assert(response.IsSuccessStatusCode, "Group API failed: " + await response.Content.ReadAsStringAsync());
                    return await response.Content.ReadFromJsonAsync<JsonElement>();
                }
            }
            // The coordinator can commit a change before its acknowledgement is lost.
            const string unconfirmedGroup = "Confirmation lost";
            var previousGroupChanged = proxy.GroupChanged;
            proxy.GroupChanged = () => throw new OperationCanceledException();
            try
            {
                using var response = await client.PostAsJsonAsync(proxyGroups, new { name = unconfirmedGroup });
                Assert(response.StatusCode == HttpStatusCode.ServiceUnavailable, "A lost proxy confirmation must return HTTP 503");
                var warning = await response.Content.ReadFromJsonAsync<JsonElement>();
                Assert(warning.GetProperty("outcomeUnknown").GetBoolean() &&
                    !string.IsNullOrWhiteSpace(warning.GetProperty("error").GetString()), "Missing proxy confirmation warning");
            }
            finally { proxy.GroupChanged = previousGroupChanged; }
            var saved = await client.GetFromJsonAsync<JsonElement>(proxyGroups);
            Assert(saved.GetProperty("groups").EnumerateArray().Count(g => g.GetProperty("name").GetString() == unconfirmedGroup) == 1,
                "The saved group must be visible after a lost confirmation without replaying the POST");
            await ProxySnapshot(await client.DeleteAsync(proxyGroups + "?group=" + Uri.EscapeDataString(unconfirmedGroup)));
            var created = await ProxySnapshot(await client.PostAsJsonAsync(proxyGroups, new { name = managedGroup }));
            Assert(created.GetProperty("groups")[0].GetProperty("name").GetString() == managedGroup, "Group not created in the web panel");
            var groupAddresses = proxyGroups + "/addresses" + groupQuery;
            using (var invalid = await client.PostAsJsonAsync(groupAddresses, new { address = "valid.example,127.0.0.1" }))
                Assert(invalid.StatusCode == HttpStatusCode.BadRequest &&
                    ProxyGroups.Find(db.ProxyGroupSnapshot(), managedGroup)?.Addresses.Length == 0, "Invalid web group list saved addresses");
            var updated = await ProxySnapshot(await client.PostAsJsonAsync(groupAddresses, new { address = "godish.ru, *.adm.ru, 92.12.21.0/24" }));
            Assert(updated.GetProperty("groups")[0].GetProperty("addresses").EnumerateArray().Select(address => address.GetString())
                .SequenceEqual(["*.adm.ru", "92.12.21.0/24", "godish.ru"]), "Batch list missing from group snapshot");
            var groupNodes = proxyGroups + "/nodes" + groupQuery;
            using (var invalid = await client.PostAsJsonAsync(groupNodes, new { target = backup, exit = backup }))
                Assert(invalid.StatusCode == HttpStatusCode.BadRequest, "Target accepted as its own group exit");
            var assignedLocally = await ProxySnapshot(await client.PostAsJsonAsync(groupNodes, new { rule.exit }));
            Assert(assignedLocally.GetProperty("groups")[0].GetProperty("targets")[0].GetProperty("node").GetString() == self,
                "Omitting the target did not assign the group to the current node");
            await ProxySnapshot(await client.PostAsJsonAsync(groupNodes, new { target = backup, rule.exit }));
            await ProxySnapshot(await client.PostAsJsonAsync(groupNodes, new { target = backup, exit = self }));
            var reordered = await ProxySnapshot(await client.PostAsJsonAsync(proxyGroups + "/nodes/priority/up" + groupQuery, new { target = backup, exit = self }));
            var assignment = reordered.GetProperty("groups")[0].GetProperty("targets").EnumerateArray()
                .Single(entry => entry.GetProperty("node").GetString() == backup);
            Assert(assignment.GetProperty("node").GetString() == backup &&
                assignment.GetProperty("exits").EnumerateArray().Select(entry => entry.GetString()).SequenceEqual([self, rule.exit]),
                "Remote group assignment order was not saved");
            await ProxySnapshot(await client.DeleteAsync(groupNodes + "&target=" + backup + "&exit=" + self));
            await ProxySnapshot(await client.DeleteAsync(groupAddresses + "&address=godish.ru"));
            var removedGroup = await ProxySnapshot(await client.DeleteAsync(proxyGroups + groupQuery));
            Assert(removedGroup.GetProperty("groups").GetArrayLength() == 0 &&
                ProxyGroups.Find(db.ProxyGroupSnapshot(), managedGroup)?.Removed == true, "Group deletion was not persisted or hidden from the list");
            panel.SubmitNodeOperation = null;
            await CheckNodeEdits(folder, db, panel, client, self);
            using var events=await client.GetAsync("/api/events",HttpCompletionOption.ResponseHeadersRead);
            using var reader=new StreamReader(await events.Content.ReadAsStreamAsync());
            Assert((await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5)))!.StartsWith("data: "),"SSE initial state missing");
            db.PutLink(new(self,"bbbbbbbbbbbbbbbb",11.2,App.Now+1,true));
            await reader.ReadLineAsync();var update=await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert(update!.Contains("11.2"),"SSE did not deliver live ping");
            await reader.ReadLineAsync();
            var access=db.Web()!;db.PutWeb(access with{Id=Guid.NewGuid().ToString("N"),Version=access.Version+1});
            Assert(await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5)) is null,"SSE retained access after web credential configuration changed");
            if(args.Contains("--serve"))
            {
                storage.UseFiles(files => files.CreateArea("web-browser-trash", "balanced"), default);
                foreach (var path in new[] { "/restore.txt", "/purge.txt", "/empty.txt" })
                    await PutInTrash(storage, "web-browser-trash", path);
                panel.SubmitNodeOperation = async (operation, token) =>
                {
                    if (operation.Kind == WebStorage.Operation) return await storageOperations.Submit(operation, token);
                    if (operation.Target == self) return await ApplyNodeEdit(db, operation);
                    using var target = new Store(Path.Combine(folder, operation.Target + ".db"));
                    target.Set("self", operation.Target);
                    target.Set("cluster", "test");
                    target.Put(db.Resolve(operation.Target)!);
                    var result = await ApplyNodeEdit(target, operation);
                    await db.MergeState(new("sync", Nodes: [target.Self()!]), token);
                    return result;
                };
                await CesiumControl.Command(db,["enable","1"],ionHttp);
                Console.WriteLine("BROWSER_URL=https://127.0.0.1:"+panel.ListeningPort);
                for(var i=0;i<180;i++)
                {
                    sensors.Sample();
                    db.PutTraffic(new(self,"bbbbbbbbbbbbbbbb",250000,125000,App.Now,5000));
                    db.PutLink(new(self,"bbbbbbbbbbbbbbbb",11.2,App.Now,true));
                    db.PutLink(new("bbbbbbbbbbbbbbbb","cccccccccccccccc",18.1,App.Now,true));
                    await Task.Delay(5000);
                }
            }
            Console.WriteLine("PASS: geolocation, web auth/CSRF, local Cesium assets, SSE live ping and proxy rule management.");
        }
        finally{await panel.Stop();}
    }

    static async Task CheckStorageHttp(string folder, StorageControl storage, HttpClient client, string self)
    {
        const string areas = "/api/storage/areas";
        var node = "/api/storage/nodes/" + self;
        var initial = await client.GetFromJsonAsync<JsonElement>(areas);
        Assert(initial.EnumerateArray().Count(area => area.GetProperty("fixed").GetBoolean()) == 2,
            "The ACP didn't return both fixed Storage areas");
        using (var fixedRemove = await client.DeleteAsync(areas + "/" + StorageMetadata.SystemArea))
            Assert(!fixedRemove.IsSuccessStatusCode, "The ACP removed system");

        using var create = await client.PostAsJsonAsync(areas, new { name = "web-check", policy = "balanced" });
        Assert(create.IsSuccessStatusCode, "Couldn't create a Storage area: " + await create.Content.ReadAsStringAsync());
        var id = (await create.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        var areaPath = areas + "/" + id;
        using (var policy = await client.PatchAsJsonAsync(areaPath + "/policy", new { policy = "protected", minimum = 1, target = 3 }))
            Assert(policy.IsSuccessStatusCode, "ACP Storage policy setting failed");
        var details = await client.GetFromJsonAsync<JsonElement>(areaPath);
        Assert(details.GetProperty("target").GetInt32() == 3 && details.GetProperty("canRemove").GetBoolean(),
            "Area details did not reflect the committed policy and empty state");
        using (var remove = await client.DeleteAsync(areaPath))
            Assert(remove.IsSuccessStatusCode, "Empty Storage area wasn't removed");
        Assert((await client.GetAsync(areaPath)).StatusCode == HttpStatusCode.NotFound, "Removed Storage area still visible");

        var local = await client.GetFromJsonAsync<JsonElement>(node + "/volumes");
        var defaultId = local.GetProperty("volumes").EnumerateArray().Single(volume => volume.GetProperty("default").GetBoolean())
            .GetProperty("id").GetGuid();
        using (var rejectDefault = await client.DeleteAsync(node + "/volumes/" + defaultId))
            Assert(!rejectDefault.IsSuccessStatusCode, "ACP removed the default volume");
        var path = Directory.CreateDirectory(Path.Combine(folder, "acp-volume")).FullName;
        using var add = await client.PostAsJsonAsync(node + "/volumes", new { path, priority = 2 });
        Assert(add.IsSuccessStatusCode, "Couldn't register volume through ACP: " + await add.Content.ReadAsStringAsync());
        var volumeId = (await add.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        var volumePath = node + "/volumes/" + volumeId;
        using (var change = await client.PatchAsJsonAsync(volumePath, new { mode = "read-only", priority = 9, limit = 0 }))
            Assert(change.IsSuccessStatusCode, "Could not edit volume mode, priority and limit");
        local = await client.GetFromJsonAsync<JsonElement>(node + "/volumes");
        var entry = local.GetProperty("volumes").EnumerateArray().Single(volume => volume.GetProperty("id").GetGuid() == volumeId);
        Assert(entry.GetProperty("mode").GetString() == "read-only" && entry.GetProperty("priority").GetInt32() == 9,
            "ACP volume changes didn't persist");
        using (var offline = await client.PatchAsJsonAsync(volumePath, new { mode = "offline" }))
            Assert(offline.IsSuccessStatusCode, "Empty volume did not detach through Storage");
        using (var remove = await client.DeleteAsync(volumePath))
            Assert(remove.IsSuccessStatusCode, "Empty detached volume was not removed");
        using (var balance = await client.PatchAsJsonAsync(node + "/balance", new { mode = "most-free" }))
            Assert(balance.IsSuccessStatusCode, "Failed to set allocation mode");
        using (var restore = await client.PatchAsJsonAsync(node + "/balance", new { mode = "same-volume" }))
            Assert(restore.IsSuccessStatusCode, "Failed to restore allocation mode");

        using var content = new MemoryStream("PNT ACP HTTP placement fixture"u8.ToArray());
        await storage.UseFilesAsync(files => files.Write("general", "/acp-block.txt", content, null, default), default);
        var generalBlocks = node + "/blocks?area=" + StorageMetadata.General + "&limit=1";
        var page = await client.GetFromJsonAsync<JsonElement>(generalBlocks);
        var block = page.GetProperty("items").EnumerateArray().Single();
        Assert(block.GetProperty("volumes").EnumerateArray().Single().GetGuid() == defaultId,
            "Real block was not found on the default volume");
        var blockDetails = await client.GetFromJsonAsync<JsonElement>(node + "/blocks/" + StorageMetadata.General + "/" +
            block.GetProperty("hash").GetString());
        Assert(blockDetails.GetProperty("files").EnumerateArray().Single().GetProperty("path").GetString() == "/acp-block.txt",
            "Block detail omitted its actual file reference");
        var systemBlocks = await client.GetFromJsonAsync<JsonElement>(node + "/blocks?area=" + StorageMetadata.SystemArea + "&limit=1");
        var systemHash = systemBlocks.GetProperty("items")[0].GetProperty("hash").GetString();
        var systemBlock = await client.GetFromJsonAsync<JsonElement>(node + "/blocks/" + StorageMetadata.SystemArea + "/" + systemHash);
        Assert(systemBlock.GetProperty("files").GetArrayLength() == 0, "A system block exposed protected file names");
        var remote = await client.GetAsync("/api/storage/nodes/bbbbbbbbbbbbbbbb/volumes");
        Assert(!remote.IsSuccessStatusCode, "Remote storage read silently returned local data without a coordinator");
        Console.WriteLine("PASS: authenticated Storage areas, volumes, policies and real block placement through ACP HTTP.");
    }

    static async Task PutInTrash(StorageControl storage, string area, string path)
    {
        using var content = new MemoryStream("PNT Storage trash fixture"u8.ToArray());
        await storage.UseFilesAsync(files => files.Write(area, path, content, null, default), default);
        storage.UseFiles(files => { files.Remove(area, path, recursive: false); return true; }, default);
    }

    static async Task CheckStorageTrashHttp(StorageControl storage, HttpClient client)
    {
        var area = storage.UseFiles(files => files.CreateArea("web-trash", "balanced"), default);
        var path = "/api/storage/areas/" + area.Id + "/trash";
        var system = "/api/storage/areas/" + StorageMetadata.SystemArea + "/trash";
        Assert((await client.GetAsync(system)).StatusCode == HttpStatusCode.Forbidden &&
            (await client.DeleteAsync(system)).StatusCode == HttpStatusCode.Forbidden, "ACP enabled trash for system");
        Assert((await client.GetAsync(path + "?after=invalid")).StatusCode == HttpStatusCode.BadRequest, "ACP accepted invalid trash cursor");

        await PutInTrash(storage, area.Name, "/restore.txt");
        await PutInTrash(storage, area.Name, "/purge.txt");
        var first = await client.GetFromJsonAsync<JsonElement>(path + "?limit=1");
        var next = first.GetProperty("next").GetString();
        Assert(!string.IsNullOrEmpty(next), "ACP trash did not return the next page");
        var second = await client.GetFromJsonAsync<JsonElement>(path + "?limit=1&after=" + Uri.EscapeDataString(next!));
        var items = new[] { first.GetProperty("items")[0], second.GetProperty("items")[0] };
        var restore = items.Single(item => item.GetProperty("path").GetString() == "/restore.txt");
        Assert(restore.GetProperty("deletedAt").GetInt64() > 0 && restore.GetProperty("size").GetInt64() > 0 &&
            !restore.TryGetProperty("windowsOwner", out _), "ACP trash returned wrong metadata");
        var restorePath = path + "/" + restore.GetProperty("id").GetGuid() + "/restore";
        using var conflictContent = new MemoryStream("existing file"u8.ToArray());
        await storage.UseFilesAsync(files => files.Write(area.Name, "/restore.txt", conflictContent, null, default), default);
        using (var conflict = await client.PostAsJsonAsync(restorePath, new { path = (string?)null }))
            Assert(!conflict.IsSuccessStatusCode, "ACP trash restore overwrote an existing file");
        using (var response = await client.PostAsJsonAsync(restorePath, new { path = "/recovered.txt" }))
            Assert(response.IsSuccessStatusCode, "ACP trash restore failed: " + await response.Content.ReadAsStringAsync());
        Assert(storage.UseFiles(files => files.Stat(area.Name, "/recovered.txt").Entry.Name, default) == "recovered.txt",
            "ACP restore didn't recreate the file at the requested path");
        var purge = items.Single(item => item.GetProperty("path").GetString() == "/purge.txt");
        using (var response = await client.DeleteAsync(path + "/" + purge.GetProperty("id").GetGuid()))
            Assert(response.IsSuccessStatusCode, "ACP couldn't permanently remove a trash entry");
        await PutInTrash(storage, area.Name, "/empty.txt");
        using (var response = await client.DeleteAsync(path))
            Assert(response.IsSuccessStatusCode &&
                (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("removed").GetInt32() == 1,
                "ACP didn't empty the trash or previously purged entries remained");
        var empty = await client.GetFromJsonAsync<JsonElement>(path);
        Assert(empty.GetProperty("items").GetArrayLength() == 0, "ACP still lists removed trash entries");
        Console.WriteLine("PASS: authenticated, paginated ACP trash list, restore with a new path, purge and empty.");
    }

    static void CheckWebBundleProfile(string folder)
    {
        var legacy = Directory.CreateDirectory(Path.Combine(folder, "legacy-web-profile")).FullName;
        Directory.CreateDirectory(Path.Combine(legacy, "proxy"));
        var index = Path.Combine(legacy, "index.html");
        File.WriteAllText(index, "<title>Legacy PNT</title>");
        foreach (var name in new[] { "proxy/index.html", "proxy/proxy.css", "proxy/proxy.js", "geography.json" })
            File.WriteAllText(Path.Combine(legacy, name), "fixture");
        using (var cesium = ZipFile.Open(Path.Combine(legacy, "cesium.zip"), ZipArchiveMode.Create))
        using (var script = new StreamWriter(cesium.CreateEntry("Cesium.js").Open()))
            script.Write("fixture");

        using var packed = WebBundle.Pack(legacy)!;
        Assert(WebBundle.Read(packed).Files.ContainsKey("proxy/proxy.js"), "A genuine legacy web bundle was rejected.");

        var acpIndex = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "web", "index.html"));
        File.WriteAllText(index, acpIndex);
        RejectMissingAcp(() => { using var bundle = WebBundle.Pack(legacy); });

        // Reproduce a previous-version packer shipping the new index with only the old assets.
        using var invalid = new MemoryStream();
        invalid.Write(packed.ToArray());
        invalid.Position = 0;
        using (var zip = new ZipArchive(invalid, ZipArchiveMode.Update, leaveOpen: true))
        {
            zip.GetEntry("index.html")!.Delete();
            using var replacement = new StreamWriter(zip.CreateEntry("index.html").Open());
            replacement.Write(acpIndex);
        }
        invalid.Position = 0;
        RejectMissingAcp(() => WebBundle.Read(invalid));

        static void RejectMissingAcp(Action operation)
        {
            try { operation(); }
            catch (InvalidDataException error) when (error.Message.Contains("Tabler ACP", StringComparison.Ordinal)) { return; }
            throw new Exception("An ACP index with missing assets was accepted.");
        }
    }

    static async Task CheckLegacyWebArchiveMigration(string folder, Store db, System.Security.Cryptography.X509Certificates.X509Certificate2 cert)
    {
        var self = Certificate.Id(cert);
        var audit = false;
        var data = Directory.CreateDirectory(Path.Combine(folder, "web-migration")).FullName;
        using var storage = new StorageControl(data, self, cert, installationDirectory: data, auditReadOnly: () => audit);
        storage.CanPublishWebFiles = () => true;
        using var legacyCache = new ComponentCache(db, cert, Path.Combine(folder, "legacy-web-input"));
        using var components = new ComponentCache(db, cert);
        components.BindStorage(storage);
        var revision = new string('c', 40);
        var modernRevision = new string('d', 40);
        var brokenRevision = new string('e', 40);
        using var modern = Bundle("current ACP");
        await components.Publish(WebBundle.Name(modernRevision), modern, default);
        using var older = Bundle("old ACP");
        using var alternate = Bundle("alternate ACP");
        using var broken = new MemoryStream("broken ZIP"u8.ToArray());
        var first = await Seed(revision, older);
        var second = await Seed(revision, alternate);
        var invalid = await Seed(brokenRevision, broken);
        audit = true;
        await components.MigrateLegacyWebArchives(default);
        Assert(storage.LegacyWebArchives(default).Length == 3, "Audit removed a legacy ACP archive.");
        audit = false;
        await components.MigrateLegacyWebArchives(default);
        await components.MigrateLegacyWebArchives(default);
        Assert(storage.LegacyWebArchives(default) is [{ Manifest.Name: var name }] && name == invalid.Name,
            "Migration left a valid archive or removed the damaged one.");
        Assert(storage.UseFiles(files => files.Distribution(first.Name, first.Sha256) is null &&
            files.Distribution(second.Name, second.Sha256) is null &&
            files.List("system", "/var/www").All(file => file.Entry.Name != revision), default),
            "Migration left legacy catalog entries or directories.");
        var index = StorageFileSystem.ActiveWebRoot + "/index.html";
        var versions = storage.UseFiles(files =>
        {
            var current = files.Open("system", index);
            Assert(current.Content is null && Encoding.UTF8.GetString(files.Read(current, 0, null, default).Single().Span) == "current ACP",
                "Historical migration changed the currently visible ACP file.");
            return files.Versions("system", index, false).Select(version => Encoding.UTF8.GetString(
                files.Read(files.Open("system", index, version.Id), 0, null, default).Single().Span)).ToArray();
        }, default);
        Assert(versions.Contains("old ACP") && versions.Contains("alternate ACP"), "A distinct legacy asset was lost.");
        Assert((await storage.ReadWebAsset(revision, "assets/cesium/Cesium.js", default)) is { Length: > 0 },
            "The migrated release does not expose its extracted Cesium file.");
        Console.WriteLine("PASS: legacy ACP migration expands archives, keeps versions and rejects damaged input during repeatable cleanup.");

        async Task<CachedComponent> Seed(string sha, Stream input)
        {
            var manifest = await legacyCache.Publish(WebBundle.Name(sha), input, default);
            input.Position = 0;
            await storage.UseFilesAsync(async files => { await files.StoreDistribution(manifest, input, default); return true; }, default);
            return manifest;
        }

        static MemoryStream Bundle(string title)
        {
            using var globe = new MemoryStream();
            using (var zip = new ZipArchive(globe, ZipArchiveMode.Create, leaveOpen: true))
            using (var script = new StreamWriter(zip.CreateEntry("Cesium.js").Open())) script.Write("fixture");
            var archive = new MemoryStream();
            using (var zip = new ZipArchive(archive, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var name in new[] { "index.html", "proxy/index.html", "proxy/proxy.css", "proxy/proxy.js", "geography.json" })
                {
                    using var text = new StreamWriter(zip.CreateEntry(name).Open());
                    text.Write(name == "index.html" ? title : "fixture");
                }
                using var entry = zip.CreateEntry("cesium.zip").Open();
                globe.Position = 0;
                globe.CopyTo(entry);
            }
            archive.Position = 0;
            return archive;
        }
    }

    static async Task CheckNodeEdits(string folder, Store db, WebPanel panel, HttpClient client, string self)
    {
        const string remote = "bbbbbbbbbbbbbbbb";
        const string remoteLocation = "/api/nodes/" + remote + "/location";
        const string remoteName = "/api/nodes/" + remote + "/name";
        var replica = db.Resolve(remote)!;
        using var target = new Store(Path.Combine(folder, "node-edit.db"));
        target.Set("self", remote);
        target.Set("cluster", "test");
        target.Put(replica);
        Assert((await client.PutAsJsonAsync(remoteLocation, new { latitude = 91, longitude = 0 })).StatusCode == HttpStatusCode.BadRequest,
            "Invalid coordinate accepted");
        Assert((await client.PutAsJsonAsync(remoteLocation, new { latitude = 50.2, longitude = 8.7 })).StatusCode == HttpStatusCode.ServiceUnavailable &&
            (await client.PutAsJsonAsync(remoteName, new { name = "Renamed" })).StatusCode == HttpStatusCode.ServiceUnavailable &&
            db.Resolve(remote) == replica, "Remote node changed without a coordinator");

        var localLocation = "/api/nodes/" + self + "/location";
        Assert((await client.PutAsJsonAsync(localLocation, new { latitude = 52.37, longitude = 4.89 })).IsSuccessStatusCode &&
            db.Self()!.Location is { Manual: true, Latitude: 52.37 }, "Local geolocation fallback failed");
        var submitted = new List<CoordinatorNodeOperation>();
        panel.SubmitNodeOperation = (operation, _) =>
        {
            submitted.Add(operation);
            return ApplyNodeEdit(operation.Target == self ? db : target, operation);
        };
        try
        {
            var own = await client.PutAsJsonAsync("/api/nodes/" + self + "/name", new { name = db.Self()!.Name });
            Assert(own.IsSuccessStatusCode && submitted is [{ Target: var id, Kind: NodeManagement.NameOperation }] && id == self,
                "Own node edit did not use the shared operation entry point");
            Assert((await client.PutAsJsonAsync(remoteLocation, new { latitude = 91, longitude = 0 })).StatusCode == HttpStatusCode.BadRequest &&
                submitted.Count == 1, "Invalid location entered the coordinator path");

            var location = await (await client.PutAsJsonAsync(remoteLocation, new { latitude = 50.2, longitude = 8.7 }))
                .Content.ReadFromJsonAsync<JsonElement>();
            Assert(location.GetProperty("id").GetString() == remote &&
                location.GetProperty("location").GetProperty("latitude").GetDouble() == 50.2 &&
                target.Self()!.Location is { Manual: true, Latitude: 50.2 }, "Target did not apply the coordinated location");
            Assert((await client.PutAsJsonAsync(remoteLocation, new { automatic = true })).IsSuccessStatusCode &&
                target.Self()!.Location is null, "Target could not reset location to IP lookup");
            var renamed = await (await client.PutAsJsonAsync(remoteName, new { name = "  Renamed  " })).Content.ReadFromJsonAsync<JsonElement>();
            Assert(renamed.GetProperty("id").GetString() == remote && renamed.GetProperty("name").GetString() == "Renamed" &&
                target.Self()!.Name == "Renamed" && db.Resolve(remote) == replica &&
                submitted.Skip(1).All(item => item.Target == remote), "Remote node update wrote to the observer or used the wrong target");
            var incorrectTarget = new CoordinatorNodeOperation(remote, WebPanel.NodeLocationOperation,
                JsonSerializer.SerializeToElement(new { automatic = true }, App.Json));
            try
            {
                WebPanel.ApplyNodeLocation(db, incorrectTarget);
                throw new Exception("Another node's operation was accepted locally");
            }
            catch (UnauthorizedAccessException) { }
        }
        finally { panel.SubmitNodeOperation = null; }
    }

    static Task<JsonElement?> ApplyNodeEdit(Store target, CoordinatorNodeOperation operation) =>
        operation.Kind == WebPanel.NodeLocationOperation ? Task.FromResult(WebPanel.ApplyNodeLocation(target, operation)) :
        NodeManagement.ApplyOperation(target, operation, HostReboot.Schedule);

    static void CheckLegacySystemCatalog(string folder, string self)
    {
        using var blocks = new StorageBlockStore(Path.Combine(folder, "legacy-catalog"), Path.Combine(folder, "mount"), self);
        blocks.Metadata(index =>
        {
            using var tx = index.Begin();
            var meta = new StorageMetadata(index, tx);
            meta.Initialize();
            var area = StorageMetadata.SystemArea;
            var oldWeb = meta.Insert(area, area, "web", true);
            var oldRevision = meta.Insert(area, oldWeb.Id, new string('c', 40), true);
            var hash = new string('1', 64);
            var oldBundle = meta.Insert(area, oldRevision.Id, hash, true);
            var archive = meta.Insert(area, oldBundle.Id, WebBundle.Archive, false);
            var manifest = new CachedComponent(WebBundle.Name(oldRevision.Name), hash, 17, self, [], []);
            meta.RecordDistribution($"/web/{oldRevision.Name}/{hash}/{WebBundle.Archive}", manifest);

            var oldPnt = meta.Insert(area, area, "pnt", true);
            var oldDistribution = meta.Insert(area, oldPnt.Id, "distribution", true);
            var oldDependencies = meta.Insert(area, oldDistribution.Id, "dependencies", true);
            var dependency = meta.Insert(area, oldDependencies.Id, "example", true);
            var component = meta.Insert(area, dependency.Id, hash, false);
            meta.RecordDistribution($"/pnt/distribution/dependencies/example/{hash}", manifest with { Name = "example" });

            for (var i = 0; i < 2; i++)
            {
                meta.InitializeSystemDirectories();
                var webPath = $"{WebBundle.StorageRoot}{oldRevision.Name}/{hash}/{WebBundle.Archive}";
                var distPath = $"{StorageFileSystem.DistributionRoot}dependencies/example/{hash}";
                Assert(meta.Distribution(manifest.Name, hash)?.Path == webPath &&
                    meta.Resolve(area, StoragePath.Parse(webPath)).Id == archive.Id, "Migration broke the old web bundle catalog.");
                Assert(meta.Distribution("example", hash)?.Path == distPath &&
                    meta.Resolve(area, StoragePath.Parse(distPath)).Id == component.Id, "Migration broke the old distribution catalog.");
            }
            tx.Commit();
            return true;
        });
    }

    static async Task CheckSystemWriter(StorageControl core, string self)
    {
        const string path = "/etc/pnt/web/policy.json";
        using var original = new MemoryStream("{}"u8.ToArray());
        using var replacement = new MemoryStream("{\"enabled\":true}"u8.ToArray());
        var first = await core.PublishSystem(StorageSystemWriter.Configuration, path, original, default);
        var second = await core.PublishSystem(StorageSystemWriter.Configuration, path, replacement, default);
        Assert(second.File == first.File && second.Parents.SequenceEqual([first.Id]) &&
            core.UseFiles(files => files.Stat("system", path).Heads.Single().Id == second.Id, default),
            "Kernel publication did not preserve system file history.");
        foreach (var (section, reserved) in new[]
        {
            (StorageSystemWriter.Configuration, "/etc/pnt/LoCaL/config.json"),
            (StorageSystemWriter.Configuration, "/var/www/index.html"),
            (StorageSystemWriter.Logs, "/var/logs/local/startup.log"),
            (StorageSystemWriter.Logs, "/var/logs/another-node/service/start.json")
        })
        {
            try
            {
                await core.PublishSystem(section, reserved, Stream.Null, default);
                throw new Exception("A scoped writer accepted a path owned by another subsystem.");
            }
            catch (UnauthorizedAccessException) { }
        }
        using var tooLarge = new MemoryStream(new byte[1024 * 1024 + 1]);
        try
        {
            await core.PublishSystem(StorageSystemWriter.Configuration, path, tooLarge, default);
            throw new Exception("The kernel accepted an oversized configuration file.");
        }
        catch (IOException) { }
        Assert(core.UseFiles(files => files.Stat("system", path).Heads.Single().Id == second.Id, default),
            "An invalid publication changed a committed system file.");
        var log = await core.PublishSystem(StorageSystemWriter.Logs, $"/var/logs/{self}/web/latest.json", Stream.Null, default);
        Assert(log.Size == 0, "The node could not publish its own subsystem log.");
        var pending = Enumerable.Range(0, 6).Select(i => Task.Run(async () =>
        {
            using var update = new MemoryStream(Encoding.UTF8.GetBytes($"{{\"update\":{i}}}"));
            try { return await core.PublishSystem(StorageSystemWriter.Configuration, path, update, default); }
            catch (StorageWriteConflictException) { return null; }
        }));
        var completed = await Task.WhenAll(pending);
        var final = core.UseFiles(files => files.Stat("system", path).Heads.Single(), default);
        Assert(completed.Any(version => version?.Id == final.Id), "Concurrent kernel writes did not retain one consistent head.");
    }
}
