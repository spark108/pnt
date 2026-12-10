using Microsoft.Data.Sqlite;

namespace Pnt;

static class StoreChecks
{
    const string A = "aaaaaaaaaaaaaaaa", B = "bbbbbbbbbbbbbbbb", C = "cccccccccccccccc";
    static void Assert(bool condition, string message) { if (!condition) throw new Exception(message); }
    static long Version(SqliteConnection c) { using var q = c.CreateCommand(); q.CommandText = "PRAGMA data_version"; return Convert.ToInt64(q.ExecuteScalar()); }
    static void Execute(SqliteConnection connection, string sql) { using var q = connection.CreateCommand(); q.CommandText = sql; q.ExecuteNonQuery(); }

    public static async Task Main(string[] args)
    {
        if (args.Contains("--benchmark")) { await SyncBenchmark.Main(); return; }
        var fixtureRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(
            Environment.GetEnvironmentVariable("PNT_STORAGE_TEST_DIR") ?? Path.GetTempPath()));
        var directory = Path.Combine(fixtureRoot, "pnt-store-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var path = Path.Combine(directory, "node;sync.db");
            using var db = new Store(path);
            var now = App.Now;
            var a = new Node(A, "A", "192.0.2.1", new string('A', 64), now);
            var b = new Node(B, "B", "192.0.2.2", new string('B', 64), now);
            var rule = new Rule(C, A, 1000, null, B, 2000, now);
            var client = new VpnClient(C, "client", new string('C', 64), [A], now, ProtectedIdentity: "protected", DeviceAuthority: A);
            var ping = new PingReport(A, B, 10, now, true, [A, B]);
            var rate = new LinkTrafficReport(A, B, 1024, 2048, now, 5000);
            var message = new Message("sync", Nodes: [a, b], Rules: [rule], VpnServers: [new(A, "VPN", now)], VpnClients: [client],
                Pings: [ping], Links: [ping], Traffic: [rate]);
            using var observer = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
            observer.Open();
            var before = Version(observer);
            await db.MergeState(message);
            Assert(Version(observer) == before + 1, "A full sync was not committed as one transaction");
            Assert(db.Nodes().Count == 2 && db.Rules().Single() == rule && db.VpnServers().Count == 1 && db.VpnClients().Count == 1, "Full sync lost records");
            Assert(db.PingFrom(A, B) == 10 && db.Links().Count == 1 && db.Traffic().Single() == rate, "Sync lost telemetry");
            before = Version(observer);
            for (var i = 0; i < 10; i++) await db.MergeState(message);
            Assert(Version(observer) == before, "Unchanged gossip caused database writes");
            var newer = message with { Nodes = [a with { Name = "new", Version = now + 10 }], Pings = [ping with { Ms = 5, Updated = now + 10 }],
                Traffic = [rate with { SentBytesPerSecond = 4096, Updated = now + 10 }] };
            await Task.WhenAll(Enumerable.Range(0, 12).Select(i => Task.Run(() => db.MergeState(i % 2 == 0 ? newer : message))));
            Assert(db.Resolve(A)!.Name == "new" && db.PingFrom(A, B) == 5 && db.Traffic().Single().SentBytesPerSecond == 4096, "Concurrent stale sync overwrote fresh state");
            await db.MergeState(message with { Nodes = [a with { Cert = new string('F', 64), Version = now + 100 }],
                VpnClients = [client with { Cert = new string('F', 64), Version = now + 100 }] });
            Assert(db.Resolve(A)!.Cert == a.Cert && db.VpnClients().Single().Cert == client.Cert, "Gossip replaced an immutable certificate");
            db.MergeVpnState(new Message("vpn", VpnClients: [client with { DeviceAuthority = B, Version = now + 100 }]));
            Assert(db.VpnClients().Single().DeviceAuthority == A, "Gossip replaced the device authority");
            db.MergeVpnState(new Message("vpn", VpnClients: [client with { Name = "renamed", ProtectedIdentity = null, DeviceAuthority = null, Version = now + 1 }]));
            Assert(db.VpnClients().Single() is { Name: "renamed", ProtectedIdentity: "protected", DeviceAuthority: A }, "Legacy gossip lost protected identity/authority");
            var invalid = ping with { Updated = now + 20, Direct = false, Route = [B, A], Ms = 99 };
            await db.MergeState(new Message("sync", Pings: [invalid, ping with { Source = C, Updated = now + 20 }],
                Traffic: [rate with { SentBytesPerSecond = double.NaN, Updated = now + 20 }]));
            Assert(db.PingFrom(A, B) == 5 && db.Traffic().Single().SentBytesPerSecond == 4096, "Invalid telemetry replaced valid records");
            db.Set("self", A);
            await db.MergeState(new Message("sync", Traffic: [rate with { SentBytesPerSecond = 1, Updated = now + 30 }]));
            Assert(db.Traffic().Single().SentBytesPerSecond == 4096, "Remote gossip replaced local traffic measurements");

            var tap = new Message("sync", TapStatuses:
                [new(A, null, null, null, "one", null, now, []), new(B, null, null, null, "two", null, now, [])]);
            before = Version(observer);
            db.MergeTap(tap);
            Assert(Version(observer) == before + 1 && db.TapStatuses().Length == 2, "TAP synchronization was not committed as one update");
            db.MergeTap(tap);
            Assert(Version(observer) == before + 1, "Duplicate TAP reports rewrote the database");

            Execute(observer, "CREATE TRIGGER fail_sync BEFORE INSERT ON rules BEGIN SELECT RAISE(ABORT,'injected failure'); END");
            try
            {
                await db.MergeState(new Message("sync", Nodes: [a with { Name = "rollback", Version = now + 100 }], Rules: [rule with { Version = now + 100 }]));
                throw new Exception("Injected failure did not fail the batch");
            }
            catch (SqliteException) { }
            Assert(db.Resolve(A)!.Name == "new", "A failed sync left partially committed records");
            Execute(observer, "DROP TRIGGER fail_sync");
            using (var cancelled = new CancellationTokenSource())
            {
                cancelled.Cancel();
                try { await db.MergeState(new Message("sync", Nodes: [a with { Name = "cancelled", Version = now + 100 }]), cancelled.Token); throw new Exception("Cancelled sync ran"); }
                catch (OperationCanceledException) { }
            }
            await db.MergeState(new Message("sync", Nodes: [b with { Removed = true, Version = now - 1 }], Rules: [rule with { Removed = true, Version = now - 1 }],
                VpnClients: [client with { Removed = true, Version = now + 2 }]));
            await db.MergeState(message with { Nodes = [b with { Version = now + 1000 }], Rules = [rule with { Version = now + 1000 }],
                VpnClients = [client with { Version = now + 1000 }] });
            Assert(db.Nodes().Single(n => n.Id == B).Removed && db.Rules().Single().Removed && db.VpnClients().Single().Removed, "Stale resurrection defeated tombstones");
            await CheckLocalAccess(directory, db);
            await StoragePriorityChecks.Run(directory);
            await StorageChecks.Run(directory);
            Console.WriteLine("PASS: one-commit sync, unchanged gossip performs no writes, concurrent freshness, immutable identities, validation, rollback, cancellation, tombstones and pooled file cleanup");
        }
        finally
        {
            if (Path.GetDirectoryName(Path.GetFullPath(directory)) != fixtureRoot)
                throw new IOException("Unsafe fixture cleanup.");
            Directory.Delete(directory, true);
        }
    }

    static async Task CheckLocalAccess(string directory, Store db)
    {
        Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL", "0");
        using var owner = Store.AcquireOwnership(directory);
        try
        {
            using var duplicate = Store.AcquireOwnership(directory);
            throw new Exception("Two services opened the same store");
        }
        catch (IOException) { }
        using var cert = Certificate.Load(Path.Combine(directory, "node.pfx"));
        using var unrelated = Certificate.Load(Path.Combine(directory, "other.pfx"));
        using var storage = new StorageControl(directory, Certificate.Id(cert));
        var service = new Service(db, cert, 0) { Storage = storage };
        var running = service.Run();
        try
        {
            using var client = Store.Connect(cert, service.ControlPort);
            Assert(client.Get("unassigned") is null && client.Nodes().Count == db.Nodes().Count, "Remote store reads failed");
            client.Set("through-core", "yes");
            Assert(db.Get("through-core") == "yes", "Remote write missed the owner");
            client.PutVpnNotification(new(Guid.NewGuid().ToString("N"), C, "sample", App.Now));
            Assert(client.VpnNotifications().Single().Value.Text == "sample", "Remote notification data was lost");
            await Task.WhenAll(Enumerable.Range(0, 32).Select(i => Task.Run(() =>
            {
                using var connection = Store.Connect(cert, service.ControlPort);
                connection.ChangeRoutes(C, routes =>
                {
                    routes.Add(new CachedRoute(C, [A, C], i, App.Now, 0, 0, 0));
                    return routes;
                });
            }))).WaitAsync(TimeSpan.FromSeconds(45));
            Assert(db.Routes(C).Count == 32, "Concurrent remote changes lost route data");
            using var foreign = await Peer.ConnectRaw("127.0.0.1", Certificate.Fingerprint(cert), unrelated, port: service.ControlPort);
            await Peer.Send(foreign.Stream, new Message(LocalStore.RequestType, Command: nameof(Store.Nodes),
                StoreData: System.Text.Json.JsonSerializer.SerializeToElement(Array.Empty<string>())));
            Assert((await Peer.Read(foreign.Stream))?.Type == "error", "A different certificate obtained local store access");
            using var foreignRestart = await Peer.ConnectRaw("127.0.0.1", Certificate.Fingerprint(cert), unrelated, port: service.ControlPort);
            await Peer.Send(foreignRestart.Stream, new Message(TapControl.RestartRequest));
            Assert((await Peer.Read(foreignRestart.Stream))?.Type == "error", "A different certificate requested a local TAP restart");
            await CheckStorageAccess(directory, cert, service.ControlPort);
            try
            {
                await TapControl.RestartLocal(cert, service.ControlPort);
                throw new Exception("Restart unexpectedly enabled local TAP");
            }
            catch (IOException e) when (e.Message.Contains("TAP выключен", StringComparison.Ordinal)) { }
        }
        finally { service.Stop(); await running.WaitAsync(TimeSpan.FromSeconds(15)); }
        using var offline = Store.Connect(cert, service.ControlPort);
        try { offline.Get("through-core"); throw new Exception("Unavailable core did not reject a read"); }
        catch (IOException) { }
        Console.WriteLine("PASS: exclusive owner, local TLS reads and writes, concurrent compare-and-swap, rejected foreign identity");
    }

    static async Task CheckStorageAccess(string directory, System.Security.Cryptography.X509Certificates.X509Certificate2 cert, int port)
    {
        async Task<Message?> Invoke(string? authority, string[] args)
        {
            using var peer = await Peer.ConnectRaw("127.0.0.1", Certificate.Fingerprint(cert), cert, port: port);
            var payload = System.Text.Json.JsonSerializer.SerializeToElement(args, App.Json);
            await Peer.Send(peer.Stream, new Message(StorageControl.Request, Secret: authority, StoreData: payload));
            return await Peer.Read(peer.Stream).WaitAsync(TimeSpan.FromSeconds(20));
        }
        Assert((await Invoke(null, ["status"]))?.Error is not null, "A local certificate alone authorized Storage administration.");
        var key = Convert.ToBase64String(File.ReadAllBytes(Path.Combine(directory, "storage", "authority.key")));
        Assert((await Invoke(key, ["status"])) is { Error: null, StoreData: not null }, "Storage status API rejected the administrator.");
        var path = Directory.CreateDirectory(Path.Combine(directory, "control-volume")).FullName;
        using var disk = StorageDisk.Open(path);
        if (!disk.SupportsBlocks)
        {
            Console.WriteLine("SKIP: Storage volume registration requires a local durable filesystem.");
            return;
        }
        var added = await Invoke(key, ["volume", "add", path, "--limit", "16MiB", "--reserve", "2MiB"]);
        Assert(added is { Error: null, StoreData: not null }, "The authenticated Storage request failed: " + added?.Error);
        var status = (await Invoke(key, ["status"]))?.StoreData;
        Assert(status?.GetProperty("volumes")[0].GetProperty("limit").GetInt64() == 16 * 1024 * 1024,
            "Storage volume did not persist through the core's API.");
        var source = Directory.CreateDirectory(Path.Combine(directory, "import-source", "отчёты"));
        File.WriteAllText(Path.Combine(source.FullName, "Report.txt"), "imported contents");
        var importPath = source.Parent!.FullName;
        Assert(await StorageControl.Import(cert, port, key, importPath, "/imported", ["--dry-run"], default) == 0,
            "Storage could not plan an import.");
        Assert((await Invoke(key, ["stat", "/imported"]))?.Error is not null, "Dry-run import changed the namespace.");
        Assert(await StorageControl.Import(cert, port, key, importPath, "/imported", [], default) == 0,
            "Storage could not import a local tree through the core.");
        Assert((await Invoke(key, ["stat", "/imported/отчёты/Report.txt"]))?.Error is null, "The imported file is missing.");
        Assert(await StorageControl.Import(cert, port, key, importPath, "/imported", [], default) == 1,
            "Storage import did not report the conflicting destination.");
        using (var upload = await OpenFileRequest(["write", "-", "/stream.bin"]))
        {
            Assert((await Peer.Read(upload.Stream))?.Type == "storage-local-ready", "Core did not start the write stream.");
            var frames = new StorageFrames(upload.Stream);
            var bytes = new byte[4 * 1024 * 1024 + 3];
            bytes[^1] = 73;
            await frames.Send(bytes, default);
            await frames.Finish(default);
            var reply = await Peer.Read(upload.Stream);
            Assert(reply?.StoreData?.GetProperty("size").GetInt64() == bytes.Length, "Framed upload was not durably published.");
        }
        using (var download = await OpenFileRequest(["read", "/stream.bin", "--offset", "4194302", "--length", "5"]))
        {
            Assert((await Peer.Read(download.Stream))?.Type == "storage-local-ready", "Core did not start a read stream.");
            using var output = new MemoryStream();
            await new StorageFrames(download.Stream).CopyToAsync(output);
            Assert(output.ToArray().SequenceEqual(new byte[] { 0, 0, 0, 0, 73 }) &&
                (await Peer.Read(download.Stream))?.Error is null, "Framed range read returned the wrong data.");
        }
        var beforeCopy = await GeneralAreaStatus();
        Assert((await Invoke(key, ["copy", "/stream.bin", "/copy.bin"])) is { Error: null }, "The core could not copy the file.");
        var afterCopy = await GeneralAreaStatus();
        var missing = afterCopy.GetProperty("underReplicatedBlocks").GetInt64();
        Assert(afterCopy.GetProperty("logicalBytes").GetInt64() - beforeCopy.GetProperty("logicalBytes").GetInt64() == 4194307 &&
            afterCopy.GetProperty("uniqueBytes").GetInt64() == beforeCopy.GetProperty("uniqueBytes").GetInt64() &&
            afterCopy.GetProperty("blocks").GetInt64() == beforeCopy.GetProperty("blocks").GetInt64() &&
            missing > 0 && missing == beforeCopy.GetProperty("underReplicatedBlocks").GetInt64(),
            "Storage status must count deduplicated bytes and blocks below target without counting a shared block twice.");
        Assert((await Invoke(key, ["copy", "/stream.bin", "/imported/.private"])) is { Error: null }, "The core could not create a hidden file.");
        Assert((await ListNames(["ls", "/imported", "--view"])).SequenceEqual(["отчёты"]) &&
            (await ListNames(["ls", "/imported", "--view", "--all"])).ToHashSet().SetEquals([".", "..", ".private", "отчёты"]) &&
            (await ListNames(["ls", "/imported", "--view", "--almost-all"])).ToHashSet().SetEquals([".private", "отчёты"]) &&
            (await ListNames(["ls", @"imported\.private", "--view"])).SequenceEqual([".private"]) &&
            (await ListNames(["ls", "/imported", "--view", "--directory"])).SequenceEqual(["imported"]),
            "Storage ls must distinguish hidden entries, explicit files, and the directory itself.");
        var mounted = new StorageMountStatus(Guid.NewGuid(), "test-area", @"G:\", true, null);
        Assert(StorageListing.Resolve(@"g:\temp\..\путь", null, [mounted]) == ("test-area", "/путь") &&
            StorageListing.Resolve("G:", null, [mounted]) == ("test-area", "/") &&
            StorageListing.Resolve(@".\child", null, [mounted], @"G:\folder") == ("test-area", "/folder/child") &&
            (await Invoke(key, ["ls", @"C:\", "--view"]))?.Error is not null,
            "Windows paths must resolve through mounted Storage areas and reject an unknown drive.");
        Console.WriteLine("PASS: Storage volume administration through authenticated loopback core API");

        async Task<System.Text.Json.JsonElement> GeneralAreaStatus()
        {
            var reply = await Invoke(key, ["status"]);
            Assert(reply is { Error: null, StoreData: not null }, "The core could not report Storage area status: " + reply?.Error);
            return reply!.StoreData!.Value.GetProperty("areas").EnumerateArray()
                .Single(area => area.GetProperty("name").GetString() == "general");
        }

        async Task<string[]> ListNames(string[] args)
        {
            var reply = await Invoke(key, args);
            Assert(reply is { Error: null, StoreData: not null }, "Storage ls failed: " + reply?.Error);
            return reply!.StoreData!.Value.EnumerateArray().Select(item => item.GetProperty("entry").GetProperty("name").GetString()!).ToArray();
        }

        async Task<Peer> OpenFileRequest(string[] args)
        {
            var peer = await Peer.ConnectRaw("127.0.0.1", Certificate.Fingerprint(cert), cert, port: port);
            try
            {
                await Peer.Send(peer.Stream, new Message(StorageControl.Request, Secret: key,
                    StoreData: System.Text.Json.JsonSerializer.SerializeToElement(args, App.Json)));
                return peer;
            }
            catch { peer.Dispose(); throw; }
        }
    }
}
