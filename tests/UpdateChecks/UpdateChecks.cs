using System.Formats.Tar;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;

namespace Pnt;

static class UpdateChecks
{
    static void Assert(bool value, string message) { if (!value) throw new Exception(message); }
    public static async Task Main()
    {
        var directory = Path.Combine(Path.GetTempPath(), "pnt-update-check-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        UpdateTempFilesChecks.Run(directory);
        using var source = new Store(Path.Combine(directory, "source.db"));
        using var receiver = new Store(Path.Combine(directory, "receiver.db"));
        var commit = new string('a', 40);
        var first = source.AnnounceUpdate(commit.ToUpperInvariant());
        Assert(first.Commit == commit && source.Get("update_applied") == first.Id, "Initiator did not apply its own notice.");
        receiver.PutUpdate(first); receiver.Set("update_applied", first.Id);
        var second = source.AnnounceUpdate(commit);
        Assert(second.Id != first.Id && second.Version > first.Version, "Same-commit update did not create a new event.");
        receiver.PutUpdate(second);
        Assert(receiver.Update()?.Id == second.Id && receiver.Get("update_applied") != second.Id, "Previously updated member skipped the new event.");
        receiver.Set("update_applied", second.Id); receiver.PutUpdate(second);
        Assert(receiver.Update()?.Id == second.Id && receiver.Get("update_applied") == second.Id, "Automatic acknowledgement created an update loop.");
        source.PutUpdate(second with { Version = second.Version + 60_000 });
        var third = source.AnnounceUpdate(commit);
        Assert(third.Version > second.Version + 60_000, "Announcement did not supersede a newer stored clock.");
        var staleSync = Task.Run(() => { for (var i = 0; i < 30; i++) source.PutUpdate(first); });
        var concurrent = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() => source.AnnounceUpdate(commit))));
        await staleSync;
        Assert(concurrent.Select(n => n.Id).Distinct().Count() == 12, "Concurrent announcements reused IDs.");
        var latest = concurrent.MaxBy(n => n.Version)!;
        Assert(source.Update()?.Id == latest.Id && source.Get("update_applied") == latest.Id, "Announcement and local acknowledgement were not atomic.");
        try { source.AnnounceUpdate("invalid"); throw new Exception("Invalid commit accepted."); } catch (ArgumentException) { }
        Assert(source.Update()?.Id == latest.Id, "Invalid announcement changed state.");
        var marker = Path.Combine(directory, "local-update");
        var directRevision = new string('b', 40);
        File.WriteAllLines(marker, [directRevision, latest.Version.ToString()]);
        Assert(UpdateRollout.PrecedesLocalUpdate(latest, directRevision, marker) &&
            !UpdateRollout.PrecedesLocalUpdate(latest with { Version = latest.Version + 1 }, directRevision, marker) &&
            !UpdateRollout.PrecedesLocalUpdate(latest, commit, marker),
            "Direct updates must skip old waves without suppressing a newer wave or applying the marker to a rollback.");
        CheckWaves(commit);
        CheckPlacementWave(directory, commit);
        CheckConsecutiveWaves(directory, commit);
        CheckCoordinatorWorkerReceipts();
        await CheckReleaseKits(directory, commit);
        Console.WriteLine("PASS: same-commit rollout, fresh event IDs, member reapplication, no automatic announcement loop, monotonic clocks and concurrent atomic announcements.");
    }

    static void CheckCoordinatorWorkerReceipts()
    {
        Assert(CoordinatorUpdateWorker.NextAttemptNumber(0, 1) && CoordinatorUpdateWorker.NextAttemptNumber(1, 2) &&
            !CoordinatorUpdateWorker.NextAttemptNumber(2, 1) && !CoordinatorUpdateWorker.NextAttemptNumber(2, 2) &&
            !CoordinatorUpdateWorker.NextAttemptNumber(2, 4),
            "An older, reused or gapped worker grant was accepted.");
        var attempt = Guid.NewGuid();
        var from = new string('a', 40);
        var to = new string('b', 40);
        CoordinatorUpdateWorkerStatus Result(string? running, int code) =>
            CoordinatorUpdateWorker.ConfirmResult(attempt, to, from, running, code);
        Assert(Result(to, 0) is { Phase: CoordinatorUpdateWorker.Succeeded } applied && applied.Attempt == attempt,
            "A successful worker did not identify its exact attempt and live revision.");
        Assert(Result(from, 1).Phase == CoordinatorUpdateWorker.Failed &&
            Result(from, 0).Phase == CoordinatorUpdateWorker.Unknown &&
            Result(to, 1).Phase == CoordinatorUpdateWorker.Unknown &&
            Result(null, 1).Phase == CoordinatorUpdateWorker.Unknown,
            "An inconsistent worker receipt was accepted as success or rollback.");
        Console.WriteLine("PASS: coordinator worker grant order, exact live SHA and confirmed rollback.");
    }

    static void CheckWaves(string commit)
    {
        var now = App.Now;
        var origin = new Node(new string('1', 16), "origin", "192.0.2.1", "x", now, SoftwareRevision: commit);
        var edge = new Node(new string('2', 16), "edge", "192.0.2.2", "x", now, RelayEnabled: false,
            SoftwareRevision: new string('b', 40));
        var relay = new Node(new string('3', 16), "relay", "192.0.2.3", "x", now, SoftwareRevision: edge.SoftwareRevision);
        var legacy = new Node(new string('4', 16), "legacy", "192.0.2.4", "x", now);
        var wave = UpdateRollout.Plan(origin.Id, [relay, edge, legacy, origin]);
        Assert(wave.Order.SequenceEqual(new[]{origin.Id,edge.Id,relay.Id}), "Plan admitted a legacy node or updated its relay first.");
        var notice = new UpdateNotice(Guid.NewGuid().ToString("N"), commit, now, wave);
        origin = origin with { AppliedRollout = notice.Id };
        var observations = new Dictionary<string, UpdateObservation> { [origin.Id] = new(origin, now) };
        Assert(UpdateRollout.CanStart(notice, edge.Id, [origin, edge, relay, legacy], observations, now),
            "The first node did not receive its turn.");
        Assert(!UpdateRollout.CanStart(notice, relay.Id, [origin, edge, relay, legacy], observations, now),
            "Two nodes could start the same wave.");
        Assert(!UpdateRollout.CanStart(notice, edge.Id, [origin, edge, relay, legacy], observations, now + 45_000),
            "A stale predecessor observation authorized an update.");
        var installed = edge with { SoftwareRevision = commit, AppliedRollout = notice.Id };
        Assert(!UpdateRollout.CanStart(notice, relay.Id, [origin, installed, relay], observations, now),
            "Gossip alone authorized the next wave.");
        observations[edge.Id] = new(installed, now);
        Assert(UpdateRollout.CanStart(notice, relay.Id, [origin, installed, relay], observations, now),
            "A reachable upgraded predecessor did not unlock the next wave.");
        Assert(!UpdateRollout.CanStart(notice, relay.Id, [origin, installed, relay, legacy with { Updating = true }], observations, now),
            "The next wave was allowed during another node's maintenance.");
        var wire = UpdateRollout.Advertise(new Message("sync"), notice);
        Assert(wire.Update is null && UpdateRollout.From(wire) == notice, "A rollout leaked to the old immediate-update field.");
        Assert(UpdateRollout.CachedTarget(notice with { Wave = null }, edge.SoftwareRevision, null, null) is null,
            "A legacy announcement offered a cached downgrade.");
        Assert(UpdateRollout.CachedTarget(notice, edge.SoftwareRevision, notice.Id, null) is null,
            "An already applied wave offered a cached downgrade.");
        Assert(UpdateRollout.CachedTarget(notice, edge.SoftwareRevision, null, notice.Id) == notice.Commit,
            "An active wave lost access to its cached release.");
        Console.WriteLine("PASS: sequential waves, fresh version confirmations, legacy isolation and maintenance blocking.");
    }

    static void CheckConsecutiveWaves(string directory, string commit)
    {
        using var store = new Store(Path.Combine(directory, "waves.db"));
        var now = App.Now;
        var initiator = new Node(new string('1', 16), "initiator", "192.0.2.1", "x", now, SoftwareRevision: commit);
        var follower = new Node(new string('2', 16), "follower", "192.0.2.2", "x", now, SoftwareRevision: commit);
        var first = store.AnnounceUpdate(commit, UpdateRollout.Plan(initiator.Id, [initiator, follower]));
        var nextCommit = new string('b', 40);
        initiator = initiator with { SoftwareRevision = nextCommit, AppliedRollout = first.Id };
        store.Put(initiator);
        store.Put(follower);
        var blocked = false;
        try { store.AnnounceUpdate(nextCommit, UpdateRollout.Plan(initiator.Id, store.Nodes())); }
        catch (IOException) { blocked = true; }
        Assert(blocked && store.Update()?.Id == first.Id, "A new release superseded an unfinished wave.");

        var observed = new Dictionary<string, UpdateObservation> { [initiator.Id] = new(initiator, now) };
        Assert(!UpdateRollout.CanStart(first, follower.Id, [initiator, follower], observed, now),
            "A node running a different release was accepted as a ready predecessor.");

        store.Put(follower with { AppliedRollout = first.Id, Version = now + 1 });
        var next = store.AnnounceUpdate(nextCommit, UpdateRollout.Plan(initiator.Id, store.Nodes()));
        Assert(next.Wave?.Previous == first.Id && store.Get("update_applied") == next.Id,
            "Installing the next release on the initiator reopened a completed wave.");
        Console.WriteLine("PASS: a completed wave stays complete after the initiator installs a different release.");
    }

    static void CheckPlacementWave(string directory, string commit)
    {
        var now = App.Now;
        Node Member(char digit, bool relay = true) => new(new string(digit, 16), $"node-{digit}", "192.0.2.1", "test", now,
            RelayEnabled: relay, SoftwareRevision: commit);
        var origin = Member('f');
        var host = Member('3');
        var first = Member('1', false);
        var second = Member('2', false);
        Node[] nodes = [origin, first, second, host];
        var wave = UpdateRollout.Plan(origin.Id, nodes, [new(first.Id, host.Id, now), new(second.Id, host.Id, now)]);
        Assert(UpdateRollout.Valid(wave) && wave.Order.SequenceEqual([origin.Id, host.Id, first.Id, second.Id]),
            "The guests were scheduled before their host.");
        Assert(!UpdateRollout.Valid(wave with { Parents = new() { [host.Id] = second.Id } }), "Forward placement dependency accepted.");
        var notice = new UpdateNotice(Guid.NewGuid().ToString("N"), commit, now, wave);
        var members = nodes.Select(node => node.Id == second.Id ? node : node with { AppliedRollout = notice.Id }).ToArray();
        var confirmedHost = members.Single(node => node.Id == host.Id);
        var confirmedSibling = members.Single(node => node.Id == first.Id);
        var contacts = new Dictionary<string, UpdateObservation> { [first.Id] = new(confirmedSibling, now) };
        Assert(!UpdateRollout.CanStart(notice, second.Id, members, contacts, now), "A reachable sibling bypassed the host check.");
        contacts[host.Id] = new(confirmedHost, now - 31_000);
        Assert(!UpdateRollout.CanStart(notice, second.Id, members, contacts, now), "A stale host unlocked its guest.");
        contacts[host.Id] = new(confirmedHost, now);
        Assert(UpdateRollout.CanStart(notice, second.Id, members, contacts, now), "The fresh host did not unlock its guest.");
        using var store = new Store(Path.Combine(directory, "placement-wave.db"));
        var olderPeer = notice with { Wave = wave with { Parents = null } };
        store.PutUpdate(olderPeer);
        store.PutUpdate(notice);
        store.PutUpdate(olderPeer);
        Assert(store.Update()?.Wave?.Parents?.GetValueOrDefault(second.Id) == host.Id, "Older peers erased the wave's placements.");
        Console.WriteLine("PASS: host-first waves and independent host readiness for each guest.");
    }

    static async Task CheckReleaseKits(string directory, string revision)
    {
        const string target = "linux-x64-debian13";
        var checkout = Path.Combine(directory, "source");
        var apt = Path.Combine(directory, "apt");
        Directory.CreateDirectory(Path.Combine(checkout, "deploy"));
        Directory.CreateDirectory(apt);
        foreach (var file in new[] { "pnt.sh", "deploy/pnt.service", "deploy/operation-ui.sh" })
            File.WriteAllText(Path.Combine(checkout, file), "fixture");
        File.WriteAllText(Path.Combine(apt, "libmsquic_1_amd64.deb"), "fixture");
        File.WriteAllBytes(Path.Combine(apt, "complete"), []);
        var binary = Path.Combine(directory, "pnt");
        var elf = new byte[20];
        "\u007fELF\u0002\u0001"u8.CopyTo(elf);
        elf[18] = 62;
        File.WriteAllBytes(binary, elf);
        var kit = Path.Combine(directory, "kit.tar.gz");
        ComponentRelease.Pack(kit, revision, target, binary, checkout, apt);
        Assert(ReleaseKit.InspectLinux(kit, target, revision, requireTarget: true) == (revision, true), "Complete kit lost its metadata.");
        Reject(() => ReleaseKit.InspectLinux(kit, "linux-x64-debian12"), "Wrong Debian version accepted.");
        Reject(() => ReleaseKit.InspectLinux(kit, "linux-arm64-debian13"), "Wrong architecture accepted.");
        Reject(() => ReleaseKit.InspectLinux(kit, target, new string('b', 40)), "Wrong version accepted.");
        var unsafeKit = Path.Combine(directory, "unsafe.tar.gz");
        using (var file = File.Create(unsafeKit))
        using (var gzip = new GZipStream(file, CompressionMode.Compress))
        using (var tar = new TarWriter(gzip))
            tar.WriteEntry(new PaxTarEntry(TarEntryType.SymbolicLink, "pnt.sh") { LinkName = "/etc/passwd" });
        Reject(() => ReleaseKit.InspectLinux(unsafeKit), "Archive containing a link was accepted.");

        var bytes = File.ReadAllBytes(kit);
        var digest = Convert.ToHexString(SHA256.HashData(bytes));
        using var signer = Certificate.Load(Path.Combine(directory, "coordinator-cache.pfx"));
        using var store = new Store(Path.Combine(directory, "coordinator-cache.db"));
        var installation = Directory.CreateDirectory(Path.Combine(directory, "coordinator-install")).FullName;
        using var storage = new StorageControl(directory, Certificate.Id(signer), signer,
            installationDirectory: installation);
        using var cache = new ComponentCache(store, signer);
        cache.BindStorage(storage);
        await cache.Publish($"pnt-release-{revision}-{target}", kit, CancellationToken.None);
        var prepared = await CoordinatorRelease.Prepare(cache, revision, target, CancellationToken.None);
        var name = CoordinatorRelease.PackageName(revision, target);
        var published = storage.UseFiles(files => files.Distribution(name, prepared.Digest), CancellationToken.None);
        Assert(prepared.Digest == digest.ToLowerInvariant() &&
            published?.Path.StartsWith(StorageFileSystem.DistributionRoot + "releases/", StringComparison.Ordinal) == true &&
            File.ReadAllBytes(prepared.Path).SequenceEqual(bytes), "Coordinator did not publish the verified offline kit.");
        var download = Path.Combine(directory, "download.tar.gz");
        var sources = new KitSources(bytes, digest);
        using var http = new HttpClient(sources);
        await ReleaseKit.DownloadLinux(http, revision, target, download, CancellationToken.None, "https://mirror.example/kits/");
        Assert(sources.Requests.Select(uri => uri.Host).SequenceEqual(["mirror.example", "mirror.example", "github.com", "github.com"]),
            "A corrupt mirror kit did not fall back to GitHub.");
        Assert(sources.Requests.All(uri => uri.AbsolutePath.Contains($"pnt-kit-{revision}/pnt-{target}.tar.gz")), "Wrong release asset name.");
        Assert(File.ReadAllBytes(download).SequenceEqual(bytes), "Downloaded archive differs from the verified one.");
        CheckPackagedWeb(directory, checkout, kit, binary, apt, revision, target);
        Console.WriteLine("PASS: complete kit, platform and revision checks, coordinator cache publication, link rejection, checksum and mirror fallback.");
    }

    static void CheckPackagedWeb(string directory, string checkout, string plainKit, string binary, string apt,
        string revision, string target)
    {
        var web = Directory.CreateDirectory(Path.Combine(checkout, "web")).FullName;
        File.WriteAllText(Path.Combine(web, "index.html"), """<script type="module" src="/assets/acp.js"></script>""");
        foreach (var name in new[] { "acp.css", "acp.js", "acp-globe.js", "tabler.min.css", "tabler.min.js", "geography.json" })
            File.WriteAllText(Path.Combine(web, name), "fixture");
        using (var cesium = ZipFile.Open(Path.Combine(web, "cesium.zip"), ZipArchiveMode.Create))
        using (var writer = new StreamWriter(cesium.CreateEntry("Cesium.js").Open()))
            writer.Write("fixture");

        var kitWithWeb = Path.Combine(directory, "kit-with-web.tar.gz");
        ComponentRelease.Pack(kitWithWeb, revision, target, binary, checkout, apt);
        Assert(ReleaseKit.InspectLinux(kitWithWeb, target, revision, requireTarget: true).Complete,
            "The Debian verifier rejected a complete release containing the modern ACP.");

        var badKit = Path.Combine(directory, "kit-with-invalid-web.tar.gz");
        using (var original = File.OpenRead(plainKit))
        using (var decompressed = new GZipStream(original, CompressionMode.Decompress))
        using (var reader = new TarReader(decompressed))
        using (var output = File.Create(badKit))
        using (var compressed = new GZipStream(output, CompressionMode.Compress))
        using (var writer = new TarWriter(compressed))
        {
            while (reader.GetNextEntry(copyData: true) is { } entry) writer.WriteEntry(entry);
            using var invalid = new MemoryStream("incomplete zip"u8.ToArray());
            writer.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, WebBundle.Archive) { DataStream = invalid });
        }
        Reject(() => ReleaseKit.InspectLinux(badKit, target, revision), "A Debian kit with a broken nested web bundle was accepted.");

        var badWindows = Path.Combine(directory, "kit-with-invalid-web.zip");
        using (var zip = ZipFile.Open(badWindows, ZipArchiveMode.Create))
        {
            foreach (var name in new[] { "pnt.exe", "pnt.bat", "deploy/pnt.ps1", "deploy/access.ps1", "deploy/operation-ui.ps1", "revision", WebBundle.Archive })
            {
                using var writer = new StreamWriter(zip.CreateEntry(name).Open());
                writer.Write(name == "revision" ? revision : "fixture");
            }
        }
        try { CoordinatorRelease.Verify(badWindows, revision, "win-x64", CancellationToken.None).GetAwaiter().GetResult(); }
        catch (InvalidDataException error) when (error.Message.StartsWith("Некорректный комплект веб-панели PNT.", StringComparison.Ordinal))
        {
            Console.WriteLine("PASS: Linux and Windows release verification checks nested ACP web.zip, while older web-less releases remain usable.");
            return;
        }
        throw new Exception("The Windows verifier failed to reject a broken nested web bundle.");
    }

    static void Reject(Action inspect, string message)
    {
        try { inspect(); }
        catch (InvalidDataException) { return; }
        throw new Exception(message);
    }

    sealed class KitSources(byte[] bytes, string digest) : HttpMessageHandler
    {
        internal readonly List<Uri> Requests = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Requests.Add(uri);
            HttpContent content = uri.AbsolutePath.EndsWith(".sha256", StringComparison.Ordinal)
                ? new StringContent(digest + "  kit.tar.gz\n")
                : new ByteArrayContent(uri.Host == "mirror.example" ? [1, 2, 3] : bytes);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }
}
