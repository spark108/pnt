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
        await CheckReleaseKits(directory, commit);
        Console.WriteLine("PASS: same-commit rollout, fresh event IDs, member reapplication, no automatic announcement loop, monotonic clocks and concurrent atomic announcements.");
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
        var download = Path.Combine(directory, "download.tar.gz");
        var sources = new KitSources(bytes, digest);
        using var http = new HttpClient(sources);
        await ReleaseKit.DownloadLinux(http, revision, target, download, CancellationToken.None, "https://mirror.example/kits/");
        Assert(sources.Requests.Select(uri => uri.Host).SequenceEqual(["mirror.example", "mirror.example", "github.com", "github.com"]),
            "A corrupt mirror kit did not fall back to GitHub.");
        Assert(sources.Requests.All(uri => uri.AbsolutePath.Contains($"pnt-kit-{revision}/pnt-{target}.tar.gz")), "Wrong release asset name.");
        Assert(File.ReadAllBytes(download).SequenceEqual(bytes), "Downloaded archive differs from the verified one.");
        Console.WriteLine("PASS: complete kit, platform and revision checks, link rejection, checksum and mirror fallback.");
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
