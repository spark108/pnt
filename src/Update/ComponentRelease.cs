using System.Formats.Tar;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Platform;
using Pnt.Proxy;
using Pnt.Transport;
using Pnt.Web;

namespace Pnt.Update;

static class ComponentRelease
{
    static readonly HashSet<string> Targets =
    [
        "win-x64", "win-arm64", .. ReleaseKit.LinuxTargets
    ];

    static readonly string? BuildVersion = typeof(ComponentRelease).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;

    internal static string? InstalledVersion => BuildVersion?.Split('+', 2)[0];

    internal static string? Installed { get; } = BuildVersion?.Split('+').Last() is { } revision && IsRevision(revision)
        ? revision.ToLowerInvariant() : null;

    static bool IsRevision(string? value) => value is { Length: 40 } && value.All(Uri.IsHexDigit);

    static string Key(string revision, string target)
    {
        if (!IsRevision(revision) || !Targets.Contains(target)) throw new ArgumentException("Укажите SHA Git и поддерживаемую платформу релиза PNT.");
        return "pnt-release-" + revision.ToLowerInvariant() + "-" + target;
    }

    internal static async Task<int> Command(Store db, X509Certificate2 certificate, string[] args)
    {
        LocalAccess.DemandAdministrator();
        using var cache = new ComponentCache(db, certificate);
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(args is ["release-seed", _] ? 30 : 8));
        if (args is ["web-publish", var webRevision, var webArchive])
        {
            if (db.Get("cluster") is not null && CoordinatorState.Load(db)?.Configuration.Coordinator != Certificate.Id(certificate)) return 0;
            await using var input = File.OpenRead(webArchive);
            await PublishWeb(cache, ResolveRevision(webRevision), input, limit.Token);
            return 0;
        }
        if (args is ["web-publish-directory", var directoryRevision, var assets])
        {
            if (db.Get("cluster") is not null && CoordinatorState.Load(db)?.Configuration.Coordinator != Certificate.Id(certificate)) return 0;
            using var bundle = WebBundle.Pack(assets) ?? throw new DirectoryNotFoundException("Не найдены исходные файлы веб-панели.");
            await PublishWeb(cache, ResolveRevision(directoryRevision), bundle, limit.Token);
            return 0;
        }
        if (args is ["release-resolve", var release, var platform, var archive])
        {
            var revision = ResolveRevision(release);
            var file = await ResolveLinux(cache, revision, platform, false, limit.Token);
            Export(file, archive);
            Console.WriteLine(revision);
            return 0;
        }
        if (args is ["release-seed", var requested])
        {
            var revision = ResolveRevision(requested);
            foreach (var platformTarget in ReleaseKit.LinuxTargets)
            {
                await ResolveLinux(cache, revision, platformTarget, true, limit.Token);
                Console.WriteLine($"{revision} {platformTarget}");
            }
            return 0;
        }
        if (args is ["fetch", var name, var destination])
        {
            var file = await cache.GetNamed(name, limit.Token);
            if (file is null) return 2;
            Export(file, destination);
            return 0;
        }
        if (args is ["publish", var component, var sourceFile])
        {
            var published = await cache.Publish(component, sourceFile, limit.Token);
            Console.WriteLine(published.Sha256);
            return 0;
        }
        if (args is ["warm", var target])
        {
            if (!Targets.Contains(target)) throw new ArgumentException("Укажите поддерживаемую платформу релиза PNT.");
            await ProxyDependency.Warm(cache, target, limit.Token);
            return 0;
        }
        if (args is ["release-version", var eventId])
        {
            if (db.Update() is not { } announcement || announcement.Id != eventId) return 2;
            Console.WriteLine(announcement.Commit);
            return 0;
        }
        if (args.Length is 4 or 5 && args[0] == "release-get")
        {
            var notice = db.Update();
            var version = args[1] switch
            {
                "installed" => Installed,
                "announced" => UpdateRollout.CachedTarget(notice, Installed, db.Get("update_applied"), args.ElementAtOrDefault(4)),
                _ => args[1]
            };
            if (version is null) return 2;
            var requestedTarget = args[2];
            var key = Key(version, requestedTarget);
            var file = await FindOffline(cache, version, requestedTarget, limit.Token) ?? await cache.GetNamed(key, limit.Token);
            if (file is null) return 2;
            Export(file, args[3]);
            Console.WriteLine(version);
            return 0;
        }
        if (args.Length is 5 or 6 && args[0] == "release-publish")
        {
            var key = Key(args[1], args[2]);
            var path = Path.Combine(Path.GetTempPath(), "pnt-kit-" + Guid.NewGuid().ToString("N"));
            try
            {
                Pack(path, args[1], args[2], args[3], args[4], args.ElementAtOrDefault(5));
                var published = await cache.Publish(key, path, limit.Token);
                Console.WriteLine(published.Name + " " + published.Sha256);
                if (db.Get("cluster") is not null && db.Self()?.Removed == false && db.Get("left") != "1")
                {
                    try { await ProxyDependency.Warm(cache, args[2], limit.Token); }
                    catch (Exception e) when (e is IOException or HttpRequestException or OperationCanceledException)
                    { Console.Error.WriteLine("pnt: cache: " + e.Message); }
                }
            }
            finally { File.Delete(path); }
            return 0;
        }
        throw new ArgumentException("Неизвестная операция кэша компонентов PNT.");
    }

    static string ResolveRevision(string release)
    {
        var revision = release == "installed" ? Installed : release;
        if (!IsRevision(revision)) throw new ArgumentException("Укажите SHA Git или installed.");
        return revision!.ToLowerInvariant();
    }

    internal static async Task PublishWeb(ComponentCache cache, string revision, Stream input, CancellationToken token)
    {
        if (input.Length is <= 0 or > WebBundle.Maximum) throw new InvalidDataException("Недопустимый размер комплекта веб-панели.");
        WebBundle.Read(input);
        input.Position = 0;
        await cache.Publish(WebBundle.Name(revision), input, token);
    }

    static async Task<string> ResolveLinux(ComponentCache cache, string revision, string target, bool complete, CancellationToken token)
    {
        if (!ReleaseKit.LinuxTargets.Contains(target)) throw new ArgumentException("Укажите поддерживаемую платформу Debian.");
        var name = Key(revision, target);
        var offlineName = name + "-offline";
        if (await FindOffline(cache, revision, target, token) is { } offline)
        {
            Console.Error.WriteLine($"PNT: полный комплект {target} получен из кэша PNT.");
            return offline;
        }
        string? partialKit = null;
        if (await cache.GetNamed(name, token) is { } existing)
        {
            try
            {
                if (ReleaseKit.InspectLinux(existing, target, revision).Complete)
                {
                    if (complete) await cache.Publish(offlineName, existing, token);
                    Console.Error.WriteLine($"PNT: комплект {target} получен из кэша PNT.");
                    return existing;
                }
                partialKit = existing;
            }
            catch (Exception e) when (e is IOException or InvalidDataException)
            {
                Console.Error.WriteLine($"PNT: комплект в кэше не прошёл проверку. {e.Message}");
            }
        }
        var config = Path.Combine(App.ConfigDir, "release-source");
        var mirror = File.Exists(config) ? File.ReadAllText(config) : null;
        var partial = Path.Combine(Path.GetTempPath(), "pnt-kit-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var http = new HttpClient(new SocketsHttpHandler { ConnectTimeout = TimeSpan.FromSeconds(10) })
                { Timeout = Timeout.InfiniteTimeSpan };
            await ReleaseKit.DownloadLinux(http, revision, target, partial, token, mirror);
            await cache.Publish(offlineName, partial, token);
            Console.Error.WriteLine($"PNT: комплект {target} скачан и сохранён в кэше PNT.");
            return await cache.GetNamed(offlineName, token) ?? throw new IOException("Не удалось прочитать загруженный комплект PNT.");
        }
        catch (IOException e) when (!complete && partialKit is not null)
        {
            Console.Error.WriteLine($"PNT: используется комплект из кэша с неполным набором .deb. {e.Message}");
            return partialKit;
        }
        finally { File.Delete(partial); }
    }

    static async Task<string?> FindOffline(ComponentCache cache, string revision, string target, CancellationToken token)
    {
        if (!ReleaseKit.LinuxTargets.Contains(target) ||
            await cache.GetNamed(Key(revision, target) + "-offline", token) is not { } kit) return null;
        try
        {
            return ReleaseKit.InspectLinux(kit, target, revision.ToLowerInvariant()).Complete ? kit : null;
        }
        catch (Exception e) when (e is IOException or InvalidDataException)
        {
            Console.Error.WriteLine($"PNT: полный комплект в кэше не прошёл проверку. {e.Message}");
            return null;
        }
    }

    internal static int KitTool(string[] args)
    {
        switch (args)
        {
            case ["pack", var path, var revision, var target, var binary, var source, var apt]:
                Pack(path, revision, target, binary, source, apt);
                return 0;
            case ["verify", var path, var target]:
                if (!ReleaseKit.LinuxTargets.Contains(target)) throw new ArgumentException("Укажите поддерживаемую платформу Debian.");
                ReleaseKit.InspectLinux(path, target);
                return 0;
            case ["verify", var path, var target, var revision]:
                if (!ReleaseKit.LinuxTargets.Contains(target)) throw new ArgumentException("Укажите поддерживаемую платформу Debian.");
                ReleaseKit.InspectLinux(path, target, ResolveRevision(revision));
                return 0;
            case ["verify-complete", var path, var target, var revision]:
                if (!ReleaseKit.LinuxTargets.Contains(target)) throw new ArgumentException("Укажите поддерживаемую платформу Debian.");
                if (!ReleaseKit.InspectLinux(path, target, ResolveRevision(revision), requireTarget: true).Complete)
                    throw new InvalidDataException("Комплект не содержит всех зависимостей Debian.");
                return 0;
            default: throw new ArgumentException("Недопустимая операция с комплектом PNT.");
        }
    }

    static void Export(string file, string destination)
    {
        var path = Path.GetFullPath(destination);
        var partial = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try { File.Copy(file, partial); File.Move(partial, path, overwrite: true); }
        finally { File.Delete(partial); }
    }

    internal static void Pack(string path, string revision, string target, string binary, string source, string? apt)
    {
        _ = Key(revision, target);
        var windows = target.StartsWith("win-", StringComparison.Ordinal);
        var files = new List<(string Source, string Name)> { (binary, windows ? "pnt.exe" : "pnt") };
        var scripts = windows ? new[] { "pnt.bat", "deploy/pnt.ps1", "deploy/access.ps1", "deploy/operation-ui.ps1" } :
            new[] { "pnt.sh", "deploy/pnt.service", "deploy/operation-ui.sh" };
        files.AddRange(scripts.Select(name => (ReleaseKit.SourceFile(source, name), name)));
        using var web = WebBundle.Pack(Path.Combine(source, "web"));
        if (!windows && apt is not null && Directory.Exists(apt))
        {
            string[] buildPackages = ["dotnet-", "aspnetcore-", "netstandard-"];
            files.AddRange(Directory.EnumerateFiles(apt, "*.deb")
                .Where(package => !buildPackages.Any(prefix => Path.GetFileName(package).StartsWith(prefix, StringComparison.Ordinal)))
                .Select(package => (package, "apt/" + Path.GetFileName(package))));
            var complete = Path.Combine(apt, "complete");
            if (File.Exists(complete)) files.Add((complete, "apt/complete"));
        }

        using var output = new FileStream(path, FileMode.CreateNew);
        if (windows)
        {
            using var zip = new ZipArchive(output, ZipArchiveMode.Create);
            foreach (var (file, name) in files) zip.CreateEntryFromFile(file, name, CompressionLevel.Fastest);
            if (web is not null)
            {
                using var bundle = zip.CreateEntry(WebBundle.Archive, CompressionLevel.NoCompression).Open();
                web.CopyTo(bundle);
            }
            using var version = new StreamWriter(zip.CreateEntry("revision").Open());
            version.WriteLine(revision);
        }
        else
        {
            using var gzip = new GZipStream(output, CompressionLevel.Fastest);
            using var tar = new TarWriter(gzip, TarEntryFormat.Pax);
            foreach (var (file, name) in files)
            {
                using var input = File.OpenRead(file);
                tar.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, name) { DataStream = input });
            }
            if (web is not null) tar.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, WebBundle.Archive) { DataStream = web });
            foreach (var (name, value) in new[] { ("revision", revision), ("target", target) })
            {
                using var metadata = new MemoryStream(System.Text.Encoding.ASCII.GetBytes(value + "\n"));
                tar.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, name) { DataStream = metadata });
            }
        }
    }
}
