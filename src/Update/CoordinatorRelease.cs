using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pnt.Storage;
using Pnt.Web;

namespace Pnt.Update;

internal static class CoordinatorRelease
{
    internal const string SourceProject = "src/pnt.csproj";
    internal const string LegacySourceProject = "pnt.csproj";
    const string Repository = "https://github.com/spark108/pnt.git";
    const string MasterReference = "https://api.github.com/repos/spark108/pnt/git/ref/heads/master";
    const string ColdSourceRef = "refs/heads/pnt-cold";
    static readonly string[] GitRepositoryEnvironment =
    [
        "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE", "GIT_SHALLOW_FILE", "GIT_NAMESPACE", "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"
    ];
    static readonly TimeSpan BuildTimeout = TimeSpan.FromMinutes(20);
    static readonly string[] WindowsTargets = ["win-x64", "win-arm64"];
    static readonly string[] WindowsFiles = ["pnt.exe", "pnt.bat", "deploy/pnt.ps1", "deploy/access.ps1", "deploy/operation-ui.ps1", "revision"];

    internal static bool IsTarget(string? target) => WindowsTargets.Contains(target) || ReleaseKit.LinuxTargets.Contains(target);

    internal static string Target()
    {
        var architecture = RuntimeInformation.OSArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            _ => throw new PlatformNotSupportedException("Обновление PNT поддерживает только x64 и ARM64.")
        };
        if (OperatingSystem.IsWindows()) return "win-" + architecture;
        if (OperatingSystem.IsLinux())
        {
            var platform = File.Exists("/etc/os-release") ? "/etc/os-release" : "/usr/lib/os-release";
            var values = File.ReadLines(platform)
                .Select(line => line.Split('=', 2))
                .Where(parts => parts.Length == 2 && parts[0] is "ID" or "VERSION_ID")
                .ToDictionary(parts => parts[0], parts => parts[1].Trim().Trim('"', '\''), StringComparer.Ordinal);
            var target = $"linux-{architecture}-debian{values.GetValueOrDefault("VERSION_ID")}";
            if (values.GetValueOrDefault("ID") == "debian" && IsTarget(target)) return target;
        }
        throw new PlatformNotSupportedException("Комплекты PNT доступны для Windows и Debian 12/13.");
    }

    internal static async Task<string> ResolveHead(CancellationToken token)
    {
        using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(10) })
        { Timeout = TimeSpan.FromSeconds(25), MaxResponseContentBufferSize = 16 * 1024 };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("PNT-Coordinator");
        using var document = JsonDocument.Parse(await http.GetStringAsync(MasterReference, token));
        var root = document.RootElement;
        if (Property(root, "ref") != "refs/heads/master" ||
            !root.TryGetProperty("object", out var commit) || Property(commit, "type") != "commit" ||
            Property(commit, "sha") is not { } revision || !UpdateRollout.Revision(revision))
            throw new IOException("GitHub не вернул точную ревизию ветки master PNT.");
        return revision.ToLowerInvariant();
    }

    static string? Property(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    internal static string PackageName(string revision, string target)
    {
        RequireTarget(revision, target);
        return $"pnt-release-{revision}-{target}" + (IsLinux(target) ? "-offline" : "");
    }

    internal static async Task<(string Path, string Digest)> Prepare(ComponentCache cache, string revision, string target,
        CancellationToken token, Func<string, string, CancellationToken, Task<(string Path, string Digest)?>>? build = null,
        Action<string, string?>? progress = null)
    {
        var name = PackageName(revision, target);
        List<string> errors = [];
        void RecordFailure(string stage, Exception error)
        {
            errors.Add(error.Message);
            progress?.Invoke(stage, error.Message);
        }
        var names = IsLinux(target) ? new[] { name, $"pnt-release-{revision}-{target}" } : [name];
        progress?.Invoke("fetching", null);
        foreach (var candidate in names)
        {
            if (await cache.GetNamed(candidate, token) is not { } path) continue;
            string digest;
            try { digest = await Verify(path, revision, target, token); }
            catch (Exception error) when (error is IOException or InvalidDataException)
            {
                RecordFailure("fetching", error);
                continue;
            }
            progress?.Invoke("publishing", null);
            await cache.Publish(name, path, token, expectedHash: digest);
            await PublishWebFromKit(cache, path, revision, target, token);
            return (path, digest);
        }

        using (var work = UpdateTempFiles.ReleaseWorkspace())
        {
            var destination = Path.Combine(work.FullName, IsLinux(target) ? "release.tar.gz" : "release.zip");
            (string Path, string Digest)? package = null;
            if (IsLinux(target))
            {
                try
                {
                    using var http = new HttpClient(new SocketsHttpHandler { ConnectTimeout = TimeSpan.FromSeconds(10) })
                    { Timeout = Timeout.InfiniteTimeSpan };
                    var config = Path.Combine(App.ConfigDir, "release-source");
                    var mirror = File.Exists(config) ? await File.ReadAllTextAsync(config, token) : null;
                    await ReleaseKit.DownloadLinux(http, revision, target, destination, token, mirror);
                    package = (destination, await Verify(destination, revision, target, token));
                }
                catch (Exception error) when (error is IOException or HttpRequestException or InvalidDataException)
                {
                    RecordFailure("fetching", error);
                    File.Delete(destination);
                }
            }
            if (package is null)
            {
                progress?.Invoke("building", null);
                try { package = await BuildLocal(revision, target, destination, token); }
                catch (Exception error) when (error is IOException or InvalidDataException or System.ComponentModel.Win32Exception)
                { RecordFailure("building", error); }
            }
            if (package is null && build is not null)
            {
                using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
                budget.CancelAfter(BuildTimeout);
                try { package = await build(revision, target, budget.Token).WaitAsync(budget.Token); }
                catch (OperationCanceledException error) when (!token.IsCancellationRequested)
                { throw new IOException($"Истекло время делегированной сборки комплекта PNT {target}.", error); }
            }
            if (package is not { } prepared)
                throw new IOException($"Комплект PNT {target} для {revision} недоступен. {string.Join(" | ", errors)}".TrimEnd());
            var digest = await Verify(prepared.Path, revision, target, token);
            if (!string.Equals(prepared.Digest, digest, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Контрольная сумма собранного комплекта PNT не совпала.");
            progress?.Invoke("publishing", null);
            await cache.Publish(name, prepared.Path, token, expectedHash: digest);
            await PublishWebFromKit(cache, prepared.Path, revision, target, token);
            var stored = await cache.GetPinned(digest, ComponentCache.MaxSize,
                _ => throw new IOException("Не удалось подтвердить сохранение комплекта в PNT Storage."), token);
            return (stored, digest);
        }
    }

    internal static async Task PublishWebFromKit(ComponentCache cache, string package, string revision, string target,
        CancellationToken token)
    {
        await using var source = File.OpenRead(package);
        if (IsLinux(target))
        {
            using var gzip = new GZipStream(source, CompressionMode.Decompress);
            using var tar = new System.Formats.Tar.TarReader(gzip);
            while (await tar.GetNextEntryAsync(cancellationToken: token) is { } file)
                if (file.Name == WebBundle.Archive)
                {
                    await Publish(file.DataStream!, file.Length);
                    return;
                }
            return;
        }
        using var zip = new ZipArchive(source, ZipArchiveMode.Read);
        if (zip.GetEntry(WebBundle.Archive) is { } entry)
        {
            using var web = entry.Open();
            await Publish(web, entry.Length);
        }

        async Task Publish(Stream input, long size)
        {
            if (size is <= 0 or > WebBundle.Maximum) throw new InvalidDataException("Недопустимый размер комплекта веб-панели.");
            var data = new byte[checked((int)size)];
            await input.ReadExactlyAsync(data, token);
            using var content = new MemoryStream(data, writable: false);
            await ComponentRelease.PublishWeb(cache, revision, content, token);
        }
    }

    internal static async Task<string> Verify(string path, string revision, string target, CancellationToken token)
    {
        RequireTarget(revision, target);
        token.ThrowIfCancellationRequested();
        if (IsLinux(target))
        {
            if (!ReleaseKit.InspectLinux(path, target, revision, requireTarget: true).Complete)
                throw new InvalidDataException("Комплект PNT не содержит полного набора пакетов Debian.");
        }
        else InspectWindows(path, revision, target, token);
        await using var contents = File.OpenRead(path);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(contents, token));
    }

    static void InspectWindows(string path, string revision, string target, CancellationToken token)
    {
        using var input = File.OpenRead(path);
        if (input.Length is <= 0 or > ComponentCache.MaxSize)
            throw new InvalidDataException("Недопустимый размер комплекта PNT.");
        using var archive = new ZipArchive(input, ZipArchiveMode.Read);
        var entries = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
        long expanded = 0;
        foreach (var entry in archive.Entries)
        {
            var unixType = (entry.ExternalAttributes >> 16) & 0xf000;
            if ((!WindowsFiles.Contains(entry.FullName) && entry.FullName != WebBundle.Archive) ||
                !entries.TryAdd(entry.FullName, entry) || unixType is not (0 or 0x8000) ||
                ((FileAttributes)entry.ExternalAttributes & FileAttributes.ReparsePoint) != 0 ||
                entry.Length <= 0 || entry.Length > 2 * ComponentCache.MaxSize - expanded ||
                (entry.FullName == WebBundle.Archive && entry.Length > WebBundle.Maximum))
                throw new InvalidDataException("Недопустимый файл в комплекте Windows PNT.");
            expanded += entry.Length;
        }
        if (!WindowsFiles.All(entries.ContainsKey) || entries["revision"].Length > 80)
            throw new InvalidDataException("Неполный комплект Windows PNT.");
        using (var metadata = new StreamReader(entries["revision"].Open()))
            if (metadata.ReadToEnd().Trim() != revision)
                throw new InvalidDataException("Ревизия комплекта Windows PNT не совпала.");
        if (entries.TryGetValue(WebBundle.Archive, out var web))
        {
            using var content = web.Open();
            ReleaseKit.VerifyWeb(content, web.Length);
        }
        using var executable = entries["pnt.exe"].Open();
        VerifyWindowsExecutable(executable, entries["pnt.exe"].Length, revision, target, token);
    }

    // A ZIP entry is forward-only. Read just the PE headers and bounded version resources.
    static void VerifyWindowsExecutable(Stream executable, long length, string revision, string target, CancellationToken token)
    {
        const int MaxResources = 4 * 1024 * 1024;
        Span<byte> header = stackalloc byte[64];
        executable.ReadExactly(header);
        var peOffset = BinaryPrimitives.ReadInt32LittleEndian(header[0x3c..]);
        if (!header[..2].SequenceEqual("MZ"u8) || peOffset < 64 || peOffset > 65_536)
            throw new InvalidDataException("Бинарник из комплекта не является Windows PE.");
        Skip(executable, peOffset - 64, token);
        executable.ReadExactly(header[..24]);
        var sections = BinaryPrimitives.ReadUInt16LittleEndian(header[6..]);
        var optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(header[20..]);
        var requiredMachine = target == "win-arm64" ? 0xaa64 : 0x8664;
        if (!header[..4].SequenceEqual("PE\0\0"u8) || BinaryPrimitives.ReadUInt16LittleEndian(header[4..]) != requiredMachine ||
            sections is 0 or > 96 || optionalSize > 8192)
            throw new InvalidDataException("Бинарник из комплекта не соответствует целевой Windows.");
        Skip(executable, optionalSize, token);
        var headerEnd = peOffset + 24 + optionalSize + sections * 40;
        int rawOffset = 0, rawSize = 0;
        for (var section = 0; section < sections; ++section)
        {
            executable.ReadExactly(header[..40]);
            if (!header[..8].SequenceEqual(".rsrc\0\0\0"u8)) continue;
            rawSize = BinaryPrimitives.ReadInt32LittleEndian(header[16..]);
            rawOffset = BinaryPrimitives.ReadInt32LittleEndian(header[20..]);
        }
        if (rawOffset < headerEnd || rawSize is <= 0 or > MaxResources || (long)rawOffset + rawSize > length)
            throw new InvalidDataException("В бинарнике Windows PNT отсутствуют допустимые ресурсы версии.");
        Skip(executable, rawOffset - headerEnd, token);
        var resources = new byte[rawSize];
        executable.ReadExactly(resources);
        if (!HasProductRevision(resources, revision))
            throw new InvalidDataException("Ревизия бинарника Windows PNT не совпала.");
    }

    static bool HasProductRevision(ReadOnlySpan<byte> resources, string revision)
    {
        var key = Encoding.Unicode.GetBytes("ProductVersion\0");
        for (var offset = 6; offset + key.Length <= resources.Length; offset += 2)
        {
            if (!resources.Slice(offset, key.Length).SequenceEqual(key)) continue;
            var start = offset - 6;
            var size = BinaryPrimitives.ReadUInt16LittleEndian(resources[start..]);
            var characters = BinaryPrimitives.ReadUInt16LittleEndian(resources[(start + 2)..]);
            var type = BinaryPrimitives.ReadUInt16LittleEndian(resources[(start + 4)..]);
            var value = (offset + key.Length + 3) & ~3;
            if (type == 1 && characters is > 1 and <= 128 && start + size <= resources.Length &&
                value + characters * 2 <= start + size && resources[value + characters * 2 - 2] == 0 &&
                resources[value + characters * 2 - 1] == 0 &&
                Encoding.Unicode.GetString(resources.Slice(value, (characters - 1) * 2)).EndsWith("+" + revision, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    static void Skip(Stream stream, int count, CancellationToken token)
    {
        Span<byte> buffer = stackalloc byte[4096];
        while (count > 0)
        {
            token.ThrowIfCancellationRequested();
            var next = Math.Min(buffer.Length, count);
            stream.ReadExactly(buffer[..next]);
            count -= next;
        }
    }

    static string ColdSourceRoot(string dataDirectory) => Path.Combine(Path.GetFullPath(dataDirectory), "storage", "cold-sources");

    internal static async Task RetainColdSource(string dataDirectory, string revision, string sourceRepository, CancellationToken token)
    {
        RequireRevision(revision);
        var source = Path.GetFullPath(sourceRepository);
        var incomingDirectory = Path.Combine(source, "objects", "pack");
        StorageDisk.CheckPath(incomingDirectory);
        var files = Directory.EnumerateFiles(incomingDirectory, "*.pack").Take(2).ToArray();
        if (files.Length != 1 || Path.GetFileName(files[0]) is not { Length: 50 } name ||
            !name.StartsWith("pack-", StringComparison.Ordinal) || !UpdateRollout.Revision(name[5..^5]) ||
            (File.GetAttributes(files[0]) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Исходники холодного обновления должны содержать один Git pack согласованной ревизии.");

        var data = Path.GetFullPath(dataDirectory);
        StorageDisk.CheckPath(data);
        var storage = Directory.CreateDirectory(Path.Combine(data, "storage")).FullName;
        StorageDisk.ProtectDirectory(storage);
        var root = Directory.CreateDirectory(ColdSourceRoot(data)).FullName;
        StorageDisk.ProtectDirectory(root);
        var retained = Path.Combine(root, revision);
        if (Directory.Exists(retained))
        {
            await VerifyRetainedSource(retained, revision, token);
            return;
        }

        var work = Directory.CreateDirectory(Path.Combine(root, ".import-" + Guid.NewGuid().ToString("N")));
        try
        {
            StorageDisk.ProtectDirectory(work.FullName);
            await Git(work.FullName, token, ["init", "--bare", "--quiet", "--template=", "--object-format=sha1"]);
            // Only copy Git object data. The caller's config, refs, hooks and alternates
            // never become part of the root-owned source used to build the next package.
            var pack = Path.Combine(work.FullName, "objects", "pack", name);
            await using (var input = File.OpenRead(files[0]))
            await using (var output = new FileStream(pack, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                await input.CopyToAsync(output, token);
                output.Flush(flushToDisk: true);
            }
            using (var shallow = new FileStream(Path.Combine(work.FullName, "shallow"), FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                shallow.Write(Encoding.ASCII.GetBytes(revision + "\n"));
                shallow.Flush(flushToDisk: true);
            }
            await Git(work.FullName, token, ["-c", "core.fsync=all", "index-pack", "--strict", pack]);
            await Git(work.FullName, token, ["-c", "core.fsync=all", "update-ref", ColdSourceRef, revision]);
            await VerifyRetainedSource(work.FullName, revision, token);
            try { StorageDisk.Publish(work.FullName, retained); }
            catch (IOException) when (Directory.Exists(retained))
            {
                await VerifyRetainedSource(retained, revision, token);
            }
            StorageDisk.SyncDirectory(root);
        }
        finally { if (Directory.Exists(work.FullName)) RemoveTemporary(work); }
    }

    static async Task VerifyRetainedSource(string repository, string revision, CancellationToken token)
    {
        StorageDisk.CheckPath(repository);
        var actual = await Git(repository, token, ["rev-parse", "--verify", ColdSourceRef + "^{commit}"]);
        if (actual != revision) throw new InvalidDataException("Git-исходники холодного обновления не соответствуют согласованной ревизии.");
        await Git(repository, token, ["fsck", "--full", "--strict", "--no-reflogs"]);
    }

    internal static void RemoveColdSource(string dataDirectory, string revision)
    {
        RequireRevision(revision);
        var root = ColdSourceRoot(dataDirectory);
        var source = Path.Combine(root, revision);
        if (!Directory.Exists(source)) return;
        StorageDisk.CheckPath(source);
        DeleteBuildDirectory(source);
        StorageDisk.SyncDirectory(root);
    }

    internal static async Task<string?> TryCheckoutRetainedSource(string dataDirectory, string revision, string workDirectory,
        CancellationToken token)
    {
        RequireRevision(revision);
        var retained = Path.Combine(ColdSourceRoot(dataDirectory), revision);
        if (!Directory.Exists(retained)) return null;
        var source = Directory.CreateDirectory(Path.Combine(workDirectory, "retained-source-" + Guid.NewGuid().ToString("N")));
        try
        {
            await VerifyRetainedSource(retained, revision, token);
            await Git(source.FullName, token, ["init", "--quiet", "--template=", "--object-format=sha1"]);
            await Git(source.FullName, token, ["-c", "protocol.file.allow=always", "-c", "fetch.fsckObjects=true",
                "fetch", "--depth", "1", "--no-tags", "--", retained, revision]);
            await CheckoutFetchHead(source.FullName, revision, token);
            return source.FullName;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            Console.Error.WriteLine("pnt: локальные исходники холодного обновления: " + error.Message);
            RemoveTemporary(source);
            return null;
        }
    }

    static async Task CheckoutFetchHead(string directory, string revision, CancellationToken token)
    {
        var actual = await Git(directory, token, ["rev-parse", "--verify", "FETCH_HEAD^{commit}"]);
        if (actual != revision) throw new IOException("Полученная Git-ревизия PNT не совпала с планом.");
        await Git(directory, token, ["-c", "advice.detachedHead=false", "checkout", "--detach", revision]);
    }

    internal static async Task<(string Path, string Digest)?> BuildLocal(string revision, string target, string destination, CancellationToken token)
    {
        RequireTarget(revision, target);
        if (Target() != target) return null;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(BuildTimeout);
        var work = Directory.CreateTempSubdirectory("pnt-build-");
        try
        {
            destination = Path.GetFullPath(destination);
            var source = await TryCheckoutRetainedSource(App.Dir, revision, work.FullName, budget.Token);
            if (source is null)
            {
                source = work.CreateSubdirectory("source").FullName;
                await Git(source, budget.Token, ["init", "--quiet", "--template=", "--object-format=sha1"]);
                await Git(source, budget.Token, ["fetch", "--depth", "1", "--no-tags", Repository, revision], isolateConfig: false);
                await CheckoutFetchHead(source, revision, budget.Token);
            }
            var output = work.CreateSubdirectory("publish").FullName;
            var runtime = IsLinux(target) ? target[..target.LastIndexOf('-')] : target;
            var project = File.Exists(Path.Combine(source, SourceProject)) ? SourceProject : LegacySourceProject;
            List<string> arguments = ["publish", project, "-c", "Release", "-r", runtime, "--self-contained", "true",
                "-p:PublishSingleFile=true", "-p:SourceRevisionId=" + revision, "-o", output];
            if (IsLinux(target))
            {
                await BuildLinuxInputs(source, work.FullName, target, budget.Token);
                arguments.Add("-p:PntFuseBridge=" + Path.Combine(work.FullName, "pnt-storage-fuse.so"));
            }
            else
            {
                var shell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
                var dll = Path.Combine(work.FullName, "pnt-storage-properties.dll");
                await Run(shell, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                    ReleaseKit.SourceFile(source, "deploy/build-windows-properties.ps1"), "-Runtime", runtime, "-Output", dll], source, budget.Token);
                arguments.Add("-p:PntWithWinFsp=true");
                arguments.Add("-p:PntWindowsProperties=" + dll);
            }
            await Run(Tool("dotnet"), arguments, source, budget.Token);
            var binary = Path.Combine(output, IsLinux(target) ? "pnt" : "pnt.exe");
            var result = await Run(binary, ["--version"], source, budget.Token);
            if (!result.EndsWith("+" + revision, StringComparison.Ordinal))
                throw new InvalidDataException("Собранный бинарник PNT не соответствует точной ревизии.");
            var staged = Path.Combine(work.FullName, IsLinux(target) ? "release.tar.gz" : "release.zip");
            // The checked-out revision owns the format and asset list of its release kit.
            await Run(binary, ["_release-kit", "pack", staged, revision, target, binary, source,
                Path.Combine(work.FullName, "apt")], source, budget.Token);
            var digest = await Verify(staged, revision, target, budget.Token);
            File.Move(staged, destination);
            return (destination, digest);
        }
        catch (OperationCanceledException error) when (!token.IsCancellationRequested)
        { throw new IOException($"Истекло время сборки комплекта PNT {target}.", error); }
        finally { RemoveTemporary(work); }
    }

    static async Task BuildLinuxInputs(string source, string work, string target, CancellationToken token)
    {
        var container = "pnt-build-" + Guid.NewGuid().ToString("N");
        var debian = target[(target.LastIndexOf('-') + "-debian".Length)..];
        // The Linux shell treats CR from a CRLF source checkout as part of the final argument.
        var script = """
            apt-get update
            apt-get install -y --no-install-recommends gcc libc6-dev libfuse3-dev
            cc -std=gnu11 -O2 -fPIC -shared -Wall -Wextra -Werror /source/storage-native/fuse.c -o /output/pnt-storage-fuse.so -lfuse3
            sh /source/pnt.sh _kit-dependencies /output
            """.ReplaceLineEndings("\n");
        try
        {
            await Run("docker", ["run", "--rm", "--name", container,
                "-v", source + ":/source:ro", "-v", work + ":/output", "debian:" + debian, "sh", "-ec", script], work, token);
            using var offline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token, offline.Token);
            await Run("docker", ["run", "--rm", "--name", container, "--network", "none",
                "-v", work + ":/output:ro", "debian:" + debian, "sh", "-ec",
                "DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- --no-install-recommends --no-remove install -y /output/apt/*.deb"], work, deadline.Token);
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try { await Run("docker", ["rm", "--force", container], work, cleanup.Token); }
            catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception or OperationCanceledException) { }
        }
    }

    static string Tool(string name)
    {
        if (!OperatingSystem.IsWindows()) return name;
        var relative = name == "git" ? Path.Combine("git", "cmd", "git.exe") : Path.Combine("dotnet", "dotnet.exe");
        var installed = Path.Combine(App.InstallationDirectory, "tools", relative);
        return File.Exists(installed) ? installed : name + ".exe";
    }

    static Task<string> Git(string directory, CancellationToken token, string[] arguments, bool isolateConfig = true) =>
        Run(Tool("git"), ["--no-replace-objects", .. arguments], directory, token, isolateConfig);

    static async Task<string> Run(string executable, IEnumerable<string> arguments, string directory, CancellationToken token,
        bool isolateGitConfig = false)
    {
        token.ThrowIfCancellationRequested();
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(executable)
            {
                WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            }
        };
        if (Path.GetFileNameWithoutExtension(executable).Equals("git", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var variable in GitRepositoryEnvironment) process.StartInfo.Environment.Remove(variable);
            process.StartInfo.Environment["GIT_TERMINAL_PROMPT"] = "0";
            if (isolateGitConfig)
            {
                process.StartInfo.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
                process.StartInfo.Environment["GIT_CONFIG_GLOBAL"] = OperatingSystem.IsWindows() ? "NUL" : "/dev/null";
            }
        }
        foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        if (!process.Start()) throw new IOException($"Не удалось запустить {Path.GetFileName(executable)}.");
        var output = process.StandardOutput.ReadToEndAsync(token);
        var error = process.StandardError.ReadToEndAsync(token);
        string[] results;
        try
        {
            await process.WaitForExitAsync(token);
            results = await Task.WhenAll(output, error);
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (Exception failure) when (failure is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            throw;
        }
        var text = results[0].Trim();
        if (process.ExitCode != 0)
        {
            var failure = results[1].Trim();
            if (failure.Length == 0) failure = text;
            throw new IOException($"{Path.GetFileName(executable)} завершился с кодом {process.ExitCode}. {failure[^Math.Min(failure.Length, 3000)..]}");
        }
        return text;
    }

    static bool IsLinux(string target) => target.StartsWith("linux-", StringComparison.Ordinal);

    static void RequireRevision(string revision)
    {
        if (!UpdateRollout.Revision(revision) || revision != revision.ToLowerInvariant())
            throw new ArgumentException("Укажите полную SHA-ревизию PNT.");
    }

    static void RequireTarget(string revision, string target)
    {
        if (!UpdateRollout.Revision(revision) || revision != revision.ToLowerInvariant() || !IsTarget(target))
            throw new ArgumentException("Для комплекта PNT укажите полную SHA-ревизию и поддерживаемую платформу.");
    }

    static void RemoveTemporary(DirectoryInfo work)
    {
        try { DeleteBuildDirectory(work.FullName); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { Console.Error.WriteLine("pnt: очистка сборки: " + error.Message); }
    }

    static void DeleteBuildDirectory(string directory)
    {
        StorageDisk.CheckPath(directory);
        if (OperatingSystem.IsWindows())
        {
            // Git marks pack indexes read-only on Windows. Do not follow any links while
            // making the generated files deletable inside the already checked directory.
            var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var file in Directory.EnumerateFiles(directory, "*", options))
            {
                var attributes = File.GetAttributes(file);
                if ((attributes & (FileAttributes.ReadOnly | FileAttributes.ReparsePoint)) == FileAttributes.ReadOnly)
                    File.SetAttributes(file, attributes & ~FileAttributes.ReadOnly);
            }
        }
        Directory.Delete(directory, recursive: true);
    }
}
