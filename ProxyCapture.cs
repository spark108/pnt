using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Pnt;

sealed class ProxyPlan
{
    internal sealed class DomainAddresses
    {
        internal Dictionary<IPAddress, string> Names { get; } = new();
        internal Dictionary<string, IPAddress[]> Bindings { get; } = new(StringComparer.Ordinal);
    }

    readonly (IPNetwork Network, ProxyRule Rule)[] networks;
    readonly Dictionary<string, ProxyRule> exactRules = new(StringComparer.Ordinal);
    readonly ProxyRule[] wildcards;
    readonly HashSet<IPAddress> protectedAddresses;
    readonly DomainAddresses domains;
    readonly bool ipv6;
    internal IPNetwork[] Routes { get; }
    internal (IPAddress Address, string Name)[] Hosts { get; }
    internal string[] DnsSuffixes { get; }
    internal const string LocalV4 = "198.18.0.1";
    internal const string LocalV6 = "fd86:706e:7470::1";
    static readonly IPNetwork DomainV4 = IPNetwork.Parse("198.18.0.0/15");
    static readonly IPNetwork DomainV6 = IPNetwork.Parse("fd86:706e:7470::/48");

    internal ProxyPlan(IEnumerable<ProxyRule> rules, IEnumerable<IPAddress> protectedAddresses, bool ipv6 = true,
        DomainAddresses? domains = null)
    {
        this.ipv6 = ipv6;
        this.protectedAddresses = protectedAddresses.ToHashSet();
        this.domains = domains ?? new DomainAddresses();
        var prefixes = new List<(IPNetwork Network, ProxyRule Rule)>();
        var exact = new List<(IPAddress Address, string Name)>();
        var masks = new List<ProxyRule>();
        foreach (var rule in rules)
        {
            if (ProxyControl.Network(rule.Destination) is { } network)
            {
                if (!ipv6 && network.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6)
                    throw new IOException("IPv6 недоступен на узле применения правила.");
                var reserved = network.BaseAddress.AddressFamily == AddressFamily.InterNetwork
                    ? new[] { DomainV4, IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("224.0.0.0/4") }
                    : new[] { DomainV6, IPNetwork.Parse("fe80::/10"), IPNetwork.Parse("ff00::/8") };
                if (this.protectedAddresses.Any(network.Contains) ||
                    reserved.Any(prefix => prefix.Contains(network.BaseAddress) || network.Contains(prefix.BaseAddress)))
                    throw new ArgumentException($"Маршрут {network} пересекается с локальным, служебным или зарезервированным адресом.");
                prefixes.Add((network, rule));
                continue;
            }
            if (rule.Destination.StartsWith("*.", StringComparison.Ordinal)) masks.Add(rule);
            else exactRules.Add(rule.Destination, rule);
        }
        networks = prefixes.OrderByDescending(pair => pair.Network.PrefixLength).ToArray();
        wildcards = masks.OrderByDescending(rule => rule.Destination.Length).ToArray();
        DnsSuffixes = wildcards.Select(rule => rule.Destination[2..]).ToArray();
        if (wildcards.Length != 0 && this.protectedAddresses.Any(address => DomainV4.Contains(address) || ipv6 && DomainV6.Contains(address)))
            throw new ArgumentException("Служебная подсеть для масок доменов пересекается с адресом узла PNT.");
        lock (this.domains)
        {
            foreach (var name in exactRules.Keys)
                exact.AddRange(Bind(name).Select(address => (address, name)));
        }
        Hosts = exact.ToArray();
        var domainRoutes = wildcards.Length == 0
            ? Hosts.Select(host => new IPNetwork(host.Address, host.Address.GetAddressBytes().Length * 8))
            : ipv6 ? [DomainV4, DomainV6] : new[] { DomainV4 };
        Routes = [.. networks.Select(pair => pair.Network), .. domainRoutes];
    }

    // Keep leased addresses tied to the same hostname across rule changes.
    IPAddress[] Bind(string name)
    {
        if (domains.Bindings.TryGetValue(name, out var existing))
        {
            if (existing.Any(protectedAddresses.Contains))
                throw new IOException($"Служебный адрес для {name} совпадает с адресом узла PNT.");
            return existing;
        }
        const uint slots = 131_072 - 256;
        if (domains.Bindings.Count >= slots) throw new IOException("Исчерпаны служебные адреса прокси PNT.");
        var digest = SHA256.HashData(Encoding.ASCII.GetBytes(name));
        var start = BinaryPrimitives.ReadUInt32BigEndian(digest) % slots;
        for (uint offset = 0; offset < slots; offset++)
        {
            var slot = (start + offset) % slots + 256;
            var v4 = new IPAddress([198, (byte)(18 + (slot >> 16)), (byte)(slot >> 8), (byte)slot]);
            if (protectedAddresses.Contains(v4) || domains.Names.ContainsKey(v4)) continue;
            IPAddress[] addresses = [v4];
            if (ipv6)
            {
                var bytes = DomainV6.BaseAddress.GetAddressBytes();
                digest.AsSpan(4, 10).CopyTo(bytes.AsSpan(6));
                if (offset != 0) bytes[^1] ^= (byte)offset;
                var v6 = new IPAddress(bytes);
                if (protectedAddresses.Contains(v6) || domains.Names.ContainsKey(v6)) continue;
                addresses = [v4, v6];
            }
            foreach (var address in addresses) domains.Names.Add(address, name);
            domains.Bindings.Add(name, addresses);
            return addresses;
        }
        throw new IOException("Исчерпаны служебные адреса прокси PNT.");
    }

    ProxyRule? DomainRule(string domain) => exactRules.GetValueOrDefault(domain) ??
        wildcards.FirstOrDefault(rule => ProxyControl.MatchesWildcard(rule.Destination, domain));

    internal bool TryResolve(string domain, bool assignAddress, out IPAddress[] addresses)
    {
        var rule = DomainRule(domain);
        lock (domains)
            addresses = rule is not null && assignAddress ? Bind(domain) : [];
        return rule is not null;
    }

    internal (ProxyRule Rule, string Host)? Match(IPAddress address)
    {
        string? domain;
        lock (domains) domains.Names.TryGetValue(address, out domain);
        if (domain is not null && DomainRule(domain) is { } ruleForName) return (ruleForName, domain);
        foreach (var (network, rule) in networks)
            if (address.AddressFamily == network.BaseAddress.AddressFamily && network.Contains(address)) return (rule, address.ToString());
        return null;
    }

    internal static IPAddress[] ProtectedAddresses(Store db)
    {
        var self = db.Get("self") ?? "";
        return [IPAddress.Loopback, IPAddress.IPv6Loopback, IPAddress.Any, IPAddress.IPv6Any,
            .. db.Nodes().Where(node => !node.Removed)
                .SelectMany(node => new[] { node.Ip, MultiplexPool.Address(self, node.Cert, node.Ip) })
                .Select(address => IPAddress.TryParse(address, out var ip) ? ip : null).OfType<IPAddress>(),
            .. NetworkInterface.GetAllNetworkInterfaces().Where(n => n.Name != ProxyCapture.Device)
                .SelectMany(n =>
                {
                    var properties = n.GetIPProperties();
                    return properties.UnicastAddresses.Select(item => item.Address)
                        .Concat(properties.GatewayAddresses.Select(item => item.Address));
                })];
    }
}

sealed class ProxyCapture(Process process) : IAsyncDisposable
{
    internal const string Device = "pnt-proxy";
    static string WindowsAdapterState => Path.Combine(App.ConfigDir, "proxy", "adapter-guid");
    SafeFileHandle? job;
    ProxyDnsPolicy? dns;
    internal bool Running => !process.HasExited && (dns?.Running ?? true);

    internal static async Task<ProxyCapture> Start(ProxyPlan plan, int port, string password, ComponentCache cache, CancellationToken token)
    {
        if (OperatingSystem.IsWindows()) await CleanupWindows(token);
        await CheckRoutes(plan, token);
        var executable = await ProxyDependency.Ensure(cache, token);
        var info = new ProcessStartInfo(executable)
        {
            WorkingDirectory = Path.GetDirectoryName(executable)!,
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var argument in new[] { "-device", "tun://" + Device, "-proxy", $"socks5://pnt:{password}@127.0.0.1:{port}",
            "-mtu", "1400", "-loglevel", "warn" }) info.ArgumentList.Add(argument);
        if (NetworkInterface.GetAllNetworkInterfaces().Any(adapter => adapter.Name == Device))
            throw new IOException($"Интерфейс {Device} уже существует.");
        var child = Process.Start(info) ?? throw new IOException("Не удалось запустить tun2socks.");
        var capture = new ProxyCapture(child);
        try
        {
            if (OperatingSystem.IsWindows()) capture.job = WindowsJob.Bind(child);
            child.OutputDataReceived += (_, e) => { if (e.Data is { } line) Console.Error.WriteLine("pnt: proxy adapter: " + line.Replace(password, "***")); };
            child.ErrorDataReceived += (_, e) => { if (e.Data is { } line) Console.Error.WriteLine("pnt: proxy adapter: " + line.Replace(password, "***")); };
            child.BeginOutputReadLine();
            child.BeginErrorReadLine();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            while (!NetworkInterface.GetAllNetworkInterfaces().Any(adapter => adapter.Name == Device))
            {
                if (!capture.Running) throw new IOException($"tun2socks завершился с кодом {child.ExitCode}.");
                try { await Task.Delay(150, timeout.Token); }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                { throw new IOException($"Интерфейс {Device} не появился."); }
            }
            if (OperatingSystem.IsWindows()) await ConfigureWindows(plan, token);
            else if (OperatingSystem.IsLinux()) await ConfigureLinux(plan, token);
            else throw new PlatformNotSupportedException("Проксирование поддерживается на Linux и Windows.");
            if (plan.DnsSuffixes.Length != 0) capture.dns = await ProxyDnsPolicy.Start(plan, token);
            ProxyHosts.Apply(plan.Hosts);
            return capture;
        }
        catch
        {
            await capture.DisposeAsync();
            throw;
        }
    }

    static async Task CheckRoutes(ProxyPlan plan, CancellationToken token)
    {
        IEnumerable<string?> existing;
        if (OperatingSystem.IsWindows())
        {
            var output = await TapAdapter.Run(token, TimeSpan.FromSeconds(15), "powershell.exe", "-NoProfile", "-NonInteractive",
                "-Command", "$ErrorActionPreference='Stop'; Get-NetRoute -PolicyStore ActiveStore | ForEach-Object DestinationPrefix");
            existing = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }
        else
        {
            var prefixes = new List<string?>();
            foreach (var family in plan.Routes.Select(route => route.BaseAddress.AddressFamily).Distinct())
            {
                var output = await TapAdapter.Run(token, TimeSpan.FromSeconds(10), "ip", family == AddressFamily.InterNetwork ? "-4" : "-6",
                    "-j", "route", "show", "table", "all");
                using var routes = JsonDocument.Parse(output);
                foreach (var entry in routes.RootElement.EnumerateArray())
                    if (entry.TryGetProperty("dst", out var address)) prefixes.Add(address.GetString());
            }
            existing = prefixes;
        }
        var networks = existing.OfType<string>().Select(ProxyControl.Network).OfType<IPNetwork>().ToArray();
        foreach (var route in plan.Routes)
            if (networks.Any(network => network.BaseAddress.AddressFamily == route.BaseAddress.AddressFamily &&
                network.PrefixLength >= route.PrefixLength && route.Contains(network.BaseAddress)))
                throw new IOException($"Маршрут прокси {route} пересекается с действующим системным маршрутом.");
    }

    static async Task ConfigureLinux(ProxyPlan plan, CancellationToken token)
    {
        Task<string> Ip(params string[] args) => TapAdapter.Run(token, TimeSpan.FromSeconds(10), "ip", args);
        await Ip("link", "set", "dev", Device, "up");
        if (plan.Routes.Any(route => route.BaseAddress.AddressFamily == AddressFamily.InterNetwork))
            await Ip("-4", "address", "add", ProxyPlan.LocalV4 + "/32", "dev", Device);
        if (plan.Routes.Any(route => route.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6))
            await Ip("-6", "address", "add", ProxyPlan.LocalV6 + "/128", "dev", Device, "nodad");
        foreach (var route in plan.Routes)
            await Ip(route.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? "-4" : "-6", "route", "add",
                route.ToString(), "dev", Device);
    }

    static async Task ConfigureWindows(ProxyPlan plan, CancellationToken token)
    {
        var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(item => item.Name == Device);
        await File.WriteAllTextAsync(WindowsAdapterState, Guid.Parse(adapter.Id).ToString("D"), token);
        var commands = new List<string>
        {
            "$ErrorActionPreference='Stop'",
            $"$index=(Get-NetAdapter -Name '{Device}' | Where-Object InterfaceGuid -eq '{{{Guid.Parse(adapter.Id):D}}}').ifIndex"
        };
        foreach (var family in plan.Routes.GroupBy(route => route.BaseAddress.AddressFamily))
        {
            var v4 = family.Key == AddressFamily.InterNetwork;
            commands.Add($"New-NetIPAddress -InterfaceIndex $index -IPAddress '{(v4 ? ProxyPlan.LocalV4 : ProxyPlan.LocalV6)}' -PrefixLength {(v4 ? 32 : 128)} -PolicyStore ActiveStore | Out-Null");
            commands.Add($"foreach ($route in '{string.Join(',', family)}'.Split(',')) {{ " +
                "if (Get-NetRoute -DestinationPrefix $route -PolicyStore ActiveStore -ErrorAction SilentlyContinue) { throw ('Маршрут уже существует: '+$route) }; " +
                $"New-NetRoute -DestinationPrefix $route -InterfaceIndex $index -NextHop '{(v4 ? "0.0.0.0" : "::")}' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null }}");
        }
        await TapAdapter.Run(token, TimeSpan.FromSeconds(35), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", string.Join(';', commands));
    }

    internal static async Task CleanupWindows(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(WindowsAdapterState)) return;
        ProxyDependency.PrepareWindowsDirectory(Path.GetDirectoryName(WindowsAdapterState)!);
        if (!Guid.TryParse(await File.ReadAllTextAsync(WindowsAdapterState, token), out var id))
            throw new IOException("Повреждена запись об интерфейсе прокси PNT.");
        var script = $"$ErrorActionPreference='Stop';$a=Get-NetAdapter -IncludeHidden | Where-Object InterfaceGuid -eq '{{{id:D}}}';" +
            "$a | ForEach-Object { if ($_.Name -ne 'pnt-proxy' -or !$_.PnPDeviceID) { throw 'Не удалось подтвердить принадлежность интерфейса PNT' }; " +
            "pnputil.exe /remove-device $_.PnPDeviceID; if ($LASTEXITCODE -ne 0) { throw 'Не удалось удалить интерфейс PNT' } }";
        await TapAdapter.Run(token, TimeSpan.FromSeconds(20), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script);
        File.Delete(WindowsAdapterState);
    }

    public async ValueTask DisposeAsync()
    {
        try { if (dns is not null) await dns.DisposeAsync(); }
        finally { await DisposeAdapter(); }
    }

    async Task DisposeAdapter()
    {
        try
        {
            if (job is not null) job.Dispose();
            else if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) when (process.HasExited) { }
            }
            await process.WaitForExitAsync();
            await CleanupWindows(CancellationToken.None);
        }
        finally { process.Dispose(); }
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
static class WindowsJob
{
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits
    {
        internal long ProcessTime, JobTime;
        internal uint Flags;
        internal nuint MinimumWorkingSet, MaximumWorkingSet;
        internal uint ActiveProcessLimit;
        internal nuint Affinity;
        internal uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedLimits
    {
        internal BasicLimits Basic;
        internal ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
        internal nuint ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    internal static SafeFileHandle Bind(Process process)
    {
        var job = CreateJobObject(0, 0);
        var limits = new ExtendedLimits { Basic = new BasicLimits { Flags = 0x2000 } }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if (!job.IsInvalid && SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<ExtendedLimits>()) &&
            AssignProcessToJobObject(job, process.SafeHandle)) return job;
        var error = Marshal.GetLastPInvokeError();
        job.Dispose();
        throw new IOException("Не удалось привязать адаптер прокси к службе PNT.", new System.ComponentModel.Win32Exception(error));
    }

    [DllImport("kernel32", SetLastError = true)]
    static extern SafeFileHandle CreateJobObject(nint attributes, nint name);
    [DllImport("kernel32", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref ExtendedLimits value, uint length);
    [DllImport("kernel32", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
}

static class ProxyHosts
{
    const string Begin = "# BEGIN PNT PROXY";
    const string End = "# END PNT PROXY";

    internal static void Apply(IEnumerable<(IPAddress Address, string Name)> entries, string? path = null)
    {
        path ??= OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts") : "/etc/hosts";
        var mappings = entries.ToArray();
        var saved = File.ReadAllBytes(path);
        if (saved.AsSpan().StartsWith(new byte[] { 0xff, 0xfe }) || saved.AsSpan().StartsWith(new byte[] { 0xfe, 0xff }))
            throw new IOException("Файл hosts использует неподдерживаемую кодировку UTF-16.");
        var original = Encoding.Latin1.GetString(saved);
        var replacement = Update(original, mappings);
        if (original == replacement) return;
        var temporary = path + ".pnt-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllBytes(temporary, Encoding.Latin1.GetBytes(replacement));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temporary, File.GetUnixFileMode(path));
            if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(saved)) throw new IOException("Файл hosts изменился во время применения правил PNT.");
            if (OperatingSystem.IsWindows()) File.Replace(temporary, path, null);
            else File.Move(temporary, path, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    internal static string Update(string original, (IPAddress Address, string Name)[] entries)
    {
        var lines = original.Split('\n').ToList();
        var first = lines.FindIndex(line => line.TrimEnd('\r') == Begin);
        if (first >= 0)
        {
            var last = lines.FindIndex(first + 1, line => line.TrimEnd('\r') == End);
            if (last < 0 || lines.Skip(first + 1).Take(last - first - 1).Any(line => line.TrimEnd('\r') == Begin))
                throw new IOException("Повреждён блок PNT в файле hosts.");
            lines.RemoveRange(first, last - first + 1);
        }
        if (entries.Length == 0) return string.Join('\n', lines);
        var existing = lines.SelectMany(line => line.Split('#')[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Skip(1))
            .Select(name => name.TrimEnd('.')).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (entries.Any(entry => existing.Contains(entry.Name)))
            throw new IOException("Одно из доменных правил PNT уже присутствует в системном файле hosts.");
        var newline = original.Contains("\r\n") || OperatingSystem.IsWindows() ? "\r\n" : "\n";
        var retained = string.Join('\n', lines);
        if (retained.Length != 0 && !retained.EndsWith('\n')) retained += newline;
        return retained + string.Join(newline, new[] { Begin }.Concat(entries.Select(entry => $"{entry.Address} {entry.Name}")).Append(End)) + newline;
    }
}

static class ProxyDependency
{
    const string Version = "2.6.0";
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(45), MaxResponseContentBufferSize = 32 * 1024 * 1024 };
    const string WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip";
    const string WintunHash = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
    internal const string TapUrl = "https://github.com/OpenVPN/tap-windows6/releases/download/9.27.0/dist.win10.zip";
    internal const string TapHash = "36e2609b7ceefedcb978ce5c48caf9e0e5af83423717c4e2e3c1d7ebeca8f62a5";

    static (string Archive, string Executable) Hashes(string platform, string arch) => (platform, arch) switch
    {
        ("linux", "amd64") => ("2c4d9891ca898ecb2b582d158612d44c66793008328852b3465b77828c867e77", "42ce074a9a225825ef5e3f21b3657af7ed25187f7cd4e6d11e0646d5d166eb04"),
        ("linux", "arm64") => ("a5b326f79585851a7518b1072e1e2610d0a1ca6803b92f0630fcf97c035b5c81", "4e48c4edbe1201e1f534d0720a08eff3bc6948c8b7ba08440ab1c945ebe045db"),
        ("linux", _) => ("d3f06b21fb06e8cf18cea0b7774c9aed5cc3baad602db9ada4ab1679edc37855", "c3968fcf3336e32e2aab4af139fbf915b19af1b892a2e14b1fe8d102a29dc3db"),
        ("windows", "amd64") => ("1429e2e3b1ea09052da2c65e5005538b5730d63da37e304f4ad6fd2698a66695", "a1f8ac84852ed9a9c7a50949cd0290b6f1594e118bf053416b9b55b7cd7ae414"),
        ("windows", "arm64") => ("e7c71f89991f9b850817e6b441e568c370292f8aea4fa9bdf70d099da7991eca", "1c04d2139d32c7a499c0f18e61efc5c6043991217faca13ff8b93c1222384263"),
        _ => ("441dfc610d0beb53e83c19a8064c4cd38b9d9546e2da9b7b9cf97df4a2210462", "936c62f05bead5d18c72debc0cb2ef270b6b8b1bf381aeef7dfa1257463f6c7a")
    };

    static string TunUrl(string asset) => $"https://github.com/xjasonlyu/tun2socks/releases/download/v{Version}/{asset}.zip";

    internal static async Task Warm(ComponentCache cache, string target, CancellationToken token)
    {
        var windows = target.StartsWith("win-", StringComparison.Ordinal);
        var platform = windows ? "windows" : "linux";
        var arch = target.Contains("arm64", StringComparison.Ordinal) ? "arm64" : "amd64";
        var packages = new List<(string Url, string Hash)> { (TunUrl($"tun2socks-{platform}-{arch}"), Hashes(platform, arch).Archive) };
        if (windows) packages.AddRange([(WintunUrl, WintunHash), (TapUrl, TapHash)]);
        foreach (var (url, hash) in packages)
        {
            using var archive = await GetArchive(cache, url, hash, token);
            Console.WriteLine($"Компонент доступен в кэше: {Path.GetFileName(new Uri(url).AbsolutePath)}");
        }
    }

    internal static async Task<string> Ensure(ComponentCache cache, CancellationToken token)
    {
        var platform = OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsLinux() ? "linux" :
            throw new PlatformNotSupportedException("Проксирование поддерживается на Linux и Windows.");
        var arch = RuntimeInformation.OSArchitecture switch
        {
            Architecture.X64 => "amd64",
            Architecture.Arm64 => "arm64",
            Architecture.X86 => "386",
            _ => throw new PlatformNotSupportedException("Для этой архитектуры нет пакета tun2socks.")
        };
        var (archiveHash, binaryHash) = Hashes(platform, arch);
        var root = Path.Combine(App.ConfigDir, "proxy");
        var folder = Path.Combine(root, Version);
        if (OperatingSystem.IsWindows())
        {
            PrepareWindowsDirectory(root);
            PrepareWindowsDirectory(folder);
        }
        else
        {
            var permissions = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(root, permissions);
            Directory.CreateDirectory(folder, permissions);
        }
        var asset = $"tun2socks-{platform}-{arch}";
        var executable = Path.Combine(folder, asset + (OperatingSystem.IsWindows() ? ".exe" : ""));
        if (!ExpectedFile(executable, binaryHash))
        {
            using var zip = await GetArchive(cache, TunUrl(asset), archiveHash, token);
            Extract(zip, Path.GetFileName(executable), executable, binaryHash);
        }
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(executable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var wintun = Path.Combine(folder, "wintun.dll");
        if (OperatingSystem.IsWindows())
        {
            var driverHash = arch switch
            {
                "amd64" => "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
                "arm64" => "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
                _ => "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931"
            };
            if (!ExpectedFile(wintun, driverHash))
            {
                using var zip = await GetArchive(cache, WintunUrl, WintunHash, token);
                Extract(zip, $"wintun/bin/{(arch == "386" ? "x86" : arch)}/wintun.dll", wintun, driverHash);
            }
        }
        return executable;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static void PrepareWindowsDirectory(string path)
    {
        var directory = new DirectoryInfo(path);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        using var owner = WindowsIdentity.GetCurrent();
        acl.SetOwner(owner.User!);
        foreach (var account in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(account, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        if (!directory.Exists) directory.Create(acl);
        else
        {
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Каталог прокси PNT не должен быть ссылкой.");
            directory.SetAccessControl(acl);
        }
    }

    static bool ExpectedFile(string path, string hash)
    {
        if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
        using var file = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(file)).Equals(hash, StringComparison.OrdinalIgnoreCase);
    }

    internal static async Task<ZipArchive> GetArchive(ComponentCache cache, string url, string hash, CancellationToken token)
    {
        var path = await cache.GetPinned(hash, 32 * 1024 * 1024, ct => Download(url, ct), token);
        return ZipFile.OpenRead(path);
    }

    static async Task<Stream> Download(string url, CancellationToken token)
    {
        var artifact = new Uri(url);
        var package = Path.GetFileName(artifact.AbsolutePath);
        byte[] bytes;
        try
        {
            using var request = await Http.GetAsync(artifact, token);
            request.EnsureSuccessStatusCode();
            bytes = await request.Content.ReadAsByteArrayAsync(token);
        }
        catch (OperationCanceledException e) when (!token.IsCancellationRequested)
        {
            throw new IOException($"Истекло время загрузки {package} с {artifact.Host}.", e);
        }
        catch (HttpRequestException e)
        {
            throw new IOException($"Не удалось загрузить {package} с {artifact.Host}. {e.Message}", e);
        }
        return new MemoryStream(bytes, writable: false);
    }

    static void Extract(ZipArchive zip, string entry, string destination, string hash)
    {
        var file = zip.GetEntry(entry) ?? throw new IOException($"В пакете прокси отсутствует {entry}.");
        var temporary = destination + ".pnt-" + Guid.NewGuid().ToString("N");
        try
        {
            file.ExtractToFile(temporary);
            if (!ExpectedFile(temporary, hash)) throw new IOException($"Контрольная сумма файла {entry} не совпала.");
            File.Move(temporary, destination, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
