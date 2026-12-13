using System.Threading.Channels;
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
using Microsoft.Win32.SafeHandles;
using Pnt.Core;
using Pnt.Tap;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Proxy;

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
    readonly Dictionary<string, ProxyRule[]> exits;
    readonly HashSet<IPAddress> protectedAddresses;
    readonly DomainAddresses domains;
    readonly bool ipv6;
    internal IPNetwork[] Routes { get; }
    internal string[] DnsRules { get; }
    internal int DestinationCount => exits.Count;
    internal ProxyRule[] ExitsFor(string destination) => exits[destination];
    internal const string LocalV4 = "198.18.0.1";
    internal const string LocalV6 = "fd86:706e:7470::1";
    static readonly IPNetwork DomainV4 = IPNetwork.Parse("198.18.0.0/15");
    static readonly IPNetwork DomainV6 = IPNetwork.Parse("fd86:706e:7470::/48");
    static readonly IPNetwork[] ReservedV4 = [DomainV4, IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("224.0.0.0/4")];
    static readonly IPNetwork[] ReservedV6 = [DomainV6, IPNetwork.Parse("fe80::/10"), IPNetwork.Parse("ff00::/8")];

    static bool Conflicts(IPNetwork network, IEnumerable<IPAddress> addresses)
    {
        var reserved = network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? ReservedV4 : ReservedV6;
        return addresses.Any(network.Contains) ||
            reserved.Any(prefix => prefix.Contains(network.BaseAddress) || network.Contains(prefix.BaseAddress));
    }

    internal static bool AllowsGroupDestination(string destination, IPAddress[] addresses, bool ipv6) =>
        ProxyControl.Network(destination) is { } network
            ? (ipv6 || network.BaseAddress.AddressFamily == AddressFamily.InterNetwork) && !Conflicts(network, addresses)
            : !destination.StartsWith("*.", StringComparison.Ordinal) ||
                !addresses.Any(address => DomainV4.Contains(address) || ipv6 && DomainV6.Contains(address));

    internal ProxyPlan(IEnumerable<ProxyRule> rules, IEnumerable<IPAddress> protectedAddresses, bool ipv6 = true,
        DomainAddresses? domains = null)
    {
        this.ipv6 = ipv6;
        this.protectedAddresses = protectedAddresses.ToHashSet();
        this.domains = domains ?? new DomainAddresses();
        var prefixes = new List<(IPNetwork Network, ProxyRule Rule)>();
        var exact = new List<IPAddress>();
        var masks = new List<ProxyRule>();
        exits = rules.GroupBy(rule => rule.Destination, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.OrderBy(rule => rule.Priority).ToArray(), StringComparer.Ordinal);
        foreach (var candidates in exits.Values)
        {
            var rule = candidates[0];
            if (ProxyControl.Network(rule.Destination) is { } network)
            {
                if (!ipv6 && network.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6)
                    throw new IOException("IPv6 недоступен на узле применения правила.");
                if (Conflicts(network, this.protectedAddresses))
                    throw new ArgumentException($"Маршрут {network} пересекается с локальным, служебным или зарезервированным адресом.");
                prefixes.Add((network, rule));
                continue;
            }
            if (rule.Destination.StartsWith("*.", StringComparison.Ordinal)) masks.Add(rule);
            else exactRules.Add(rule.Destination, rule);
        }
        networks = prefixes.OrderByDescending(pair => pair.Network.PrefixLength).ToArray();
        wildcards = masks.OrderByDescending(rule => rule.Destination.Length).ToArray();
        DnsRules = [.. exactRules.Keys, .. wildcards.Select(rule => rule.Destination)];
        if (wildcards.Length != 0 && this.protectedAddresses.Any(address => DomainV4.Contains(address) || ipv6 && DomainV6.Contains(address)))
            throw new ArgumentException("Служебная подсеть для масок доменов пересекается с адресом узла PNT.");
        lock (this.domains)
        {
            foreach (var name in exactRules.Keys)
                exact.AddRange(Bind(name));
        }
        var domainRoutes = wildcards.Length == 0
            ? exact.Select(address => new IPNetwork(address, address.GetAddressBytes().Length * 8))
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

    internal static IPAddress[] ProtectedAddresses(Store db, TapProxyPort? tap = null)
    {
        var self = db.Get("self") ?? "";
        return [IPAddress.Loopback, IPAddress.IPv6Loopback, IPAddress.Any, IPAddress.IPv6Any,
            .. db.Nodes().Where(node => !node.Removed)
                .SelectMany(node => new[] { node.Ip, MultiplexPool.Address(self, node.Cert, node.Ip) })
                .Select(address => IPAddress.TryParse(address, out var ip) ? ip : null).OfType<IPAddress>(),
            .. NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(n =>
                {
                    var properties = n.GetIPProperties();
                    return properties.UnicastAddresses.Select(item => item.Address)
                        .Concat(properties.GatewayAddresses.Select(item => item.Address))
                        .Where(address => tap?.IsInterface(n) != true || !ProxyTapRoutes.IsServiceAddress(address));
                })];
    }
}

sealed class ProxyCapture(Process process, ProxyPlan plan, TapProxyPort tap, ProxyTapRoutes routes) : IAsyncDisposable
{
    internal const string Device = "pnt-proxy"; // Legacy Windows adapter checkpoint.
    static string WindowsAdapterState => Path.Combine(App.ConfigDir, "proxy", "adapter-guid");
    readonly CancellationTokenSource stop = new();
    readonly Channel<byte[]> packets = Channel.CreateBounded<byte[]>(128);
    Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? receiver;
    Task read = Task.CompletedTask;
    Task write = Task.CompletedTask;
    SafeFileHandle? job;
    ProxyDnsPolicy? dns;
    internal bool Running => tap.Active && !process.HasExited && !read.IsCompleted && !write.IsCompleted && (dns?.Running ?? true);

    internal static async Task<ProxyCapture> Start(ProxyPlan plan, TapProxyPort tap, IPEndPoint socks, string password, CancellationToken token)
    {
        var routes = new ProxyTapRoutes(tap, plan);
        var executable = await ProxyPacketHelper.Ensure(token);
        var info = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        info.ArgumentList.Add(socks.ToString());
        info.ArgumentList.Add(password);
        var child = Process.Start(info) ?? throw new IOException("Не удалось запустить обработчик пакетов прокси PNT.");
        var capture = new ProxyCapture(child, plan, tap, routes);
        try
        {
            if (OperatingSystem.IsWindows()) capture.job = WindowsJob.Bind(child);
            child.ErrorDataReceived += (_, e) => { if (e.Data is { } line) Console.Error.WriteLine("pnt: proxy packets: " + line.Replace(password, "***")); };
            child.BeginErrorReadLine();
            using var ready = CancellationTokenSource.CreateLinkedTokenSource(token);
            ready.CancelAfter(TimeSpan.FromSeconds(10));
            var greeting = new byte[2];
            await child.StandardOutput.BaseStream.ReadExactlyAsync(greeting, ready.Token);
            if (greeting[0] != 0 || greeting[1] != 0) throw new IOException("Обработчик пакетов прокси вернул неверный ответ.");
            capture.receiver = capture.Receive;
            tap.Attach(capture.receiver);
            capture.read = capture.ReadPackets();
            capture.write = capture.WritePackets();
            await routes.Install(token);
            if (plan.DnsRules.Length != 0) capture.dns = await ProxyDnsPolicy.Start(plan, tap, token);
            return capture;
        }
        catch
        {
            await capture.DisposeAsync();
            throw;
        }
    }

    ValueTask Receive(ReadOnlyMemory<byte> packet, CancellationToken token)
    {
        var span = packet.Span;
        var destination = span.Length >= 20 && span[0] >> 4 == 4 ? new IPAddress(span.Slice(16, 4)) :
            span.Length >= 40 && span[0] >> 4 == 6 ? new IPAddress(span.Slice(24, 16)) : null;
        if (!stop.IsCancellationRequested && destination is not null && plan.Match(destination) is not null)
            packets.Writer.TryWrite(packet.ToArray());
        return ValueTask.CompletedTask;
    }

    async Task ReadPackets()
    {
        var stream = process.StandardOutput.BaseStream;
        var length = new byte[2];
        try
        {
            while (!stop.IsCancellationRequested && tap.Active)
            {
                await stream.ReadExactlyAsync(length, stop.Token);
                var size = BinaryPrimitives.ReadUInt16BigEndian(length);
                if (size == 0 || size > TapProxyPort.Mtu) throw new IOException("Неверная длина пакета прокси PNT.");
                var packet = new byte[size];
                await stream.ReadExactlyAsync(packet, stop.Token);
                if (packet[0] >> 4 is 4 or 6) await tap.Inject(packet, stop.Token);
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            if (!stop.IsCancellationRequested && tap.Active) Console.Error.WriteLine("pnt: proxy packets: " + e.Message);
        }
    }

    async Task WritePackets()
    {
        var stream = process.StandardInput.BaseStream;
        var buffer = new byte[2 + TapProxyPort.Mtu];
        try
        {
            await foreach (var packet in packets.Reader.ReadAllAsync(stop.Token))
            {
                BinaryPrimitives.WriteUInt16BigEndian(buffer, (ushort)packet.Length);
                packet.CopyTo(buffer, 2);
                await stream.WriteAsync(buffer.AsMemory(0, packet.Length + 2), stop.Token);
                await stream.FlushAsync(stop.Token);
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            if (!stop.IsCancellationRequested && tap.Active) Console.Error.WriteLine("pnt: proxy packets: " + e.Message);
        }
    }

    internal static async Task CleanupWindows(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(WindowsAdapterState)) return;
        ProxyDependency.PrepareWindowsDirectory(Path.GetDirectoryName(WindowsAdapterState)!);
        var state = await File.ReadAllLinesAsync(WindowsAdapterState, token);
        var device = state.Length == 2 ? state[1] : Device;
        if (state.Length is not (1 or 2) || !Guid.TryParse(state[0], out var id) ||
            (device != Device && (!device.StartsWith(Device + "-", StringComparison.Ordinal) ||
                !int.TryParse(device.AsSpan(Device.Length + 1), NumberStyles.None, CultureInfo.InvariantCulture, out _))))
            throw new IOException("Повреждена запись об устаревшем интерфейсе прокси PNT.");
        await TapAdapter.Run(token, TimeSpan.FromSeconds(20), "powershell.exe", "-NoProfile", "-NonInteractive",
            "-Command", WindowsRemovalScript(id, device, onlyDisconnected: false));
        File.Delete(WindowsAdapterState);
    }

    internal static string WindowsRemovalScript(Guid id, string device, bool onlyDisconnected) => $$"""
        $ErrorActionPreference = 'Stop'
        $networkClass = '{4d36e972-e325-11ce-bfc1-08002be10318}'
        $connection = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Network\$networkClass\{{id:B}}\Connection" -ErrorAction SilentlyContinue
        if (!$connection) { return }
        $instance = $connection.PnpInstanceID
        if ($connection.Name -ne '{{device}}' -or $instance -notmatch '^SWD\\Wintun\\\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$') {
            throw 'Не удалось подтвердить принадлежность интерфейса PNT.'
        }
        $devices = @(Get-PnpDevice -Class Net | Where-Object InstanceId -eq $instance)
        if ($devices.Count -eq 0) { return }
        if ($devices.Count -ne 1 -or $devices[0].FriendlyName -ne 'tun2socks Tunnel') {
            throw 'Не удалось подтвердить, что устройство Wintun принадлежит прокси PNT.'
        }
        if ({{(onlyDisconnected ? "$true" : "$false")}} -and $devices[0].Present -ne $false) {
            throw 'Интерфейс {{device}} уже занят подключённым устройством Wintun.'
        }
        pnputil.exe /remove-device $instance
        if ($LASTEXITCODE -ne 0) { throw "Не удалось удалить интерфейс PNT (код pnputil $LASTEXITCODE)." }
        """;

    public async ValueTask DisposeAsync()
    {
        try
        {
            try { if (dns is not null) await dns.DisposeAsync(); }
            finally { await routes.DisposeAsync(); }
        }
        finally
        {
            if (receiver is not null) tap.Detach(receiver);
            packets.Writer.TryComplete();
            stop.Cancel();
            if (job is not null) job.Dispose();
            else if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) when (process.HasExited) { }
            }
            try
            {
                await process.WaitForExitAsync();
                await Task.WhenAll(read, write);
            }
            finally { process.Dispose(); stop.Dispose(); }
        }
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

static class ProxyLegacyHosts
{
    const string Begin = "# BEGIN PNT PROXY";
    const string End = "# END PNT PROXY";

    internal static async Task Remove(string? path, CancellationToken token)
    {
        path ??= OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts") : "/etc/hosts";
        for (var attempt = 0; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var target = OperatingSystem.IsWindows() ? path : File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;
                RemoveBlock(target);
                return;
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return; }
            catch (IOException e) when (OperatingSystem.IsWindows() && attempt < 8 &&
                (e.HResult == unchecked((int)0x80070020) || e.HResult == unchecked((int)0x80070021)))
            {
                await Task.Delay(125, token);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new IOException($"Не удалось удалить старые записи прокси из {path}. {e.Message}", e);
            }
        }
    }

    static void RemoveBlock(string path)
    {
        var saved = File.ReadAllBytes(path);
        var original = Encoding.Latin1.GetString(saved);
        var replacement = RemoveBlock(original, out var removed);
        if (!removed) return;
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

    static string RemoveBlock(string original, out bool removed)
    {
        var lines = original.Split('\n').ToList();
        var first = lines.FindIndex(line => line.TrimEnd('\r') == Begin);
        removed = first >= 0;
        while (first >= 0)
        {
            var last = lines.FindIndex(first + 1, line => line.TrimEnd('\r') == End);
            if (last < 0 || lines.Skip(first + 1).Take(last - first - 1).Any(line => line.TrimEnd('\r') == Begin))
                throw new IOException("Повреждён блок PNT в файле hosts.");
            lines.RemoveRange(first, last - first + 1);
            first = lines.FindIndex(first, line => line.TrimEnd('\r') == Begin);
        }
        return removed ? string.Join('\n', lines) : original;
    }
}

static class ProxyDependency
{
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(45), MaxResponseContentBufferSize = 32 * 1024 * 1024 };
    internal const string TapUrl = "https://github.com/OpenVPN/tap-windows6/releases/download/9.27.0/dist.win10.zip";
    internal const string TapHash = "36e2609b7ceefedcb978ce5c48caf9e0e5af83423717c4e2e3c1d7ebca8f62a5";
    internal const string WinFspUrl = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi";
    internal const string WinFspHash = "36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19";

    internal static async Task Warm(ComponentCache cache, string target, CancellationToken token)
    {
        if (!target.StartsWith("win-", StringComparison.Ordinal)) return;
        using var archive = await GetArchive(cache, TapUrl, TapHash, token);
        Console.WriteLine("Компонент TAP-Windows6 доступен в кэше.");
        using var winFsp = await GetInstaller(cache, WinFspUrl, WinFspHash, token);
        Console.WriteLine("Компонент WinFsp доступен в кэше.");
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

    internal static async Task<ZipArchive> GetArchive(ComponentCache? cache, string url, string hash, CancellationToken token)
    {
        var input = await GetInstaller(cache, url, hash, token);
        try { return new ZipArchive(input, ZipArchiveMode.Read); }
        catch { await input.DisposeAsync(); throw; }
    }

    internal static async Task<Stream> GetInstaller(ComponentCache? cache, string url, string hash, CancellationToken token)
    {
        if (cache is not null)
        {
            return await cache.OpenPinned(hash, 32 * 1024 * 1024, ct => Download(url, ct), token);
        }
        var input = await Download(url, token);
        try
        {
            if (Convert.ToHexStringLower(await System.Security.Cryptography.SHA256.HashDataAsync(input, token)) != hash)
                throw new IOException("Контрольная сумма системного компонента PNT не совпадает.");
            input.Position = 0;
            return input;
        }
        catch { await input.DisposeAsync(); throw; }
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
}
