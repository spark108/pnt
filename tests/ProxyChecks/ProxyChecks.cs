using System.Net;
using System.Net.Sockets;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;

namespace Pnt;

static class ProxyChecks
{
    static void Check(bool success, string message)
    {
        if (!success) throw new Exception(message);
    }

    public static async Task Main(string[] arguments)
    {
        if (arguments is ["--process-trace"])
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            await CheckWindowsProcessTrace();
            return;
        }
        var directory = Directory.CreateTempSubdirectory("pnt-proxy-check-");
        Environment.SetEnvironmentVariable("PNT_DATA_DIR", directory.FullName);
        Environment.SetEnvironmentVariable("PNT_CONFIG_DIR", directory.FullName);
        Environment.SetEnvironmentVariable("PNT_DISABLE_QUIC", "1");
        Environment.SetEnvironmentVariable("PNT_MANAGE_FIREWALL", "0");
        try
        {
            Check(ProxyControl.Normalize("WWW.Spark108.RU.") == "www.spark108.ru", "Domain normalization");
            Check(ProxyControl.Normalize("*.SPARK108.RU.") == "*.spark108.ru", "Wildcard normalization");
            Check(ProxyControl.Normalize("*.пример.рф") == "*.xn--e1afmkfd.xn--p1ai", "IDN wildcard normalization");
            Check(ProxyControl.Normalize("10.20.30.42/24") == "10.20.30.0/24", "IPv4 mask normalization");
            Check(ProxyControl.Normalize("2001:db8:1::1/48") == "2001:db8:1::/48", "IPv6 mask normalization");
            var rules = new ProxyRule[] { new("10.20.0.0/16", "wide"), new("10.20.30.0/24", "specific"),
                new("www.spark108.ru", "web"), new("2001:db8::/32", "ipv6"),
                new("10.20.30.0/24", "specific-backup", 2), new("www.spark108.ru", "web-backup", 2) };
            var plan = new ProxyPlan(rules, []);
            Check(plan.DestinationCount == 4 && plan.Routes.Distinct().Count() == plan.Routes.Length &&
                plan.DnsRules is ["www.spark108.ru"] && plan.ExitsFor("10.20.30.0/24").Length == 2, "Backup exits duplicated routes or DNS entries");
            Check(plan.Match(IPAddress.Parse("10.20.30.40"))?.Rule.Exit == "specific", "Longest prefix selection");
            Check(plan.Match(IPAddress.Parse("2001:db8::1"))?.Rule.Exit == "ipv6", "IPv6 matching");
            Check(plan.Match(IPAddress.Parse("10.21.30.40")) is null, "Unmatched address");
            await CheckExactDns(plan);
            await CheckLegacyHostsCleanup(directory.FullName);
            try
            {
                _ = new ProxyPlan(rules, [IPAddress.Parse("10.20.30.40")]);
                throw new InvalidOperationException("Proxy captured a PNT endpoint");
            }
            catch (ArgumentException) { }
            await CheckWildcardDns();
            await CheckExternalDns();
            await CheckAutomaticBind(directory.FullName);
            await CheckTapPacketBridge(directory.FullName, ipv6: false);
            await CheckTapPacketBridge(directory.FullName, ipv6: true);
            var commands = new[] { "add", "remove", "list", "enable", "disable", "status", "trace" };
            foreach (var action in commands)
            {
                var args = action is "add" or "remove" ? new[] { "proxy", action, "example.net", "exit", "target" }
                    : action == "list" ? new[] { "proxy", "list", "target" } : new[] { "proxy", action };
                var code = await CommandLine.Run(args, parsed => Task.FromResult(parsed.SequenceEqual(args) ? 0 : 1), true);
                Check(code == 0, "CLI parsing for " + action);
            }
            foreach (var direction in new[] { "up", "down" })
            {
                string[] expected = ["proxy", "priority-" + direction, "example.net", "exit"];
                Check(await CommandLine.Run(["proxy", "priority", direction, "example.net", "exit"], parsed =>
                    Task.FromResult(parsed.SequenceEqual(expected) ? 0 : 1), true) == 0, "CLI priority " + direction + " parsing");
            }
            Check(await CommandLine.Run(["proxy", "list", "--out", "exit", "target"], parsed =>
                Task.FromResult(parsed is ["proxy", "list", "target", "--out", "exit"] ? 0 : 1), true) == 0, "CLI exit filter parsing");
            Check(await CommandLine.Run(["proxy", "dns", "bind"], parsed =>
                Task.FromResult(parsed is ["proxy", "dns-bind"] ? 0 : 1), true) == 0, "BIND configuration CLI parsing");
            Check(await CommandLine.Run(["proxy", "tracetest", "1234"], parsed =>
                Task.FromResult(parsed is ["proxy", "tracetest", "1234"] ? 0 : 1), true) == 0, "Process trace CLI parsing");
            CheckStraceDestinations();
            CheckReleaseKits(directory.FullName);
            if (OperatingSystem.IsWindows())
            {
                await CheckWindowsAdapterCleanup();
                await CheckWindowsHostsSharing(directory.FullName);
            }
            await CheckTransport(directory.FullName);
            Console.WriteLine("PASS: proxy CLI, DNS, exit priorities, TCP/UDP failover, replicated proxy groups, trace and cluster cache");
        }
        finally { directory.Delete(recursive: true); }
    }

    static void CheckStraceDestinations()
    {
        var parser = new ProcessNetworkTrace.StraceDestinations();
        var destinations = new List<(string Protocol, string EndPoint)>();
        void Read(string line) => parser.Read(line, thread => thread == 101,
            (protocol, endpoint) => destinations.Add((protocol, endpoint.ToString())));
        Read("""[pid 101] sendto(3<UDP:[0.0.0.0:59399]>, ""..., 74, 0, {sa_family=AF_INET, sin_port=htons(19328), sin_addr=inet_addr("104.29.150.168")}, 16) = 74""");
        Read("""[pid 102] sendto(3<UDP:[0.0.0.0:59399]>, ""..., 74, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.1")}, 16) = 74""");
        Read("""[pid 101] socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 4<socket:[1134]>""");
        Read("""[pid 101] connect(4<socket:[1134]>, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("192.0.2.25")}, 16) = -1 EINPROGRESS (Operation now in progress)""");
        Read("""write(4<TCPv6:[[::1]:57980->[2001:db8::2]:443]>, ""..., 74) = 74""");
        Read("""sendmsg(5<UDPv6:[[::1]:57984]>, {msg_name={sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::3", &sin6_addr), sin6_scope_id=0}, msg_namelen=28}, 0) = 12""");
        Read("""write(6<UDP:[10.0.0.1:57984->192.0.2.53:53]>, ""..., 12) = 12""");
        Check(destinations.SequenceEqual([("UDP", "104.29.150.168:19328"), ("TCP", "192.0.2.25:8443"),
            ("TCP", "[2001:db8::2]:443"), ("UDP", "[2001:db8::3]:53"), ("UDP", "192.0.2.53:53")]),
            "Process trace decoded unexpected endpoints: " + string.Join(", ", destinations));
    }

    [SupportedOSPlatform("windows")]
    static async Task CheckWindowsProcessTrace()
    {
        using var current = Process.GetCurrentProcess();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var sender = new UdpClient(AddressFamily.InterNetwork);
        var tcpTarget = (IPEndPoint)listener.LocalEndpoint;
        var udpTarget = (IPEndPoint)receiver.Client.LocalEndPoint!;
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tcp = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var udp = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var trace = ProcessNetworkTrace.Windows(current, () => ready.TrySetResult(), (protocol, endpoint) =>
        {
            if (protocol == "TCP" && endpoint.Equals(tcpTarget)) tcp.TrySetResult();
            if (protocol == "UDP" && endpoint.Equals(udpTarget)) udp.TrySetResult();
        }, stop.Token);
        try
        {
            if (await Task.WhenAny(trace, ready.Task.WaitAsync(stop.Token)) == trace) await trace;
            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(tcpTarget, stop.Token);
            await sender.SendAsync(new byte[] { 1 }, udpTarget, stop.Token);
            await Task.WhenAll(tcp.Task, udp.Task).WaitAsync(stop.Token);
            Console.WriteLine("PASS: Windows ETW observed real TCP and UDP destinations for the selected PID.");
        }
        finally
        {
            stop.Cancel();
            await trace;
        }
    }

    sealed class PacketAdapter : TapAdapter
    {
        internal override byte[] Mac { get; } = [2, 1, 2, 3, 4, 5];
        internal byte[]? Written { get; private set; }
        internal override ValueTask<int> Read(byte[] frame, CancellationToken token) => throw new NotSupportedException();
        internal override ValueTask Write(byte[] frame, CancellationToken token)
        {
            Written = frame;
            return ValueTask.CompletedTask;
        }
        public override ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    static async Task CheckTapPacketBridge(string root, bool ipv6)
    {
        var arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();
        var rid = (OperatingSystem.IsWindows() ? "win-" : "linux-") + arch;
        using var bundle = Assembly.GetExecutingAssembly().GetManifestResourceStream($"pnt.proxy-packets.{rid}.gz") ??
            throw new IOException($"Packet helper missing for {rid}");
        using var gzip = new GZipStream(bundle, CompressionMode.Decompress);
        var executable = Path.Combine(root, OperatingSystem.IsWindows() ? "packets.exe" : "packets");
        if (!File.Exists(executable))
        {
            using var extracted = File.Create(executable);
            await gzip.CopyToAsync(extracted);
        }
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(executable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var relay = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        const string password = "fixture";
        var info = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true };
        info.ArgumentList.Add(listener.LocalEndpoint.ToString()!);
        info.ArgumentList.Add(password);
        using var child = Process.Start(info)!;
        try
        {
            var length = new byte[2];
            var input = child.StandardInput.BaseStream;
            var output = child.StandardOutput.BaseStream;
            await output.ReadExactlyAsync(length, token);
            Check(BinaryPrimitives.ReadUInt16BigEndian(length) == 0, "Packet helper did not signal readiness");
            var adapter = new PacketAdapter();
            var tap = new TapProxyPort(adapter, IPAddress.Parse("37.0.0.4"));
            tap.Attach(async (packet, cancellation) =>
            {
                BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)packet.Length);
                await input.WriteAsync(length, cancellation);
                await input.WriteAsync(packet, cancellation);
                await input.FlushAsync(cancellation);
            });
            var local = ipv6 ? IPAddress.Parse(ProxyPlan.LocalV6) : tap.Address;
            var destination = new IPEndPoint(IPAddress.Parse(ipv6 ? "2001:db8::8" : "203.0.113.8"), 443);
            var payload = "packet through TAP"u8.ToArray();
            var header = ipv6 ? 40 : 20;
            var packet = UdpPacket(local, destination, payload);
            var frame = new byte[14 + packet.Length];
            adapter.Mac.CopyTo(frame, 6);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), ipv6 ? (ushort)0x86dd : (ushort)0x0800);
            packet.CopyTo(frame, 14);
            Check(!await tap.Offer(frame, token), "An ordinary TAP frame was intercepted by proxy");
            TapProxyPort.GatewayMac.CopyTo(frame, 0);
            Check(await tap.Offer(frame, token), "The proxy gateway frame was not intercepted");
            using var control = await listener.AcceptTcpClientAsync(token);
            var stream = control.GetStream();
            Check((await SocksRequest.Read(stream, password, token)).Command == 3, "Packet helper did not establish a SOCKS UDP association");
            await SocksRequest.Reply(stream, 0, (IPEndPoint)relay.Client.LocalEndPoint!, token);
            var forwarded = await relay.ReceiveAsync(token);
            Check(SocksRequest.ParseDatagram(forwarded.Buffer, out var remote, out var offset) && remote.Equals(destination) &&
                forwarded.Buffer.AsSpan(offset).SequenceEqual(payload), "IP packet lost its destination through the TAP bridge");
            var reply = "reply"u8.ToArray();
            await relay.SendAsync(SocksRequest.Datagram(destination, reply), forwarded.RemoteEndPoint, token);
            await output.ReadExactlyAsync(length, token);
            var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await output.ReadExactlyAsync(response, token);
            await tap.Inject(response, token);
            Check(adapter.Written is { } result && result.AsSpan(0, 6).SequenceEqual(adapter.Mac) &&
                result.AsSpan(6, 6).SequenceEqual(TapProxyPort.GatewayMac) &&
                response.AsSpan(ipv6 ? 8 : 12, ipv6 ? 16 : 4).SequenceEqual(destination.Address.GetAddressBytes()) &&
                response.AsSpan(ipv6 ? 24 : 16, ipv6 ? 16 : 4).SequenceEqual(local.GetAddressBytes()) &&
                response.AsSpan(header + 8).SequenceEqual(reply), "The reply was not injected back into the same TAP adapter");
        }
        finally
        {
            listener.Stop();
            if (!child.HasExited) child.Kill();
            await child.WaitForExitAsync();
        }
    }

    static byte[] UdpPacket(IPAddress source, IPEndPoint destination, byte[] payload)
    {
        var ipv6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        var header = ipv6 ? 40 : 20;
        var packet = new byte[header + 8 + payload.Length];
        var udp = packet.AsSpan(header);
        BinaryPrimitives.WriteUInt16BigEndian(udp, 40_000);
        BinaryPrimitives.WriteUInt16BigEndian(udp[2..], (ushort)destination.Port);
        BinaryPrimitives.WriteUInt16BigEndian(udp[4..], (ushort)udp.Length);
        payload.CopyTo(udp[8..]);
        if (ipv6)
        {
            packet[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)udp.Length);
            packet[6] = 17;
            packet[7] = 64;
            source.GetAddressBytes().CopyTo(packet, 8);
            destination.Address.GetAddressBytes().CopyTo(packet, 24);
            var checksum = Checksum(udp, Sum(packet.AsSpan(8, 32)) + (uint)udp.Length + 17);
            BinaryPrimitives.WriteUInt16BigEndian(udp[6..], checksum == 0 ? ushort.MaxValue : checksum);
        }
        else
        {
            packet[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
            packet[8] = 64;
            packet[9] = 17;
            source.GetAddressBytes().CopyTo(packet, 12);
            destination.Address.GetAddressBytes().CopyTo(packet, 16);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), Checksum(packet.AsSpan(0, 20)));
        }
        return packet;
    }

    static uint Sum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (var i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes[i..]);
        return sum + (bytes.Length % 2 == 0 ? 0 : (uint)bytes[^1] << 8);
    }

    static ushort Checksum(ReadOnlySpan<byte> bytes, uint seed = 0)
    {
        var sum = Sum(bytes) + seed;
        while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    static async Task CheckExactDns(ProxyPlan plan)
    {
        const string name = "www.spark108.ru";
        Check(plan.DnsRules.SequenceEqual([name]) &&
            ProxyDnsPolicy.Namespaces(plan, windows: true).SequenceEqual([name]) &&
            ProxyDnsPolicy.Namespaces(plan, windows: false).SequenceEqual(["~" + name]),
            "An exact-only plan must enable DNS and register the hostname on both platforms");
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await using var dns = new ProxyDns(plan, new IPEndPoint(IPAddress.Loopback, 0),
            [(IPEndPoint)upstream.Client.LocalEndPoint!], new HashSet<IPAddress> { IPAddress.Loopback });
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        using var client = new UdpClient(AddressFamily.InterNetwork);
        client.Connect(dns.Endpoint);
        foreach (var (type, length) in new[] { ((ushort)1, 4), ((ushort)28, 16) })
        {
            await client.SendAsync(DnsQuery(name, type).AsMemory(), token);
            var answer = (await client.ReceiveAsync(token)).Buffer;
            Check(answer[7] == 1, "Exact domain DNS returned no address");
            var address = new IPAddress(answer.AsSpan(answer.Length - length));
            Check(plan.Match(address) is { Host: name, Rule.Exit: "web" } &&
                plan.Routes.Contains(new IPNetwork(address, length * 8)), "Exact DNS answer lost the rule or route");
        }
        var subdomain = DnsQuery("sub." + name, 1);
        await client.SendAsync(subdomain.AsMemory(), token);
        var upstreamQuery = await upstream.ReceiveAsync(token);
        Check(upstreamQuery.Buffer.SequenceEqual(subdomain), "An exact rule captured a subdomain");
        upstreamQuery.Buffer[2] |= 0x80;
        await upstream.SendAsync(upstreamQuery.Buffer, upstreamQuery.RemoteEndPoint, token);
        Check((await client.ReceiveAsync(token)).Buffer.SequenceEqual(upstreamQuery.Buffer), "PNT changed the upstream reply");
    }

    static async Task CheckLegacyHostsCleanup(string directory)
    {
        var path = Path.Combine(directory, "legacy.hosts");
        const string firstLine = "127.0.0.1 localhost\r\n";
        const string manualEntry = "192.0.2.18 api.example.net # manual\r\n";
        const string legacy = "# BEGIN PNT PROXY\r\n198.19.38.147 api.example.net\r\n# END PNT PROXY\r\n";
        await File.WriteAllTextAsync(path, firstLine + legacy + manualEntry);
        await ProxyLegacyHosts.Remove(path, CancellationToken.None);
        Check(await File.ReadAllTextAsync(path) == firstLine + manualEntry, "Migration removed a user-managed hosts entry");
        File.SetLastWriteTimeUtc(path, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        var lastWrite = File.GetLastWriteTimeUtc(path);
        await ProxyLegacyHosts.Remove(path, CancellationToken.None);
        Check(File.GetLastWriteTimeUtc(path) == lastWrite, "Migration rewrote a hosts file without PNT entries");
    }

    static async Task CheckWindowsHostsSharing(string directory)
    {
        var path = Path.Combine(directory, "locked.hosts");
        const string original = "127.0.0.1 localhost\r\n";
        const string legacy = "# BEGIN PNT PROXY\r\n198.19.38.147 api.example.net\r\n# END PNT PROXY\r\n";
        await File.WriteAllTextAsync(path, original + legacy);
        Task update;
        using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            update = ProxyLegacyHosts.Remove(path, CancellationToken.None);
            Check(!update.IsCompleted, "A sharing violation ended hosts replacement without retrying");
            Check(await File.ReadAllTextAsync(path) == original + legacy, "A failed replacement modified hosts");
        }
        await update;
        Check(await File.ReadAllTextAsync(path) == original, "Hosts cleanup did not restore the original file");
    }

    static async Task CheckWindowsAdapterCleanup()
    {
        var id = Guid.Parse("d232f73e-9419-4637-8007-eb4194731e8d");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task<string> Run(bool disconnectedOnly, bool present, string name = "pnt-proxy", string driver = "Wintun",
            string expectedName = "pnt-proxy", bool exists = true)
        {
            var device = $@"SWD\{driver}\{id:B}";
            var fixture = $$"""
                function Get-ItemProperty {
                    param($LiteralPath, $ErrorAction)
                    if (!$LiteralPath.EndsWith('\{{id:B}}\Connection')) { throw 'Unexpected adapter GUID' }
                    @{Name = '{{name}}'; PnpInstanceID = '{{device}}'}
                }
                function Get-PnpDevice {
                    param($Class)
                    if ($Class -ne 'Net') { throw 'Unexpected PnP lookup' }
                    if ({{(exists ? "$true" : "$false")}}) {
                        [pscustomobject]@{InstanceId = '{{device}}'; FriendlyName = 'tun2socks Tunnel'; Present = {{(present ? "$true" : "$false")}}}
                    }
                }
                function pnputil.exe {
                    if ($args.Length -ne 2 -or $args[0] -ne '/remove-device' -or $args[1] -ne '{{device}}') {
                        throw 'Unexpected removal command'
                    }
                    $global:LASTEXITCODE = 0
                    Write-Output 'Removed test device'
                }
                """;
            return TapAdapter.Run(timeout.Token, TimeSpan.FromSeconds(10), "powershell.exe", "-NoProfile",
                "-NonInteractive", "-Command", fixture + "\n" + ProxyCapture.WindowsRemovalScript(id, expectedName, disconnectedOnly));
        }

        Check((await Run(disconnectedOnly: true, present: false)).Trim() == "Removed test device",
            "A disconnected Wintun adapter was not cleaned up");
        Check((await Run(disconnectedOnly: false, present: true)).Trim() == "Removed test device",
            "A recorded Wintun adapter was not cleaned up");
        Check((await Run(disconnectedOnly: false, present: true, name: "pnt-proxy-2", expectedName: "pnt-proxy-2")).Trim() ==
            "Removed test device", "A recorded fallback alias was not cleaned up");
        Check(string.IsNullOrWhiteSpace(await Run(disconnectedOnly: true, present: false, exists: false)),
            "An already-removed legacy PnP device should not be removed again");
        foreach (var (present, name, driver) in new[] { (true, "pnt-proxy", "Wintun"),
            (false, "another-tunnel", "Wintun"), (false, "pnt-proxy", "AnotherDriver") })
        {
            try
            {
                await Run(disconnectedOnly: true, present: present, name: name, driver: driver);
                throw new InvalidOperationException("Cleanup accepted an active or unrelated device");
            }
            catch (IOException e) when (e.Message.Contains("pnt-proxy") || e.Message.Contains("PNT")) { }
        }
    }

    static async Task CheckWildcardDns()
    {
        const string mask = "*.spark108.ru";
        Check(ProxyControl.Matches(mask, "a.b.spark108.ru"), "Nested subdomain did not match");
        foreach (var name in new[] { "spark108.ru", "notspark108.ru", "a.spark108.ru.example", "a..spark108.ru", mask })
            Check(!ProxyControl.Matches(mask, name), "Unexpected wildcard match for " + name);
        foreach (var invalid in new[] { "www.*.spark108.ru", "**.spark108.ru", "*.127.0.0.1", "*.spark108..ru", "*." })
        {
            try
            {
                _ = ProxyControl.Normalize(invalid);
                throw new InvalidOperationException("Accepted invalid wildcard " + invalid);
            }
            catch (ArgumentException) { }
        }

        var addresses = new ProxyPlan.DomainAddresses();
        var plan = new ProxyPlan([new(mask, "wildcard"), new("*.internal.spark108.ru", "specific"),
            new("www.internal.spark108.ru", "exact")], [], domains: addresses);
        Check(ProxyDnsPolicy.Namespaces(plan, windows: true).SequenceEqual(
            ["www.internal.spark108.ru", ".internal.spark108.ru", ".spark108.ru"]), "NRPT must distinguish exact names and suffixes");
        Check(ProxyDnsPolicy.Namespaces(plan, windows: false).SequenceEqual(
            ["~www.internal.spark108.ru", "~internal.spark108.ru", "~spark108.ru"]), "systemd-resolved must route DNS for exact names and suffixes");
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        await using var dns = new ProxyDns(plan, new IPEndPoint(IPAddress.Loopback, 0),
            [(IPEndPoint)upstream.Client.LocalEndPoint!], new HashSet<IPAddress> { IPAddress.Loopback });
        using var client = new UdpClient(AddressFamily.InterNetwork);
        client.Connect(dns.Endpoint);
        async Task<byte[]> Query(string name, ushort type)
        {
            await client.SendAsync(DnsQuery(name, type).AsMemory(), token);
            return (await client.ReceiveAsync(token)).Buffer;
        }
        static IPAddress Answer(byte[] response, int addressLength)
        {
            Check(response[7] == 1, "Expected one DNS address");
            return new IPAddress(response.AsSpan(response.Length - addressLength));
        }
        foreach (var (name, exit) in new[] { ("a.b.spark108.ru", "wildcard"), ("www.internal.spark108.ru", "exact"),
            ("used.internal.spark108.ru", "specific"), ("internal.spark108.ru", "wildcard") })
        {
            var address = Answer(await Query(name.ToUpperInvariant(), 1), 4);
            Check(plan.Routes.Any(route => route.BaseAddress.AddressFamily == address.AddressFamily && route.Contains(address)), "DNS address is not routed");
            Check(plan.Match(address) is { } mapped && mapped.Host == name && mapped.Rule.Exit == exit, "Wrong exit for " + name);
            Check(Answer(await Query(name, 1), 4).Equals(address), "Unstable address for " + name);
        }
        Check((await Query("a.spark108.ru", 65))[7] == 0, "HTTPS records must not leak real address hints");
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(dns.Endpoint, token);
            var stream = tcp.GetStream();
            var request = DnsQuery("ipv6.spark108.ru", 28);
            var length = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)request.Length);
            await stream.WriteAsync(length, token);
            await stream.WriteAsync(request, token);
            await stream.ReadExactlyAsync(length, token);
            var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await stream.ReadExactlyAsync(response, token);
            Check(plan.Match(Answer(response, 16))?.Host == "ipv6.spark108.ru", "TCP AAAA did not map to the real hostname");
        }
        foreach (var name in new[] { "spark108.ru", "other.example" })
        {
            var result = Query(name, 1);
            var forwarded = await upstream.ReceiveAsync(token);
            Check(forwarded.Buffer.SequenceEqual(DnsQuery(name, 1)), "Unmatched DNS query was not relayed");
            forwarded.Buffer[2] |= 0x80;
            await upstream.SendAsync(forwarded.Buffer, forwarded.RemoteEndPoint, token);
            Check((await result).SequenceEqual(forwarded.Buffer), "Upstream DNS response was changed");
        }
        var cached = Answer(await Query("a.b.spark108.ru", 1), 4);
        var updated = new ProxyPlan([new(mask, "new-exit")], [], domains: addresses);
        Check(updated.Match(cached) is { Host: "a.b.spark108.ru", Rule.Exit: "new-exit" }, "Cached address lost on rule change");
        var removed = new ProxyPlan([], [], domains: addresses);
        Check(removed.Match(cached) is null, "Removed wildcard still matches cached address");
        const string resolver = "# comment\r\n search example.net\r\n\tnameserver 192.0.2.1\r\n" +
            "nameserver 2001:db8::53 # comment\r\noptions edns0";
        var configured = ProxyDnsPolicy.UpdateResolvConf(resolver, install: true);
        Check(ProxyDnsPolicy.UpdateResolvConf(configured, install: true) == configured, "Resolver configuration is not idempotent");
        Check(ProxyDnsPolicy.UpdateResolvConf(configured, install: false) == resolver, "Original resolver was not restored");
    }

    static async Task CheckExternalDns()
    {
        var external = ProxyDnsPolicy.ParseExternalSettings("5353", "192.0.2.53, 192.0.2.53,2001:db8::53");
        Check(external is { Port: 5353, Upstreams.Length: 2 } && ProxyDnsPolicy.ParseExternalSettings(null, null) is null,
            "External DNS settings did not preserve the port or normalize upstreams");
        foreach (var (port, upstream) in new[] { ("0", ""), ("65536", ""), ("5353", "127.0.0.1"), ("5353", "192.0.2.53,") })
        {
            try
            {
                _ = ProxyDnsPolicy.ParseExternalSettings(port, upstream);
                throw new InvalidOperationException("Invalid external DNS settings were accepted");
            }
            catch (ArgumentException) { }
        }
        var plan = new ProxyPlan([new("chat.example.org", "exit"), new("*.chat.example.org", "exit"),
            new("exact.example.net", "exit"), new("192.0.2.0/24", "exit")], []);
        var bind = ProxyDnsPolicy.BindConfiguration(plan, external!);
        Check(bind.Split("zone \"chat.example.org\"").Length == 2 &&
            bind.Contains("zone \"exact.example.net\"") && !bind.Contains("192.0.2.0/24") &&
            bind.Contains("forward only;") && bind.Contains("198.18.0.1 port 5353;") && bind.Contains("validate-except"),
            "BIND configuration did not deduplicate zones or use the configured port");

        using var front = new TcpListener(IPAddress.Loopback, 0);
        front.Start();
        using var frontUdp = new UdpClient((IPEndPoint)front.LocalEndpoint);
        await using var dns = new ProxyDns(plan, new IPEndPoint(IPAddress.Loopback, 0), [],
            new HashSet<IPAddress> { IPAddress.Loopback }, refuseUnmatched: true);
        Check(dns.Endpoint.Port != ((IPEndPoint)front.LocalEndpoint).Port, "External DNS took the existing listener's port");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var client = new UdpClient(AddressFamily.InterNetwork);
        client.Connect(dns.Endpoint);
        await client.SendAsync(DnsQuery("sub.chat.example.org", 1).AsMemory(), timeout.Token);
        var answer = (await client.ReceiveAsync(timeout.Token)).Buffer;
        Check(answer[7] == 1 && plan.Match(new IPAddress(answer.AsSpan(answer.Length - 4))) is { Host: "sub.chat.example.org" },
            "The external-port listener did not return a PNT address for a matched name");
        await client.SendAsync(DnsQuery("sub.exact.example.net", 1).AsMemory(), timeout.Token);
        answer = (await client.ReceiveAsync(timeout.Token)).Buffer;
        Check((answer[3] & 0xf) == 5 && answer[7] == 0, "Unmatched queries were not refused in external mode without a resolver");
    }

    static async Task CheckAutomaticBind(string root)
    {
        var folder = Path.Combine(root, "bind");
        Directory.CreateDirectory(folder);
        var main = Path.Combine(folder, "named.conf");
        var options = Path.Combine(folder, "named.conf.options");
        var local = Path.Combine(folder, "named.conf.local");
        var zones = Path.Combine(folder, "pnt-proxy-zones.conf");
        var mainText = $"include \"{options.Replace('\\', '/')}\";\ninclude \"{local.Replace('\\', '/')}\";\n";
        const string optionsText = "options { /* { }} */ recursion yes; validate-except { \"existing.example\"; }; };\n";
        const string localText = "zone \"hosted.example\" { type primary; file \"hosted.db\"; };\n";
        File.WriteAllText(main, mainText);
        File.WriteAllText(options, optionsText);
        File.WriteAllText(local, localText);
        var reconfigurations = 0;
        var flushed = new List<string>();
        var reject = false;
        var rejectReload = false;
        var offline = false;
        Task<string> Run(CancellationToken token, string program, string[] args)
        {
            token.ThrowIfCancellationRequested();
            if (offline && program is ("rndc" or "systemctl")) throw new IOException("BIND is stopped");
            if (program == "cp") File.Copy(args[^2], args[^1]);
            if (program == "named-checkconf" && args[0] == "-p")
                return Task.FromResult(File.ReadAllText(options) + File.ReadAllText(local) +
                    (File.Exists(zones) ? File.ReadAllText(zones) : ""));
            if (program == "named-checkconf" && reject) throw new IOException("rejected test config");
            if (program == "rndc" && args is ["-s", "127.0.0.1", "reconfig"])
            {
                reconfigurations++;
                if (rejectReload)
                {
                    rejectReload = false;
                    throw new IOException("rejected test reload");
                }
            }
            if (program == "rndc" && args is ["-s", "127.0.0.1", "flushtree", var address, ..])
                flushed.Add(address);
            return Task.FromResult("");
        }
        var bind = new ProxyBindConfiguration(main, null, Run);
        var token = CancellationToken.None;
        ProxyBindConfiguration.VerifyConfigPath(main, "configuration file: " + main);
        try
        {
            ProxyBindConfiguration.VerifyConfigPath(main, "configuration file: /etc/bind/other.conf");
            throw new InvalidOperationException("PNT accepted an unrelated running BIND configuration");
        }
        catch (IOException) { }
        await bind.Synchronize(["proxy.example.net"], 5353, token);
        Check(File.ReadAllText(main) == mainText && File.ReadAllText(local).Contains(localText) &&
            File.ReadAllText(local).Contains("pnt-proxy-zones.conf") && File.ReadAllText(options).Contains("\"existing.example\";") &&
            File.ReadAllText(options).Contains("\"proxy.example.net\";") && File.ReadAllText(zones).Contains("198.18.0.1 port 5353;") &&
            reconfigurations == 1 && flushed.SequenceEqual(["proxy.example.net"]),
            "Automatic BIND setup changed the host zones, lost DNSSEC exceptions or retained stale cache");
        await bind.Synchronize(["proxy.example.net"], 5353, token);
        Check(reconfigurations == 1, "The same set of rules reloaded BIND");
        var saved = new[] { main, options, local, zones }.Select(File.ReadAllText).ToArray();
        async Task Reject(string[] next)
        {
            try
            {
                await bind.Synchronize(next, 5353, token);
                throw new InvalidOperationException("BIND change was accepted unexpectedly");
            }
            catch (IOException) { }
            Check(new[] { main, options, local, zones }.Select(File.ReadAllText).SequenceEqual(saved),
                "A rejected BIND change was not rolled back");
        }
        await Reject(["sub.hosted.example"]);
        reject = true;
        await Reject(["new.example.net"]);
        reject = false;
        rejectReload = true;
        await Reject(["new.example.net"]);
        await bind.Synchronize(["new.example.net"], 5353, token);
        Check(!File.ReadAllText(options).Contains("\"proxy.example.net\";") && File.ReadAllText(zones).Contains("new.example.net"),
            "Removing a domain left it in BIND");
        await bind.Synchronize([], 0, token);
        Check(File.ReadAllText(main) == mainText && File.ReadAllText(options) == optionsText && File.ReadAllText(local) == localText &&
            !File.ReadAllText(zones).Contains("zone \""), "Disabling automatic forwarding changed existing BIND settings");

        const string views = "view \"local\" { match-clients { localhost; }; };\n" +
            "view \"public\" { recursion no; zone \"hosted.example\" { type primary; file \"hosted.db\"; }; };\n";
        File.WriteAllText(local, views);
        try
        {
            await bind.Synchronize(["proxy.example.net"], 5353, token);
            throw new InvalidOperationException("PNT chose a BIND view without an explicit selection");
        }
        catch (IOException) { }
        var view = new ProxyBindConfiguration(main, "local", Run);
        await view.Synchronize(["proxy.example.net"], 5353, token);
        var patched = File.ReadAllText(local);
        var publicView = patched.IndexOf("view \"public\"", StringComparison.Ordinal);
        Check(publicView > 0 && patched[..publicView].Contains("\"existing.example\";") &&
            patched[..publicView].Contains("pnt-proxy-zones.conf") && patched[publicView..] == views[views.IndexOf("view \"public\"", StringComparison.Ordinal)..] &&
            File.ReadAllText(options) == optionsText, "The chosen BIND view lost inherited exceptions or modified other views");
        offline = true;
        var reloads = reconfigurations;
        await view.Synchronize([], 0, token);
        Check(File.ReadAllText(local) == views, "Clearing a view did not restore the original configuration");
        Check(reloads == reconfigurations, "PNT tried to reload BIND while it was stopped");
    }

    static byte[] DnsQuery(string name, ushort type)
    {
        var packet = new List<byte> { 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in name.Split('.'))
        {
            packet.Add((byte)label.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(label));
        }
        packet.AddRange([0, (byte)(type >> 8), (byte)type, 0, 1]);
        return packet.ToArray();
    }

    static void CheckReleaseKits(string root)
    {
        var source = Path.Combine(root, "pack-source");
        var apt = Path.Combine(source, "apt");
        Directory.CreateDirectory(apt);
        Directory.CreateDirectory(Path.Combine(source, "deploy"));
        foreach (var script in new[] { "pnt.sh", "pnt.bat", "deploy/pnt.service", "deploy/operation-ui.sh",
            "deploy/pnt.ps1", "deploy/access.ps1", "deploy/operation-ui.ps1" })
            File.WriteAllText(Path.Combine(source, script), script);
        File.WriteAllText(Path.Combine(apt, "libmsquic_fixture_amd64.deb"), "fixture");
        File.WriteAllText(Path.Combine(apt, "fuse3_fixture_amd64.deb"), "runtime dependency");
        File.WriteAllText(Path.Combine(apt, "dotnet-sdk-fixture_amd64.deb"), "build dependency");
        var revision = new string('a', 40);
        var binary = Path.Combine(source, "pnt-build");
        File.WriteAllText(binary, "fixture binary");
        var windows = Path.Combine(root, "win.zip");
        ComponentRelease.Pack(windows, revision, "win-x64", binary, source, null);
        using (var zip = ZipFile.OpenRead(windows))
            Check(zip.GetEntry("pnt.exe") is not null && zip.GetEntry("deploy/pnt.ps1") is not null && zip.GetEntry("revision") is not null,
                "Windows package is missing normal installation files");
        var linux = Path.Combine(root, "linux.tar.gz");
        ComponentRelease.Pack(linux, revision, "linux-x64-debian13", binary, source, apt);
        using var gzip = new GZipStream(File.OpenRead(linux), CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        var entries = new HashSet<string>();
        while (tar.GetNextEntry() is { } entry) entries.Add(entry.Name);
        Check(entries.SetEquals(["pnt", "pnt.sh", "deploy/pnt.service", "deploy/operation-ui.sh", "apt/libmsquic_fixture_amd64.deb",
            "apt/fuse3_fixture_amd64.deb", "revision", "target"]),
            "Debian package is missing dependencies or carries the build SDK");
    }

    static async Task CheckTransport(string root)
    {
        using var a = Certificate.Load(Path.Combine(root, "a.pfx"));
        using var b = Certificate.Load(Path.Combine(root, "b.pfx"));
        var original = new Node(Certificate.Id(a), "source", "192.0.2.25", Certificate.Fingerprint(a), App.Now);
        var exit = new Node(Certificate.Id(b), "exit", "192.0.2.26", Certificate.Fingerprint(b), App.Now);
        using var sourceDb = new Store(Path.Combine(root, "a.db"));
        using var exitDb = new Store(Path.Combine(root, "b.db"));
        foreach (var (db, identity) in new[] { (sourceDb, original.Id), (exitDb, exit.Id) })
        {
            db.Put(original);
            db.Put(exit);
            db.Set("self", identity);
            db.Set("cluster", "proxy-check");
        }
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = stop.Token;
        var hosts = Path.Combine(root, "routed-proxy.hosts");
        File.WriteAllText(hosts, "127.0.0.1 localhost\n");
        var runtime = new ProxyService.Runtime(
            (_, _) => throw new InvalidOperationException("The routed proxy fixture must not capture host traffic"),
            hosts, TimeSpan.FromSeconds(15), () => [IPAddress.Loopback, IPAddress.Parse(original.Ip), IPAddress.Parse(exit.Ip)]);
        var hostedProxy = new ProxyService(exitDb, b, runtime);
        var service = new Service(exitDb, b, hostedProxy, 0);
        var serviceWork = service.Run();
        var port = service.ControlPort;
        MultiplexPool.Register(original.Id, (_, _, _) => Task.CompletedTask);
        using var raw = await Peer.ConnectRaw("127.0.0.1", exit.Cert, a, token, port);
        await Peer.Send(raw.Stream, new Message("mux", original.Id, Name: "service"), token);
        Check((await Peer.Read(raw.Stream, token))?.Type == "mux-ready", "Multiplex handshake");
        var adopted = MultiplexPool.Adopt(raw, original.Id);
        var route = new RouteTransport(sourceDb, a);
        var source = new ProxyService(sourceDb, a);
        try
        {
            sourceDb.ChangeRoutes(exit.Id, _ => [new CachedRoute(exit.Id, [original.Id, exit.Id], 1, App.Now, 1, 0, 1, true)]);
            var request = new Message(ProxyControl.Remote, original.Id, Name: "*.example.net", Target: exit.Id,
                Via: original.Id, Command: "add");
            using (var unsigned = await route.Connect(exit.Id, cancellation: token))
            {
                await RouteTransport.SendTask(unsigned, request);
                var rejected = await Peer.Read(unsigned.Stream, token);
                Check(rejected?.Type == "error", "Unsigned proxy command accepted");
            }
            async Task<Message> RemoteReply(Message message)
            {
                using var peer = await route.Connect(exit.Id, cancellation: token);
                var sent = await ProxyControl.Send(peer, message, a, token);
                return await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromSeconds(3), token);
            }
            async Task<ProxyStatus> Remote(Message message)
            {
                var result = await RemoteReply(message);
                Check(result.Type == "proxy-result" && result.Error is null, result.Error ?? "Remote proxy operation failed");
                return result.StoreData!.Value.Deserialize<ProxyStatus>(App.Json)!;
            }
            async Task<Message> LocalReply(Message message)
            {
                using var local = await Peer.ConnectRaw("127.0.0.1", exit.Cert, b, token, port);
                await Peer.Send(local.Stream, message with { Type = ProxyControl.Local, Id = exit.Id }, token);
                return await Peer.Read(local.Stream, token) ?? throw new IOException("No local proxy result");
            }
            async Task<ProxyStatus> Local(Message message)
            {
                var result = await LocalReply(message);
                Check(result.Type == "proxy-result" && result.Error is null, result.Error ?? "Local proxy operation failed");
                return result.StoreData!.Value.Deserialize<ProxyStatus>(App.Json)!;
            }
            Check((await RemoteReply(request)).Error is not null && ProxyControl.Read(exitDb).Rules.Length == 0,
                "An authenticated peer could still write through the legacy read endpoint");
            var coordinated = JsonSerializer.SerializeToElement(new ProxySettingsChange("add", request.Name, request.Via), App.Json);
            await hostedProxy.ApplyCoordinatedSettings(coordinated, token);
            var added = await Remote(request with { Command = "list" });
            Check(added is { Enabled: false, Active: 0 } && added.Rules is [{ Destination: "*.example.net", Priority: 1 }], "Typed rule not stored");
            var webProxy = new WebProxyTarget(sourceDb, a, source, transport: route);
            Check((await webProxy.Status(exit.Id, token)).Rules.SequenceEqual(added.Rules) &&
                (await webProxy.Status(null, token)).Rules.Length == 0, "Web proxy status ignored its selected node");
            try
            {
                await webProxy.Status(exit.Name, token);
                throw new InvalidOperationException("Web proxy accepted a display name as a target ID");
            }
            catch (ArgumentException) { }
            try
            {
                await webProxy.Change(exit.Id, "remove", request.Name, request.Via, token);
                throw new InvalidOperationException("Web proxy changed a remote node without a coordinator");
            }
            catch (IOException error) when (error.Message.Contains("координатор", StringComparison.Ordinal)) { }
            Check(ProxyControl.Read(exitDb).Rules.SequenceEqual(added.Rules) && ProxyControl.Read(sourceDb).Rules.Length == 0,
                "Web proxy changed settings after refusing an uncoordinated operation");
            exitDb.Set(ProxyControl.StateKey, JsonSerializer.Serialize(new { enabled = false,
                rules = new[] { new { destination = "*.example.net", exit = original.Id } } }, App.Json));
            var listed = await Remote(request with { Command = "list" });
            Check(listed.Rules.SequenceEqual(added.Rules), "Legacy rule did not retain priority 1");
            var backup = new Node("aaaaaaaaaaaaaaaa", "backup", "127.0.0.2", "test", App.Now);
            var third = new Node("bbbbbbbbbbbbbbbb", "third", "127.0.0.3", "test", App.Now);
            exitDb.Put(backup);
            exitDb.Put(third);
            await Local(request with { Via = backup.Id });
            var three = await Local(request with { Via = third.Id });
            Check(three.Rules.Select(rule => (rule.Exit, rule.Priority)).SequenceEqual([(original.Id, 1), (backup.Id, 2), (third.Id, 3)]),
                "Adding backups did not retain existing exits in priority order");
            Check((await Local(request with { Via = backup.Id })).Rules.SequenceEqual(three.Rules), "Adding an existing exit changed priorities");
            await ProxyControl.Command(exitDb, b, ["priority-up", "*.example.net", third.Id], port);
            var promoted = await Remote(request with { Command = "list" });
            Check(promoted.Rules.Select(rule => (rule.Exit, rule.Priority)).SequenceEqual([(original.Id, 1), (third.Id, 2), (backup.Id, 3)]),
                "Promotion did not swap exactly one position");
            await ProxyControl.Command(exitDb, b, ["priority-down", "*.example.net", original.Id], port);
            var demoted = await Remote(request with { Command = "list" });
            Check(demoted.Rules.Select(rule => (rule.Exit, rule.Priority)).SequenceEqual([(third.Id, 1), (original.Id, 2), (backup.Id, 3)]),
                "Demotion did not swap exactly one position");
            var stored = exitDb.Get(ProxyControl.StateKey);
            await ProxyControl.Command(exitDb, b, ["priority-up", "*.example.net", third.Id], port);
            await ProxyControl.Command(exitDb, b, ["priority-down", "*.example.net", backup.Id], port);
            Check(exitDb.Get(ProxyControl.StateKey) == stored, "Moving the first exit up or the last exit down changed the settings");
            using var output = new StringWriter();
            var console = Console.Out;
            Console.SetOut(output);
            try { await ProxyControl.Command(exitDb, b, ["list", "--out", backup.Id], port); }
            finally { Console.SetOut(console); }
            var filtered = output.ToString();
            Check(filtered.Contains("Приоритет") && filtered.Contains(backup.Id) && !filtered.Contains(original.Id) && !filtered.Contains(third.Id),
                "List did not filter by exit");
            var remaining = await Local(request with { Command = "remove" });
            Check(remaining.Rules.Select(rule => (rule.Exit, rule.Priority)).SequenceEqual([(third.Id, 1), (backup.Id, 2)]),
                "Removing a preferred exit did not compact priorities");
            using (var local = await Peer.ConnectRaw("127.0.0.1", exit.Cert, b, token, port))
            {
                await Peer.Send(local.Stream, new Message(ProxyControl.Local, Command: "disable"), token);
                var disabled = (await Peer.Read(local.Stream, token))!.StoreData!.Value.Deserialize<ProxyStatus>(App.Json)!;
                Check(!disabled.Enabled && disabled.Rules.SequenceEqual(remaining.Rules), "Disable did not preserve rules");
            }
            await Local(request with { Command = "remove", Via = backup.Id });
            Check((await Local(request with { Command = "remove", Via = third.Id })).Rules.Length == 0, "Local rule not removed");
            const string destinations = "92.12.21.47/24, Godish.RU., *.adm.ru, godish.ru";
            await ProxyControl.Command(exitDb, b, ["add", destinations, original.Id], port);
            var bulk = await Remote(request with { Command = "list" });
            Check(bulk.Rules.Select(rule => rule.Destination).SequenceEqual(["*.adm.ru", "92.12.21.0/24", "godish.ru"]) &&
                bulk.Rules.All(rule => rule.Exit == original.Id && rule.Priority == 1), "Comma-separated proxy rules were not normalized or deduplicated");
            var withBackup = await Local(request with { Name = "godish.ru, extra.example", Via = backup.Id });
            Check(withBackup.Rules.Any(rule => rule is { Destination: "godish.ru", Exit: "aaaaaaaaaaaaaaaa", Priority: 2 }) &&
                withBackup.Rules.Any(rule => rule is { Destination: "extra.example", Priority: 1 }), "Batch add assigned incorrect priorities");
            foreach (var invalid in new[] { "new.example,,unused.example", "new.example,127.0.0.1" })
            {
                Check((await LocalReply(request with { Name = invalid })).Error is not null, "Invalid proxy batch was accepted");
                Check((await Remote(request with { Command = "list" })).Rules.SequenceEqual(withBackup.Rules), "Invalid proxy batch saved partial rules");
            }
            foreach (var rule in withBackup.Rules)
                await Local(request with { Command = "remove", Name = rule.Destination, Via = rule.Exit });
            using (var local = await Peer.ConnectRaw("127.0.0.1", exit.Cert, b, token, port))
            {
                await Peer.Send(local.Stream, new Message(ProxyControl.Local, Command: "enable"), token);
                var enabled = (await Peer.Read(local.Stream, token))!.StoreData!.Value.Deserialize<ProxyStatus>(App.Json)!;
                Check(enabled is { Enabled: true, Active: 0 }, "Empty proxy settings did not enable");
            }
            await CheckTrace(service, exit, b, port, token);
            await CheckTcp(source, exit.Id, token);
            await CheckUdp(source, exit.Id, token);
            await CheckComponentCache(sourceDb, exitDb, a, b, root, token);
            await CheckGroups(sourceDb, exitDb, a, b, route, backup.Id, port, hosts, token);
            await CheckActivationTimeout(sourceDb, a, exit.Id, root, token);
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(original.Id);
            await Task.WhenAll(serviceWork, adopted).WaitAsync(TimeSpan.FromSeconds(10));
        }
    }

    static async Task CheckGroups(Store source, Store receiver, System.Security.Cryptography.X509Certificates.X509Certificate2 sourceCert,
        System.Security.Cryptography.X509Certificates.X509Certificate2 receiverCert, RouteTransport route,
        string backup, int port, string hosts, CancellationToken token)
    {
        const string name = "Test Group";
        var sourceId = Certificate.Id(sourceCert);
        var receiverId = Certificate.Id(receiverCert);
        var commands = new string[][]
        {
            ["proxy", "group", "create", name],
            ["proxy", "group", name, "address", "add", "*.group.example, 203.0.113.7/28, *.GROUP.EXAMPLE."],
            ["proxy", "group", name, "node", "add", receiverId, sourceId],
            ["proxy", "group", name, "node", "add", backup, sourceId],
            ["proxy", "group", name, "node", "add", backup],
            ["proxy", "group", name, "node", "priority", "up", backup, sourceId],
            ["proxy", "group", name, "node", "priority", "up", backup, sourceId],
            ["proxy", "group", name, "node", "priority", "down", receiverId, sourceId],
            ["proxy", "priority", "down", "Group: Test Group", backup],
        };
        var output = new StringWriter();
        var console = Console.Out;
        Console.SetOut(output);
        try
        {
            foreach (var command in commands)
                Check(await CommandLine.Run(command, async args =>
                {
                    await ProxyControl.Command(receiver, receiverCert, args[1..], port);
                    return 0;
                }, true) == 0, "Group CLI failed: " + string.Join(' ', command));
            await ProxyControl.Command(receiver, receiverCert, ["group", name, "address", "list"], port);
            await ProxyControl.Command(receiver, receiverCert, ["group", name, "node", "list"], port);
            await ProxyControl.Command(receiver, receiverCert, ["list"], port);
        }
        finally { Console.SetOut(console); }
        Check(output.ToString().Contains("*.group.example") && output.ToString().Contains(sourceId) &&
            output.ToString().Contains("Group: Test Group"), "Groups missing from CLI tables");
        var savedGroups = receiver.Get("proxy_groups");
        try
        {
            await ProxyControl.Command(receiver, receiverCert, ["group", name, "address", "add", "new.example,127.0.0.1"], port);
            throw new InvalidOperationException("Invalid group batch was accepted");
        }
        catch (IOException) { }
        Check(receiver.Get("proxy_groups") == savedGroups, "Invalid group batch saved partial addresses");

        async Task Sync()
        {
            using var peer = await route.Connect(receiverId, cancellation: token);
            var request = await RouteTransport.SendTask(peer, new Message("sync", sourceId, ProxyGroups: source.ProxyGroupSnapshot()));
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(3), token);
            Check(reply.Type == "sync" && reply.ProxyGroups is { Length: 1 }, "Group state missing from PNT sync");
            source.MergeProxyGroups(reply.ProxyGroups);
        }
        await Sync();
        var initial = source.ProxyGroupSnapshot().Single();
        Check(initial.Targets.Single(target => target.Node == sourceId).Exits.SequenceEqual([backup, receiverId]) &&
            initial.Targets.Single(target => target.Node == receiverId).Exits.SequenceEqual([backup]), "Targets shared priorities unexpectedly");
        ProxyPlan? plan = null;
        var local = new ProxyService(source, sourceCert, new((candidate, _) =>
        {
            plan = candidate;
            return Task.FromException<ProxyRuntime>(new IOException("Group plan fixture"));
        }, hosts, TimeSpan.FromSeconds(15), () => []));
        var status = await local.Command(new(ProxyControl.Local, Command: "enable"), token);
        Check(status.Rules is [{ Destination: "Group: Test Group", Priority: 1 }, { Group: name, Priority: 2 }] &&
            status.Destinations == 2 && plan is not null && plan.TryResolve("api.group.example", false, out _) &&
            plan.ExitsFor("203.0.113.0/28").Select(rule => rule.Exit).SequenceEqual([backup, receiverId]),
            "Group did not build DNS and CIDR routes with ordered exits");

        await local.GroupCommand(new(ProxyControl.Local, Name: name, Host: "parallel.example", Command: "group-address-add"), token);
        await ProxyControl.Command(receiver, receiverCert, ["group", name, "address", "remove", "*.group.example"], port);
        await Sync();
        await local.Command(new(ProxyControl.Local, Command: "enable"), token);
        Check(plan is not null && !plan.TryResolve("api.group.example", false, out _) &&
            plan.TryResolve("parallel.example", false, out _), "Concurrent edits to different group addresses did not merge");

        await ProxyControl.Command(receiver, receiverCert, ["group", name, "node", "remove", backup, sourceId], port);
        await Sync();
        Check(ProxyGroups.Rows(source.ProxyGroupSnapshot(), sourceId) is [{ Priority: 1 } remaining] && remaining.Exit == receiverId &&
            ProxyGroups.Rows(source.ProxyGroupSnapshot(), receiverId) is [{ Priority: 1 } other] && other.Exit == backup,
            "Removing an exit changed another target or left a gap in the priorities");
        await ProxyControl.Command(receiver, receiverCert, ["group", "remove", name], port);
        await Sync();
        Check(!source.MergeProxyGroups([initial]) &&
            (await local.Command(new(ProxyControl.Local, Command: "disable"), token)).Rules.Length == 0,
            "A stale group snapshot restored deleted assignments");
    }

    static async Task CheckComponentCache(Store source, Store exit,
        System.Security.Cryptography.X509Certificates.X509Certificate2 a, System.Security.Cryptography.X509Certificates.X509Certificate2 b,
        string root, CancellationToken token)
    {
        var fixture = Path.Combine(root, "fixture-component");
        var data = RandomNumberGenerator.GetBytes(386_417);
        await File.WriteAllBytesAsync(fixture, data, token);
        var origin = new ComponentCache(exit, b, Path.Combine(root, "components"));
        var recipient = new ComponentCache(source, a, Path.Combine(root, "received-components"));
        var signed = await origin.Publish("fixture-release-1", fixture, token);
        var received = await recipient.GetNamed("fixture-release-1", token);
        Check(received is not null && (await File.ReadAllBytesAsync(received, token)).SequenceEqual(data),
            "The verified component did not arrive via PNT");
        Check(await recipient.GetNamed("fixture-release-2", token) is null, "A different version was substituted for the requested version");

        var pinned = new ComponentCache(source, a, Path.Combine(root, "received-pinned"));
        int originCalls = 0;
        var hit = await pinned.GetPinned(signed.Sha256, data.Length, _ =>
        {
            originCalls++;
            throw new InvalidOperationException("Origin must not be used on a PNT cache hit");
        }, token);
        Check(originCalls == 0 && (await File.ReadAllBytesAsync(hit, token)).SequenceEqual(data), "Pinned component missed the PNT cache");
        File.Delete(Path.Combine(root, "components", signed.Sha256 + ".blob"));
        Check(await recipient.GetNamed("fixture-release-1", token) == received, "Verified local cache stopped working when the publisher lost its file");

        var fresh = new byte[] { 81, 32, 7 };
        var sha = Convert.ToHexString(SHA256.HashData(fresh)).ToLowerInvariant();
        Task<Stream> FetchOrigin(CancellationToken _)
        {
            originCalls++;
            return Task.FromResult<Stream>(new MemoryStream(fresh));
        }
        var first = await pinned.GetPinned(sha, 1024, FetchOrigin, token);
        Check(await pinned.GetPinned(sha, 1024, FetchOrigin, token) == first && originCalls == 1, "Origin fallback was not cached");
        try
        {
            await pinned.GetPinned(new string('f', 64), 1024, FetchOrigin, token);
            throw new InvalidOperationException("A component with a wrong hash was accepted");
        }
        catch (IOException e) when (e.Message.Contains("Контрольная сумма")) { }
        Check(!Directory.EnumerateFiles(Path.Combine(root, "received-pinned"), "*.part").Any(), "A failed transfer left a partial cache entry");
    }

    static async Task CheckActivationTimeout(Store db, System.Security.Cryptography.X509Certificates.X509Certificate2 certificate,
        string exit, string root, CancellationToken token)
    {
        const string failure = "Test timeout preparing TAP capture";
        var hosts = Path.Combine(root, "proxy-check.hosts");
        const string manualHosts = "127.0.0.1 localhost\n";
        File.WriteAllText(hosts, manualHosts + "# BEGIN PNT PROXY\n198.19.38.147 example.net\n# END PNT PROXY\n");
        var attempts = 0;
        var retried = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runtime = new ProxyService.Runtime((_, _) =>
        {
            if (Interlocked.Increment(ref attempts) >= 3) retried.TrySetResult();
            return Task.FromException<ProxyRuntime>(new TaskCanceledException(failure));
        }, hosts, TimeSpan.FromMilliseconds(50));
        var rules = new ProxyRule[] { new("example.net", exit) };
        db.Set(ProxyControl.StateKey, JsonSerializer.Serialize(new ProxySettings(true, rules), App.Json));
        var proxy = new ProxyService(db, certificate, runtime);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        var running = proxy.Run(lifetime.Token);
        try
        {
            async Task<ProxyStatus> StatusAfter(string command)
            {
                using var response = new MemoryStream();
                await proxy.Control(response, new Message(ProxyControl.Local, Command: command), token);
                response.Position = 0;
                var reply = await Peer.Read(response, token);
                Check(reply?.Type == "proxy-result" && reply.StoreData is not null, "Activation timeout lost the proxy reply");
                return reply!.StoreData!.Value.Deserialize<ProxyStatus>(App.Json)!;
            }

            var status = await StatusAfter("status");
            Check(status is { Enabled: true, Active: 0, Error: failure }, "Startup timeout missing from proxy status");
            Check(await File.ReadAllTextAsync(hosts, token) == manualHosts, "Starting the DNS-only proxy did not remove legacy hosts entries");
            var before = Volatile.Read(ref attempts);
            var result = await StatusAfter("enable");
            Check(result.Error == failure && Volatile.Read(ref attempts) > before, "Enable must retry when the rule is already enabled");
            await retried.Task.WaitAsync(token);
            Check(!running.IsCompleted, "Startup timeout stopped background activation");
            var disabled = await StatusAfter("disable");
            Check(disabled is { Enabled: false, Active: 0, Error: null } && disabled.Rules.SequenceEqual(rules),
                "Disable must retain the saved rule and clear its activation error");
        }
        finally
        {
            lifetime.Cancel();
            await running;
        }
    }

    static async Task CheckTrace(Service service, Node exit, System.Security.Cryptography.X509Certificates.X509Certificate2 certificate,
        int port, CancellationToken token)
    {
        using var trace = await Peer.ConnectRaw("127.0.0.1", exit.Cert, certificate, token, port);
        await Peer.Send(trace.Stream, new Message(ProxyControl.Local, Command: "trace"), token);
        Check((await Peer.Read(trace.Stream, token))?.Type == "proxy-result", "Trace did not subscribe");
        var proxy = (ProxyService)typeof(Service).GetField("proxy", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(service)!;
        var start = new ProxyEvent(DateTimeOffset.UtcNow, "test-flow", "открытие", "tcp", "example.net", 443, exit.Id);
        proxy.StartFlow(start, new ProxyTransfer.Counters { Sent = 500, Received = 120 });
        proxy.EndFlow(start, null);
        Check((await Peer.Read(trace.Stream, token))?.StoreData?.Deserialize<ProxyEvent>(App.Json) == start, "Open event missing from trace");
        ProxyEvent? completed;
        do { completed = (await Peer.Read(trace.Stream, token))?.StoreData?.Deserialize<ProxyEvent>(App.Json); }
        while (completed is { State: "передача" });
        Check(completed is { State: "закрытие", Sent: 500, Received: 120 }, "Trace byte counters missing");
    }

    static async Task CheckTcp(ProxyService source, string exit, CancellationToken token)
    {
        using var resource = new TcpListener(IPAddress.Loopback, 0);
        using var incoming = new TcpListener(IPAddress.Loopback, 0);
        resource.Start();
        incoming.Start();
        using var app = new TcpClient();
        await app.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)incoming.LocalEndpoint).Port, token);
        using var appStream = app.GetStream();
        using var accepted = await incoming.AcceptTcpClientAsync(token);
        var offline = new ProxyRule("localhost", "aaaaaaaaaaaaaaaa");
        var rule = new ProxyRule(offline.Destination, exit, 2);
        var failed = new List<ProxyRule>();
        var (connected, selected) = await source.Connect([offline, rule], rule.Destination,
            ((IPEndPoint)resource.LocalEndpoint).Port, "tcp", token, (candidate, _) => failed.Add(candidate));
        using var peer = connected;
        Check(selected == rule && failed.SequenceEqual([offline]), "TCP did not fall back after the preferred exit failed");
        using var server = await resource.AcceptTcpClientAsync(token);
        using var serverStream = server.GetStream();
        var counters = new ProxyTransfer.Counters();
        var transfer = ProxyTransfer.Tcp(accepted, peer.Stream, counters, token);
        await appStream.WriteAsync("pnt request"u8.ToArray(), token);
        app.Client.Shutdown(SocketShutdown.Send);
        using var request = new MemoryStream();
        await serverStream.CopyToAsync(request, token);
        Check(Encoding.UTF8.GetString(request.ToArray()) == "pnt request", "TCP data or half-close lost in transit");
        await serverStream.WriteAsync("pnt reply"u8.ToArray(), token);
        server.Client.Shutdown(SocketShutdown.Send);
        using var reply = new MemoryStream();
        await appStream.CopyToAsync(reply, token);
        await transfer;
        Check(Encoding.UTF8.GetString(reply.ToArray()) == "pnt reply" && counters is { Sent: 11, Received: 9 }, "TCP reply or counters lost");
    }

    static async Task CheckUdp(ProxyService source, string exit, CancellationToken token)
    {
        var address = Socket.OSSupportsIPv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        using var resource = new UdpClient(new IPEndPoint(address, 0));
        var offline = new ProxyRule(address.ToString(), "aaaaaaaaaaaaaaaa");
        var rule = new ProxyRule(offline.Destination, exit, 2);
        var (connected, selected) = await source.Connect([offline, rule], rule.Destination,
            ((IPEndPoint)resource.Client.LocalEndPoint!).Port, "udp", token);
        using var peer = connected;
        Check(selected == rule, "UDP did not fall back to the available exit");
        byte[] content = [3, 0, 254, 15];
        using var proxySocket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var app = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        proxySocket.Connect((IPEndPoint)app.Client.LocalEndPoint!);
        app.Connect((IPEndPoint)proxySocket.Client.LocalEndPoint!);
        using var end = CancellationTokenSource.CreateLinkedTokenSource(token);
        var counters = new ProxyTransfer.Counters();
        var transfer = ProxyTransfer.Udp(async t => (await proxySocket.ReceiveAsync(t)).Buffer,
            (packet, t) => proxySocket.SendAsync(packet, t).AsTask(), peer.Stream, counters, end.Token);
        await app.SendAsync(content, token);
        var datagram = await resource.ReceiveAsync(token);
        Check(datagram.Buffer.SequenceEqual(content), "UDP datagram lost or corrupted");
        await resource.SendAsync(datagram.Buffer, datagram.RemoteEndPoint, token);
        Check((await app.ReceiveAsync(token)).Buffer.SequenceEqual(content), "UDP reply lost or corrupted");
        end.Cancel();
        try { await transfer; } catch (OperationCanceledException) { }
        Check(counters is { Sent: 4, Received: 4 }, "UDP byte counters lost");
    }
}
