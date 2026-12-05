using System.Net;
using System.Net.Sockets;
using System.Buffers.Binary;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Reflection;
using System.Text;
using System.Text.Json;

namespace Pnt;

static class ProxyChecks
{
    static void Check(bool success, string message)
    {
        if (!success) throw new Exception(message);
    }

    public static async Task Main()
    {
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
                new("www.spark108.ru", "web"), new("2001:db8::/32", "ipv6") };
            var plan = new ProxyPlan(rules, []);
            Check(plan.Match(IPAddress.Parse("10.20.30.40"))?.Rule.Exit == "specific", "Longest prefix selection");
            Check(plan.Match(IPAddress.Parse("2001:db8::1"))?.Rule.Exit == "ipv6", "IPv6 matching");
            Check(plan.Match(IPAddress.Parse("10.21.30.40")) is null, "Unmatched address");
            Check(plan.Hosts.Count() == 2 && plan.Hosts.All(host => plan.Match(host.Address)?.Host == "www.spark108.ru"),
                "Domain mapping for both address families");
            var original = "127.0.0.1 localhost\r\n# untouched\r\n";
            var updated = ProxyHosts.Update(original, plan.Hosts.ToArray());
            Check(ProxyHosts.Update(updated, []) == original, "Restoring the original hosts entries");
            try
            {
                _ = new ProxyPlan(rules, [IPAddress.Parse("10.20.30.40")]);
                throw new InvalidOperationException("Proxy captured a PNT endpoint");
            }
            catch (ArgumentException) { }
            await CheckWildcardDns();
            var commands = new[] { "add", "remove", "list", "enable", "disable", "status", "trace" };
            foreach (var action in commands)
            {
                var args = action is "add" or "remove" ? new[] { "proxy", action, "example.net", "exit", "target" }
                    : action == "list" ? new[] { "proxy", "list", "target" } : new[] { "proxy", action };
                var code = await CommandLine.Run(args, parsed => Task.FromResult(parsed.SequenceEqual(args) ? 0 : 1), true);
                Check(code == 0, "CLI parsing for " + action);
            }
            CheckReleaseKits(directory.FullName);
            await CheckTransport(directory.FullName);
            Console.WriteLine("PASS: proxy CLI, wildcard DNS over UDP/TCP, CIDR precedence, hosts and resolver restoration, signed remote rules, trace, routed TCP/UDP and cluster component cache");
        }
        finally { directory.Delete(recursive: true); }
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
        Check(plan.Hosts.Length == 2, "Wildcard added a static hosts entry");
        Check(plan.DnsSuffixes.SequenceEqual(["internal.spark108.ru", "spark108.ru"]), "DNS suffix order");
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
        Check(entries.SetEquals(["pnt", "pnt.sh", "deploy/pnt.service", "deploy/operation-ui.sh", "apt/libmsquic_fixture_amd64.deb", "revision"]),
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
        var service = new Service(exitDb, b, 0);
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
            async Task<ProxyStatus> Remote(Message message)
            {
                using var peer = await route.Connect(exit.Id, cancellation: token);
                var sent = await ProxyControl.Send(peer, message, a, token);
                var result = await RouteTransport.ReadResult(peer, sent.RequestId, TimeSpan.FromSeconds(3), token);
                Check(result.Type == "proxy-result" && result.Error is null, result.Error ?? "Remote proxy operation failed");
                return result.StoreData!.Value.Deserialize<ProxyStatus>(App.Json)!;
            }
            var added = await Remote(request);
            Check(added is { Enabled: false, Active: 0 } && added.Rules is [{ Destination: "*.example.net" }], "Remote rule not stored");
            var listed = await Remote(request with { Command = "list" });
            Check(listed.Rules.SequenceEqual(added.Rules), "Remote list diverges from stored rules");
            using (var local = await Peer.ConnectRaw("127.0.0.1", exit.Cert, b, token, port))
            {
                await Peer.Send(local.Stream, new Message(ProxyControl.Local, Command: "disable"), token);
                var disabled = (await Peer.Read(local.Stream, token))!.StoreData!.Value.Deserialize<ProxyStatus>(App.Json)!;
                Check(!disabled.Enabled && disabled.Rules.SequenceEqual(added.Rules), "Disable did not preserve rules");
            }
            Check((await Remote(request with { Command = "remove" })).Rules.Length == 0, "Remote rule not removed");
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
            await CheckActivationTimeout(sourceDb, a, exit.Id, root, token);
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(original.Id);
            await Task.WhenAll(serviceWork, adopted).WaitAsync(TimeSpan.FromSeconds(10));
        }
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
        const string failure = "Test timeout starting tun2socks";
        var hosts = Path.Combine(root, "proxy-check.hosts");
        File.WriteAllText(hosts, "127.0.0.1 localhost\n");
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
        var rule = new ProxyRule("localhost", exit);
        using var peer = await source.Connect(rule, rule.Destination, ((IPEndPoint)resource.LocalEndpoint).Port, "tcp", token);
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
        var rule = new ProxyRule(address.ToString(), exit);
        using var peer = await source.Connect(rule, rule.Destination, ((IPEndPoint)resource.Client.LocalEndPoint!).Port, "udp", token);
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
