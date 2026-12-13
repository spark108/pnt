using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Pnt.Tap;

namespace Pnt.Proxy;

sealed class ProxyDnsPolicy(ProxyDns dns, TapProxyPort tap, string? resolvedLink, bool external) : IAsyncDisposable
{
    const string ResolvConf = "/etc/resolv.conf";
    const string ResolvedServers = "/run/systemd/resolve/resolv.conf";
    const string WindowsTag = "PNT managed proxy DNS";
    const string ResolverLine = "nameserver " + ProxyPlan.LocalV4 + " # PNT proxy DNS";
    const string SavedPrefix = "# PNT proxy original DNS: ";
    static string WindowsState => Path.Combine(App.ConfigDir, "proxy", "dns-policy");

    internal bool Running => dns.Running && (external || !OperatingSystem.IsLinux() || resolvedLink is not null || ResolverConfigured());

    internal sealed record ExternalSettings(int Port, IPAddress[] Upstreams);

    internal static ExternalSettings? ReadExternalSettings() => OperatingSystem.IsLinux()
        ? ParseExternalSettings(Environment.GetEnvironmentVariable("PNT_PROXY_DNS_PORT"),
            Environment.GetEnvironmentVariable("PNT_PROXY_DNS_UPSTREAMS"))
        : null;

    internal static ExternalSettings DefaultBindSettings() =>
        ParseExternalSettings("5353", Environment.GetEnvironmentVariable("PNT_PROXY_DNS_UPSTREAMS"))!;

    internal static ExternalSettings? ParseExternalSettings(string? port, string? upstreams)
    {
        if (string.IsNullOrWhiteSpace(port)) return null;
        if (!ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number == 0)
            throw new ArgumentException("Укажите порт PNT_PROXY_DNS_PORT от 1 до 65535.");
        var addresses = new List<IPAddress>();
        if (!string.IsNullOrWhiteSpace(upstreams))
        {
            foreach (var value in upstreams.Split(',', StringSplitOptions.TrimEntries))
            {
                if (!IPAddress.TryParse(value, out var address) || address.IsIPv4MappedToIPv6 ||
                    IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
                    throw new ArgumentException("Укажите независимые IP-адреса DNS-серверов через запятую в PNT_PROXY_DNS_UPSTREAMS.");
                addresses.Add(address);
            }
        }
        return new(number, addresses.Distinct().ToArray());
    }

    internal static async Task<ProxyDnsPolicy> Start(ProxyPlan plan, TapProxyPort tap, CancellationToken token)
    {
        var windows = OperatingSystem.IsWindows();
        var external = ReadExternalSettings();
        var bind = await ProxyBindConfiguration.Detect(external is not null, token);
        if (bind is not null) external ??= DefaultBindSettings();
        var resolved = OperatingSystem.IsLinux() && external is null && await IsResolved(token);
        var interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(adapter => !tap.IsInterface(adapter) &&
            adapter.OperationalStatus == OperationalStatus.Up).Select(adapter => adapter.GetIPProperties()).ToArray();
        var local = IPAddress.Parse(ProxyPlan.LocalV4);
        var localClients = interfaces.SelectMany(adapter => adapter.UnicastAddresses).Select(item => item.Address)
            .Append(IPAddress.Loopback).Append(tap.Address).Append(local).ToHashSet();
        IEnumerable<IPAddress> servers = external is not null ? external.Upstreams : windows
            ? interfaces.SelectMany(adapter => adapter.DnsAddresses)
            : ReadServers(resolved && File.Exists(ResolvedServers) ? ResolvedServers : ResolvConf);
        if (external is not null && external.Upstreams.Any(address => localClients.Contains(address) || plan.Match(address) is not null))
            throw new IOException("PNT_PROXY_DNS_UPSTREAMS содержит локальный или проксируемый DNS-адрес.");
        var upstreams = servers.Where(address => !address.Equals(local) && !address.Equals(IPAddress.Any) &&
                !address.Equals(IPAddress.IPv6Any) && (!resolved || !IPAddress.IsLoopback(address)) && plan.Match(address) is null)
            .Distinct().Select(address => new IPEndPoint(address, 53)).ToArray();
        if (external is null && !windows && !resolved && upstreams.Length == 0)
            throw new IOException("Не найден исходный DNS-сервер в /etc/resolv.conf для запросов вне правил PNT.");
        var endpoint = new IPEndPoint(local, external?.Port ?? 53);
        ProxyDns dns;
        try { dns = new ProxyDns(plan, endpoint, upstreams, localClients, refuseUnmatched: external is not null); }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse)
        {
            throw new IOException($"DNS PNT не может занять {endpoint} (TCP/UDP): адрес уже используется.", e);
        }
        var policy = new ProxyDnsPolicy(dns, tap, resolved ? tap.Name : null, external is not null);
        try
        {
            if (bind is not null)
            {
                await bind.Synchronize(BindNames(plan), endpoint.Port, token);
                return policy;
            }
            if (OperatingSystem.IsLinux()) await ProxyBindConfiguration.Clear(token);
            if (external is not null) return policy;
            if (windows)
            {
                ProxyDependency.PrepareWindowsDirectory(Path.GetDirectoryName(WindowsState)!);
                File.WriteAllText(WindowsState, WindowsTag);
                foreach (var names in Namespaces(plan, windows: true).Chunk(64))
                {
                    var namespaces = string.Join(',', names.Select(name => $"'{name}'"));
                    await Windows(token, $"$names=@({namespaces});$previous=Get-DnsClientNrptRule;" +
                        "foreach ($name in $names) { if ($previous | Where-Object { $_.Namespace -contains $name -and $_.Comment -ne '" +
                        WindowsTag + "' }) { throw ('В NRPT уже существует правило для '+$name) } };" +
                        $"Add-DnsClientNrptRule -Namespace $names -NameServers '{ProxyPlan.LocalV4}' -NameEncoding Punycode -Comment '{WindowsTag}';" +
                        "$effective=Get-DnsClientNrptPolicy -Effective;" +
                        $"foreach ($name in $names) {{ if (!($effective | Where-Object {{ $_.Namespace -contains $name -and $_.NameServers -contains '{ProxyPlan.LocalV4}' }})) " +
                        "{ throw ('Политика DNS PNT не применяется для '+$name) } };");
                }
                await Windows(token, "Clear-DnsClientCache");
            }
            else if (resolved)
            {
                await ResolveCtl(token, "default-route", tap.Name, "no");
                await ResolveCtl(token, "dnssec", tap.Name, "no");
                await ResolveCtl(token, "dnsovertls", tap.Name, "no");
                await ResolveCtl(token, "dns", tap.Name, ProxyPlan.LocalV4);
                await ResolveCtl(token, ["domain", tap.Name, .. Namespaces(plan, windows: false)]);
                await ResolveCtl(token, "flush-caches");
            }
            else if (OperatingSystem.IsLinux()) ConfigureResolvConf(install: true);
            return policy;
        }
        catch
        {
            await policy.DisposeAsync();
            throw;
        }
    }

    internal static IEnumerable<string> Namespaces(ProxyPlan plan, bool windows) =>
        plan.DnsRules.Select(rule => windows
            ? rule.StartsWith("*.", StringComparison.Ordinal) ? rule[1..] : rule
            : "~" + (rule.StartsWith("*.", StringComparison.Ordinal) ? rule[2..] : rule)).Distinct(StringComparer.Ordinal);

    internal static string BindConfiguration(ProxyPlan plan, ExternalSettings external)
    {
        var zones = BindNames(plan);
        if (zones.Length == 0) return "// В PNT нет доменных правил для пересылки.";
        return "// Если BIND проверяет DNSSEC, добавьте следующие имена в validate-except в options или view:\n" +
            "// validate-except { " + string.Join(' ', zones.Select(zone => $"\"{zone}\";")) + " };\n" +
            BindZones(zones, external.Port);
    }

    static string[] BindNames(ProxyPlan plan) =>
        Namespaces(plan, windows: false).Select(name => name[1..]).Order(StringComparer.Ordinal).ToArray();

    internal static string BindZones(string[] zones, int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        var output = new StringBuilder();
        foreach (var zone in zones)
        {
            output.AppendLine($"zone \"{zone}\" {{");
            output.AppendLine("    type forward;");
            output.AppendLine("    forward only;");
            output.AppendLine($"    forwarders {{ {ProxyPlan.LocalV4} port {portText}; }};");
            output.AppendLine("};");
        }
        return output.ToString();
    }

    static Task<string> Windows(CancellationToken token, string script) =>
        TapAdapter.Run(token, TimeSpan.FromSeconds(20), "powershell.exe", "-NoProfile", "-NonInteractive",
            "-Command", "$ErrorActionPreference='Stop';" + script);

    static Task<string> ResolveCtl(CancellationToken token, params string[] args) =>
        TapAdapter.Run(token, TimeSpan.FromSeconds(10), "resolvectl", args);

    static async Task<bool> IsResolved(CancellationToken token)
    {
        try { return (await TapAdapter.Run(token, TimeSpan.FromSeconds(10), "systemctl", "is-active", "systemd-resolved.service")).Trim() == "active"; }
        catch (Exception e) when (e is IOException or System.ComponentModel.Win32Exception) { return false; }
    }

    static IEnumerable<IPAddress> ReadServers(string path) =>
        File.Exists(path) ? File.ReadLines(path).Select(line => NameServer(line)).OfType<IPAddress>() : [];

    static IPAddress? NameServer(string line)
    {
        var fields = line.Split('#')[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        return fields is ["nameserver", var server, ..] && IPAddress.TryParse(server, out var address) ? address : null;
    }

    static bool ResolverConfigured()
    {
        try { return File.ReadLines(ResolvConf).Any(line => line == ResolverLine); }
        catch (IOException) { return false; }
    }

    internal static string UpdateResolvConf(string content, bool install)
    {
        var lines = content.Split('\n').Where(line => line.TrimEnd('\r') != ResolverLine)
            .Select(line => line.StartsWith(SavedPrefix, StringComparison.Ordinal) ? line[SavedPrefix.Length..] : line);
        if (!install) return string.Join('\n', lines);
        var newline = content.Contains("\r\n") ? "\r\n" : "\n";
        return ResolverLine + newline + string.Join('\n', lines.Select(line => NameServer(line) is null ? line : SavedPrefix + line));
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    static void ConfigureResolvConf(bool install)
    {
        if (!File.Exists(ResolvConf) && !install) return;
        var path = File.ResolveLinkTarget(ResolvConf, returnFinalTarget: true)?.FullName ?? ResolvConf;
        var original = File.ReadAllBytes(path);
        var updated = UpdateResolvConf(Encoding.Latin1.GetString(original), install);
        var replacement = Encoding.Latin1.GetBytes(updated);
        if (replacement.AsSpan().SequenceEqual(original)) return;
        var temporary = path + ".pnt-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllBytes(temporary, replacement);
            File.SetUnixFileMode(temporary, File.GetUnixFileMode(path));
            if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(original))
                throw new IOException("Файл resolv.conf изменился во время настройки DNS PNT.");
            File.Move(temporary, path, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    internal static async Task Cleanup(CancellationToken token)
    {
        if (OperatingSystem.IsWindows() && File.Exists(WindowsState))
        {
            await Windows(token, $"Get-DnsClientNrptRule | Where-Object Comment -eq '{WindowsTag}' | " +
                "ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }; Clear-DnsClientCache");
            File.Delete(WindowsState);
        }
        else if (OperatingSystem.IsLinux()) ConfigureResolvConf(install: false);
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (resolvedLink is not null && tap.Active)
                await ResolveCtl(CancellationToken.None, "revert", resolvedLink);
            if (!external) await Cleanup(CancellationToken.None);
        }
        finally { await dns.DisposeAsync(); }
    }
}
