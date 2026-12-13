using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Pnt.Tap;

namespace Pnt.Proxy;

sealed class ProxyTapRoutes(TapProxyPort tap, ProxyPlan plan) : IAsyncDisposable
{
    const string GatewayV4 = "198.18.0.2";
    const string GatewayV6 = "fd86:706e:7470::2";
    static readonly IPNetwork LinkV4 = IPNetwork.Parse("198.18.0.0/30");
    static readonly IPNetwork LinkV6 = IPNetwork.Parse("fd86:706e:7470::/126");
    static string WindowsState => Path.Combine(App.ConfigDir, "proxy", "tap-guid");
    readonly List<string[]> undo = new();
    bool windowsConfigured;

    static bool V4(IPNetwork route) => route.BaseAddress.AddressFamily == AddressFamily.InterNetwork;
    static string Gateway(bool v4) => v4 ? GatewayV4 : GatewayV6;
    static string Local(bool v4) => v4 ? ProxyPlan.LocalV4 : ProxyPlan.LocalV6;
    internal static bool IsServiceAddress(IPAddress address) => address.ToString() is
        ProxyPlan.LocalV4 or ProxyPlan.LocalV6 or GatewayV4 or GatewayV6;
    static string Family(bool v4) => v4 ? "-4" : "-6";
    static string MacLinux => TapProxyPort.GatewayMacText.Replace('-', ':');
    bool UsesV4 => plan.Routes.Any(V4);
    bool UsesV6 => plan.Routes.Any(route => !V4(route));
    string TapSubnet => new IPNetwork(new IPAddress([..tap.Address.GetAddressBytes().AsSpan(0, 3), 0]), 24).ToString();
    string Interface => tap.Name;

    internal async Task Install(CancellationToken token)
    {
        if (!tap.Active) throw new IOException("Адаптер PNT TAP отключён.");
        await CheckRoutes(token);
        if (OperatingSystem.IsWindows()) await InstallWindows(token);
        else if (OperatingSystem.IsLinux()) await InstallLinux(token);
        else throw new PlatformNotSupportedException("Проксирование через TAP поддерживается на Linux и Windows.");
    }

    static Task<string> Ip(CancellationToken token, params string[] args) =>
        TapAdapter.Run(token, TimeSpan.FromSeconds(10), "ip", args);

    static Task<string> Windows(CancellationToken token, string script) =>
        TapAdapter.Run(token, TimeSpan.FromSeconds(30), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference='Stop';" + script);

    async Task CheckRoutes(CancellationToken token)
    {
        var existing = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            var output = await Windows(token, "Get-NetRoute -PolicyStore ActiveStore | ForEach-Object DestinationPrefix");
            existing.AddRange(output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        }
        else
        {
            foreach (var v4 in plan.Routes.Select(V4).Distinct())
            {
                using var table = JsonDocument.Parse(await Ip(token, Family(v4), "-j", "route", "show", "table", "all"));
                foreach (var entry in table.RootElement.EnumerateArray())
                    if (entry.TryGetProperty("dst", out var address) && address.GetString() is { } prefix) existing.Add(prefix);
            }
        }
        var networks = existing.Select(ProxyControl.Network).OfType<IPNetwork>().ToArray();
        var tapNetwork = IPNetwork.Parse(TapSubnet);
        IEnumerable<IPNetwork> requested = plan.Routes
            .Concat(UsesV4 ? [LinkV4] : Enumerable.Empty<IPNetwork>())
            .Concat(UsesV6 ? [LinkV6] : Enumerable.Empty<IPNetwork>());
        foreach (var route in requested)
            if (V4(route) && (tapNetwork.Contains(route.BaseAddress) || route.Contains(tapNetwork.BaseAddress)) ||
                networks.Any(other => V4(other) == V4(route) && other.PrefixLength >= route.PrefixLength && route.Contains(other.BaseAddress)))
                throw new IOException($"Маршрут прокси {route} пересекается с действующим системным маршрутом.");
    }

    async Task InstallLinux(CancellationToken token)
    {
        if (UsesV6)
        {
            await Ip(token, "-4", "route", "change", TapSubnet, "dev", Interface, "proto", "kernel", "scope", "link",
                "src", tap.Address.ToString(), "mtu", TapAdapter.Mtu.ToString());
            undo.Add(["link", "set", "dev", Interface, "mtu", TapAdapter.Mtu.ToString()]);
            await Ip(token, "link", "set", "dev", Interface, "mtu", TapProxyPort.Mtu.ToString());
            var ipv6 = $"/proc/sys/net/ipv6/conf/{Interface}/disable_ipv6";
            var previous = (await File.ReadAllTextAsync(ipv6, token)).Trim();
            undo.Add(["ipv6", ipv6, previous]);
            await File.WriteAllTextAsync(ipv6, "0", token);
        }
        foreach (var group in plan.Routes.GroupBy(V4))
        {
            var v4 = group.Key;
            var family = Family(v4);
            var address = Local(v4) + (v4 ? "/30" : "/126");
            undo.Add([family, "address", "del", address, "dev", Interface]);
            if (v4) await Ip(token, family, "address", "add", address, "dev", Interface);
            else await Ip(token, family, "address", "add", address, "dev", Interface, "nodad");
            undo.Add([family, "neigh", "del", Gateway(v4), "dev", Interface]);
            await Ip(token, family, "neigh", "add", Gateway(v4), "lladdr", MacLinux, "nud", "permanent", "dev", Interface);
            foreach (var route in group)
            {
                undo.Add([family, "route", "del", route.ToString(), "via", Gateway(v4), "dev", Interface, "proto", "static"]);
                await Ip(token, family, "route", "add", route.ToString(), "via", Gateway(v4), "dev", Interface, "proto", "static");
            }
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    async Task InstallWindows(CancellationToken token)
    {
        var id = tap.Id ?? throw new IOException("Не удалось определить интерфейс PNT TAP.");
        var previousMtu = UsesV6 ? (await Windows(token, SelectAdapter(id) +
            ";(Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -PolicyStore ActiveStore).NlMtu")).Trim() : "";
        if (UsesV6 && (!int.TryParse(previousMtu, out var mtu) || mtu < TapProxyPort.Mtu))
            throw new IOException("На адаптере PNT TAP недоступен IPv6 с MTU не менее 1280.");
        ProxyDependency.PrepareWindowsDirectory(Path.GetDirectoryName(WindowsState)!);
        var temporary = WindowsState + ".tmp";
        try
        {
            await File.WriteAllLinesAsync(temporary, UsesV6 ? [id.ToString("D"), previousMtu] : [id.ToString("D")], token);
            File.Move(temporary, WindowsState, overwrite: true);
        }
        finally { File.Delete(temporary); }
        windowsConfigured = true;
        var commands = new List<string> { SelectAdapter(id), "if (!$a) { throw 'Интерфейс PNT TAP не найден.' }" };
        if (UsesV6)
            commands.Add($"Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -PolicyStore ActiveStore -NlMtuBytes {TapProxyPort.Mtu}");
        foreach (var group in plan.Routes.GroupBy(V4))
        {
            var v4 = group.Key;
            commands.Add($"New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress '{Local(v4)}' -PrefixLength {(v4 ? 30 : 126)} -PolicyStore ActiveStore | Out-Null");
            commands.Add($"New-NetNeighbor -InterfaceIndex $a.ifIndex -IPAddress '{Gateway(v4)}' -LinkLayerAddress '{TapProxyPort.GatewayMacText}' -State Permanent -PolicyStore ActiveStore | Out-Null");
            commands.AddRange(group.Select(route =>
                $"New-NetRoute -DestinationPrefix '{route}' -InterfaceIndex $a.ifIndex -NextHop '{Gateway(v4)}' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null"));
        }
        var addresses = string.Join(',', plan.Routes.Select(V4).Distinct().Select(v4 => $"'{Local(v4)}'"));
        var addressCount = plan.Routes.Select(V4).Distinct().Count();
        commands.Add("$deadline=(Get-Date).AddSeconds(5);do {" +
            $" $ready=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -PolicyStore ActiveStore | Where-Object {{ $_.IPAddress -in {addresses} -and $_.AddressState -eq 'Preferred' }});" +
            $" if ($ready.Count -eq {addressCount}) {{ break }}; Start-Sleep -Milliseconds 150 }} while ((Get-Date) -lt $deadline);" +
            $"if ($ready.Count -ne {addressCount}) {{ throw 'Служебный адрес прокси на TAP не перешёл в рабочее состояние.' }}");
        await Windows(token, string.Join(';', commands));
    }

    static string SelectAdapter(Guid id) =>
        "$a=Get-NetAdapter -IncludeHidden | Where-Object InterfaceGuid -eq '{" + id.ToString("D") + "}'";

    internal static async Task CleanupWindows(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(WindowsState)) return;
        var state = await File.ReadAllLinesAsync(WindowsState, token);
        var previousMtu = 0;
        if (state.Length is not (1 or 2) || !Guid.TryParse(state[0], out var id) ||
            state.Length == 2 && (!int.TryParse(state[1], out previousMtu) || previousMtu < TapProxyPort.Mtu))
            throw new IOException("Повреждена запись о маршрутах прокси PNT на TAP.");
        var restoreMtu = previousMtu > TapProxyPort.Mtu
            ? $";$ip6=Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction SilentlyContinue;" +
                $"if ($ip6.NlMtu -eq {TapProxyPort.Mtu}) {{ Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -PolicyStore ActiveStore -NlMtuBytes {previousMtu} }}"
            : "";
        await Windows(token, SelectAdapter(id) + ";if (!$a) { return };" +
            $"Get-NetRoute -InterfaceIndex $a.ifIndex -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object NextHop -in '{GatewayV4}','{GatewayV6}' | Remove-NetRoute -Confirm:$false;" +
            $"Get-NetNeighbor -InterfaceIndex $a.ifIndex -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -in '{GatewayV4}','{GatewayV6}' -and $_.LinkLayerAddress -eq '{TapProxyPort.GatewayMacText}' }} | Remove-NetNeighbor -Confirm:$false;" +
            $"Get-NetIPAddress -InterfaceIndex $a.ifIndex -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object IPAddress -in '{ProxyPlan.LocalV4}','{ProxyPlan.LocalV6}' | Remove-NetIPAddress -Confirm:$false" + restoreMtu);
        File.Delete(WindowsState);
    }

    public async ValueTask DisposeAsync()
    {
        if (windowsConfigured) await CleanupWindows(CancellationToken.None);
        if (!OperatingSystem.IsLinux() || !tap.Active) return;
        foreach (var command in Enumerable.Reverse(undo))
        {
            try
            {
                if (command[0] == "ipv6") await File.WriteAllTextAsync(command[1], command[2]);
                else await Ip(CancellationToken.None, command);
            }
            catch (IOException e) { if (tap.Active) Console.Error.WriteLine("pnt: proxy TAP: " + e.Message); }
        }
    }
}
