using System.ComponentModel;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Pnt.Transport;

static class Firewall
{
    const string TapRule = "pnt-tap";

    internal static void OpenTap(int port) => OpenPorts(port.ToString(), "udp", TapRule);
    internal static void CloseTap(int port) => ClosePorts(port.ToString(), "udp", TapRule);
    public static void Open(int port,string protocol="tcp")=>OpenPorts(port.ToString(),protocol);
    public static void OpenRange(int first,int last)=>OpenPorts(first+"-"+last,"tcp");
    static void OpenPorts(string port,string protocol,string owner="pnt")
    {
        if (protocol is not ("tcp" or "udp")) throw new ArgumentException("Unsupported firewall protocol.");
        if(Environment.GetEnvironmentVariable("PNT_MANAGE_FIREWALL")=="0")return;
        var tap = owner == TapRule;
        if(OperatingSystem.IsWindows()) {WindowsRule(port,protocol,true,tap);return;}
        if (!OperatingSystem.IsLinux()) return;
        try
        {
            var chain = Run("nft", "-n", "list", "chain", "inet", "filter", "input");
            if (chain.code == 0)
            {
                var existing = $"{protocol} dport {port} accept" + (tap ? $" comment \"{owner}\"" : "");
                if (!chain.output.Contains(existing, StringComparison.Ordinal))
                {
                    var added = Run("nft", tap ? "insert" : "add", "rule", "inet", "filter", "input", protocol, "dport", port, "accept", "comment", $"\"{owner}\"");
                    if (tap && added.code != 0) throw new IOException($"Не удалось открыть UDP-порт TAP {port} в nftables: {added.output.Trim()}");
                    if (added.code != 0) Console.Error.WriteLine("pnt: nftables: " + added.output);
                }
                return;
            }
        }
        catch (Exception e) when (!tap || e is Win32Exception) { }
        try
        {
            string[] match = ["INPUT", "-p", protocol, "--dport", port.Replace('-', ':')];
            string[] ownRule = [.. match, "-m", "comment", "--comment", owner, "-j", "ACCEPT"];
            string[] check = tap ? ownRule : [.. match, "-j", "ACCEPT"];
            if (Run("iptables", ["-C", .. check]).code != 0)
            {
                var added = Run("iptables", ["-I", .. ownRule]);
                if (tap && added.code != 0) throw new IOException($"Не удалось открыть UDP-порт TAP {port} в iptables: {added.output.Trim()}");
                if (added.code != 0) Console.Error.WriteLine("pnt: iptables: " + added.output);
            }
        }
        catch (Exception e) when (!tap) { Console.Error.WriteLine("pnt: firewall: " + e.Message); }
        catch (Win32Exception e) { throw new IOException("Не удалось запустить iptables для TAP: " + e.Message); }
    }

    public static void Close(int port,string protocol="tcp")=>ClosePorts(port.ToString(),protocol);
    public static void CloseRange(int first,int last)=>ClosePorts(first+"-"+last,"tcp");
    static void ClosePorts(string port,string protocol,string owner="pnt")
    {
        if (protocol is not ("tcp" or "udp")) throw new ArgumentException("Unsupported firewall protocol.");
        if(Environment.GetEnvironmentVariable("PNT_MANAGE_FIREWALL")=="0")return;
        var tap = owner == TapRule;
        if(OperatingSystem.IsWindows()) {WindowsRule(port,protocol,false,tap);return;}
        if (!OperatingSystem.IsLinux()) return;
        try
        {
            var chain = Run("nft", "-a", "-n", "list", "chain", "inet", "filter", "input");
            if (chain.code == 0)
            {
                foreach (var line in chain.output.Split('\n').Where(x => x.Contains($"{protocol} dport {port} accept comment \"{owner}\"", StringComparison.Ordinal)))
                {
                    var match = Regex.Match(line, @"# handle (\d+)");
                    if (match.Success) Run("nft", "delete", "rule", "inet", "filter", "input", "handle", match.Groups[1].Value);
                }
                if (!tap) return;
            }
        }
        catch { }
        try { Run("iptables", "-D", "INPUT", "-p", protocol, "--dport", port.Replace('-',':'), "-m", "comment", "--comment", owner, "-j", "ACCEPT"); }
        catch { }
    }

    static void WindowsRule(string port,string protocol,bool open,bool tap)
    {
        try
        {
            var label = tap ? "TAP-UDP" : protocol.ToUpperInvariant();
            var name = $"PNT-{label}-{port}";
            var command=open ? $"$ErrorActionPreference='Stop'; if (-not (Get-NetFirewallRule -Name {name} -ErrorAction SilentlyContinue)) {{ New-NetFirewallRule -Name {name} -DisplayName 'PNT {label} {port}' -Direction Inbound -Action Allow -Protocol {protocol.ToUpperInvariant()} -LocalPort {port} | Out-Null }}"
                : $"Get-NetFirewallRule -Name {name} -ErrorAction SilentlyContinue | Remove-NetFirewallRule";
            var result=Run("powershell.exe","-NoProfile","-NonInteractive","-Command",command);
            if (tap && open && result.code != 0) throw new IOException($"Не удалось открыть UDP-порт TAP {port} в брандмауэре Windows: {result.output.Trim()}");
            if(result.code!=0)Console.Error.WriteLine("pnt: Windows firewall: "+result.output);
        }
        catch(Exception e) when (!tap || !open) { Console.Error.WriteLine("pnt: Windows firewall: "+e.Message); }
    }

    static (int code, string output) Run(string executable, params string[] args)
    {
        using var process = new Process { StartInfo = new ProcessStartInfo(executable) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow=true } };
        foreach (var arg in args) process.StartInfo.ArgumentList.Add(arg);
        process.Start();
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(15000)) { process.Kill(true); return (-1, "timeout"); }
        return (process.ExitCode, stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult());
    }
}
