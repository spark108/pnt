using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Pnt.Cli;

namespace Pnt.Proxy;

static class ProcessNetworkTrace
{
    internal static async Task Run(string value)
    {
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var pid) || pid <= 0)
            throw new ArgumentException("Укажите положительный числовой PID процесса.");
        using var process = OpenProcess(pid);
        using var stop = new CancellationTokenSource();
        ConsoleCancelEventHandler interrupt = (_, e) => { e.Cancel = true; stop.Cancel(); };
        Console.CancelKeyPress += interrupt;
        var destinations = new HashSet<(string Protocol, IPEndPoint Endpoint)>();

        void Ready() => Console.WriteLine($"Трассировка PID {pid} · {CliOutput.Clean(process.ProcessName)}. Ctrl+C завершает просмотр.");
        void Report(string protocol, IPEndPoint endpoint)
        {
            var ip = endpoint.Address;
            if (ip.IsIPv4MappedToIPv6) endpoint = new(ip.MapToIPv4(), endpoint.Port);
            if (endpoint.Port != 0 && destinations.Add((protocol, endpoint)))
                Console.WriteLine($"{DateTimeOffset.Now:HH:mm:ss.fff} {protocol} {endpoint}");
        }

        try
        {
            var exited = process.WaitForExitAsync(stop.Token);
            var trace = OperatingSystem.IsWindows()
                ? Windows(process, Ready, Report, stop.Token)
                : Linux(process.Id, Ready, Report, stop.Token);
            if (await Task.WhenAny(exited, trace) == exited) stop.Cancel();
            await trace;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            Console.CancelKeyPress -= interrupt;
            stop.Cancel();
        }
    }

    static Process OpenProcess(int pid)
    {
        try { return Process.GetProcessById(pid); }
        catch (ArgumentException) { throw new ArgumentException($"Процесс с PID {pid} не найден."); }
    }

    [SupportedOSPlatform("windows")]
    internal static async Task Windows(Process process, Action ready, Action<string, IPEndPoint> report, CancellationToken token)
    {
        using var session = new TraceEventSession("PNT-Process-" + Guid.NewGuid().ToString("N"));
        try { session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP); }
        catch (UnauthorizedAccessException)
        {
            throw new UnauthorizedAccessException("Для трассировки ETW запустите PNT от имени администратора.");
        }

        var source = session.Source;
        var kernel = source.Kernel;
        var pid = process.Id;
        void Send(int owner, string protocol, IPAddress address, int port)
        {
            if (owner == pid && !token.IsCancellationRequested && !process.HasExited)
                report(protocol, new IPEndPoint(address, port));
        }
        kernel.TcpIpConnect += e => Send(e.ProcessID, "TCP", e.daddr, e.dport);
        kernel.TcpIpConnectIPV6 += e => Send(e.ProcessID, "TCP", e.daddr, e.dport);
        kernel.TcpIpSend += e => Send(e.ProcessID, "TCP", e.daddr, e.dport);
        kernel.TcpIpSendIPV6 += e => Send(e.ProcessID, "TCP", e.daddr, e.dport);
        kernel.UdpIpSend += e => Send(e.ProcessID, "UDP", e.daddr, e.dport);
        kernel.UdpIpSendIPV6 += e => Send(e.ProcessID, "UDP", e.daddr, e.dport);

        using var close = token.Register(() => session.Stop(noThrow: true));
        if (token.IsCancellationRequested) return;
        ready();
        await Task.Run(() => source.Process(), token);
    }

    static async Task Linux(int pid, Action ready, Action<string, IPEndPoint> report, CancellationToken token)
    {
        var path = new[] { "/usr/bin/strace", "/bin/strace" }.FirstOrDefault(File.Exists)
            ?? throw new IOException("Для трассировки процесса на Linux установите пакет strace.");
        var start = new ProcessStartInfo(path) { UseShellExecute = false, RedirectStandardError = true };
        foreach (var argument in new[] { "-f", "-yy", "-s", "0", "-e", "signal=none", "-e",
            "trace=socket,connect,sendto,sendmsg,sendmmsg,write,writev", "-p", pid.ToString(CultureInfo.InvariantCulture) })
            start.ArgumentList.Add(argument);
        using var trace = Process.Start(start) ?? throw new IOException("Не удалось запустить strace.");
        var parser = new StraceDestinations();
        string? error = null;
        var attached = false;
        try
        {
            while (await trace.StandardError.ReadLineAsync(token) is { } line)
            {
                if (line.StartsWith("strace: ", StringComparison.Ordinal))
                {
                    if (line.Contains(" attached", StringComparison.Ordinal))
                    {
                        if (!attached) ready();
                        attached = true;
                    }
                    else error = line;
                    continue;
                }
                parser.Read(line, thread => thread == pid || Directory.Exists($"/proc/{pid}/task/{thread}"), report);
            }
            await trace.WaitForExitAsync(token);
            if (trace.ExitCode != 0)
                throw new IOException(error is not null ? CliOutput.Clean(error) : $"strace завершился с кодом {trace.ExitCode}.");
        }
        finally
        {
            if (!trace.HasExited)
            {
                try { trace.Kill(); }
                catch (InvalidOperationException) when (trace.HasExited) { }
                catch (Win32Exception) when (trace.HasExited) { }
                await trace.WaitForExitAsync();
            }
        }
    }

    internal sealed class StraceDestinations
    {
        const string ThreadPrefix = @"^(?:\[pid\s+(?<thread>\d+)\]\s+)?";
        static readonly Regex Socket = new(ThreadPrefix + @"socket\(AF_INET6?, SOCK_(?<type>STREAM|DGRAM)[^,]*, (?:IPPROTO_IP|IPPROTO_TCP|IPPROTO_UDP)\)\s+=\s+\d+<socket:\[(?<inode>\d+)\]>", RegexOptions.Compiled);
        static readonly Regex Call = new(ThreadPrefix + @"\w+\(\d+<(?<type>TCP(?:v6)?|UDP(?:v6)?|socket):\[(?<socket>.*?)\]>", RegexOptions.Compiled);
        static readonly Regex Destination = new(@"(?:sin_port=htons\((?<port>\d+)\), sin_addr=inet_addr\(""(?<ip>[^""]+)""\)|sin6_port=htons\((?<port>\d+)\)[^}]*?inet_pton\(AF_INET6, ""(?<ip>[^""]+)"")", RegexOptions.Compiled);
        readonly Dictionary<string, string> socketTypes = new(StringComparer.Ordinal);

        internal void Read(string line, Func<int, bool> ownThread, Action<string, IPEndPoint> report)
        {
            var match = Call.Match(line);
            if (!match.Success)
            {
                var socket = Socket.Match(line);
                if (socket.Success && Owned(socket, ownThread))
                    socketTypes[socket.Groups["inode"].Value] = socket.Groups["type"].Value == "STREAM" ? "TCP" : "UDP";
                return;
            }
            if (!Owned(match, ownThread)) return;
            var descriptor = match.Groups["socket"].Value;
            var protocol = match.Groups["type"].Value switch
            {
                "TCP" or "TCPv6" => "TCP",
                "UDP" or "UDPv6" => "UDP",
                _ => socketTypes.GetValueOrDefault(descriptor) ?? "IP",
            };
            var destinations = Destination.Matches(line, match.Length);
            if (destinations.Count != 0)
            {
                foreach (Match destination in destinations)
                    if (IPAddress.TryParse(destination.Groups["ip"].Value, out var address) &&
                        ushort.TryParse(destination.Groups["port"].Value, CultureInfo.InvariantCulture, out var port))
                        report(protocol, new IPEndPoint(address, port));
                return;
            }
            var arrow = descriptor.LastIndexOf("->", StringComparison.Ordinal);
            if (arrow >= 0 && IPEndPoint.TryParse(descriptor[(arrow + 2)..], out var endpoint))
                report(protocol, endpoint);
        }

        static bool Owned(Match match, Func<int, bool> ownThread) =>
            !match.Groups["thread"].Success || (int.TryParse(match.Groups["thread"].Value, out var thread) && ownThread(thread));
    }
}
