using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace Pnt;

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
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            var trace = Windows(process, Ready, Report, stop.Token);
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
}
