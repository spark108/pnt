using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;
using Pnt.Core;
using Pnt.Proxy;
using Pnt.Storage;
using Pnt.Tap;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Platform;

[SupportedOSPlatform("windows")]
internal static class WindowsRuntime
{
    static readonly Version MinimumWinFsp = new(2, 2, 26323);

    internal static async Task Prepare(string workspace, bool offline = false)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        var token = deadline.Token;
        if (offline)
        {
            if (!WinFspReady()) throw new IOException("Для обновления без сети заранее установите совместимый WinFsp.");
            await WindowsTapInstaller.PrepareDriver(null, token, offline: true);
            return;
        }
        using var identity = GetIdentity();
        using var members = Connect(identity);
        // A new installer may prepare drivers while the previous core is still running.
        using var cache = members is not null && await StorageControl.DistributionAvailable(identity!, token)
            ? new ComponentCache(members, identity!) : null;
        await EnsureWinFsp(workspace, cache, token);
        await WindowsTapInstaller.PrepareDriver(cache, token);
    }

    static X509Certificate2? GetIdentity()
    {
        var path = Path.Combine(App.Dir, "node.pfx");
        return File.Exists(path) ? Certificate.LoadExisting(path) : null;
    }

    static Store? Connect(X509Certificate2? identity)
    {
        if (identity is null) return null;
        var store = Store.Connect(identity);
        try
        {
            store.Get("cluster");
            return store;
        }
        catch (Exception error) when (error is IOException or SocketException or TimeoutException)
        {
            store.Dispose();
            return null;
        }
    }

    internal static bool WinFspReady()
    {
        using var local = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32);
        using var winFsp = local.OpenSubKey(@"SOFTWARE\WinFsp");
        if (winFsp?.GetValue("InstallDir") is not string directory || !Path.IsPathFullyQualified(directory)) return false;
        var native = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => "a64",
            Architecture.X64 => "x64",
            Architecture.X86 => "x86",
            _ => throw new PlatformNotSupportedException("Для этой архитектуры нет WinFsp.")
        };
        var dll = Path.Combine(directory, "bin", $"winfsp-{native}.dll");
        if (!File.Exists(dll)) return false;
        var version = FileVersionInfo.GetVersionInfo(dll);
        if (new Version(version.FileMajorPart, version.FileMinorPart, version.FileBuildPart) < MinimumWinFsp) return false;
        using var services = local.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        return services is not null && services.GetSubKeyNames().Any(name => name.Equals("WinFsp", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("WinFsp+", StringComparison.OrdinalIgnoreCase));
    }

    static async Task EnsureWinFsp(string workspace, ComponentCache? cache, CancellationToken token)
    {
        if (WinFspReady()) return;
        workspace = Path.GetFullPath(workspace);
        StorageDisk.CheckPath(workspace);
        var privateDirectory = Path.Combine(workspace, "winfsp-" + Guid.NewGuid().ToString("N"));
        ProxyDependency.PrepareWindowsDirectory(privateDirectory);
        var package = Path.Combine(privateDirectory, "winfsp.msi");
        try
        {
            await using (var source = await ProxyDependency.GetInstaller(cache, ProxyDependency.WinFspUrl, ProxyDependency.WinFspHash, token))
            await using (var file = new FileStream(package, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, useAsync: true))
                await source.CopyToAsync(file, token);

            var escaped = package.Replace("'", "''", StringComparison.Ordinal);
            var script = $"$s=Get-AuthenticodeSignature -LiteralPath '{escaped}'; if($s.Status -ne 'Valid'){{throw ('WinFsp Authenticode: '+$s.Status)}}";
            await TapAdapter.Run(token, TimeSpan.FromSeconds(45), Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
                "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
            var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"))
                { UseShellExecute = false, CreateNoWindow = true };
            foreach (var argument in new[] { "/i", package, "/quiet", "/norestart" }) info.ArgumentList.Add(argument);
            using var process = Process.Start(info) ?? throw new IOException("Не удалось запустить установщик WinFsp.");
            await process.WaitForExitAsync(token);
            if (process.ExitCode is not (0 or 3010))
                throw new IOException($"Установщик WinFsp завершился с кодом {process.ExitCode}.");
            if (process.ExitCode == 3010) Console.Error.WriteLine("Для завершения установки WinFsp требуется перезагрузка Windows.");
            if (!WinFspReady()) throw new IOException("Установщик не зарегистрировал совместимый драйвер WinFsp.");
            Console.WriteLine("Драйвер WinFsp установлен.");
        }
        finally
        {
            File.Delete(package);
            Directory.Delete(privateDirectory);
        }
    }
}
