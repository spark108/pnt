using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Pnt.Pki;

internal static class PntPkiTrust
{
    const string DebianRootDirectory = "/usr/local/share/ca-certificates";
    const string DebianTrustedRoots = "/etc/ssl/certs/ca-certificates.crt";
    const string DebianRefreshTrust = "/usr/sbin/update-ca-certificates";

    internal static async Task InstallRoot(string rootPem, string expectedRootFingerprint, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var root = PntPkiCrypto.ReadRoot(rootPem, expectedRootFingerprint);
        if (OperatingSystem.IsWindows()) InstallWindows(root);
        else if (OperatingSystem.IsLinux()) await InstallDebian(root, token);
        else throw new PlatformNotSupportedException("Установка доверия к ЦС PNT поддерживается в Windows и Debian.");
    }

    internal static async Task<bool> RemoveRoot(string rootPem, string expectedRootFingerprint, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var root = X509Certificate2.CreateFromPem(rootPem);
        if (!PntPkiCrypto.SameFingerprint(PntPkiCrypto.Fingerprint(root), expectedRootFingerprint))
            throw new CryptographicException("Корневой сертификат PNT не совпадает с запросом удаления доверия.");
        if (OperatingSystem.IsWindows()) return RemoveWindows(root);
        if (OperatingSystem.IsLinux()) return await RemoveDebian(root, token);
        throw new PlatformNotSupportedException("Управление доверием к ЦС PNT поддерживается в Windows и Debian.");
    }

    static string Ownership(X509Certificate2 root) => "PNT CA " + PntPkiCrypto.Fingerprint(root);

    [SupportedOSPlatform("windows")]
    static void InstallWindows(X509Certificate2 root)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        var certificates = store.Certificates.Find(X509FindType.FindByThumbprint, root.Thumbprint, validOnly: false);
        try
        {
            if (!certificates.Cast<X509Certificate2>().Any(existing => existing.RawData.AsSpan().SequenceEqual(root.RawData)))
            {
                root.FriendlyName = Ownership(root);
                store.Add(root);
            }
        }
        finally
        {
            foreach (var certificate in certificates) certificate.Dispose();
        }
    }

    [SupportedOSPlatform("windows")]
    static bool RemoveWindows(X509Certificate2 root)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        var matches = store.Certificates.Find(X509FindType.FindByThumbprint, root.Thumbprint, validOnly: false);
        try
        {
            var owner = Ownership(root);
            foreach (var candidate in matches)
                if (candidate.FriendlyName == owner && candidate.RawData.AsSpan().SequenceEqual(root.RawData)) store.Remove(candidate);
        }
        finally { foreach (var certificate in matches) certificate.Dispose(); }
        var remaining = store.Certificates.Find(X509FindType.FindByThumbprint, root.Thumbprint, validOnly: false);
        try { return !remaining.Cast<X509Certificate2>().Any(candidate => candidate.RawData.AsSpan().SequenceEqual(root.RawData)); }
        finally { foreach (var certificate in remaining) certificate.Dispose(); }
    }

    [SupportedOSPlatform("linux")]
    static async Task InstallDebian(X509Certificate2 root, CancellationToken token)
    {
        if (!File.Exists(DebianRefreshTrust) || !Directory.Exists(DebianRootDirectory))
            throw new IOException("Не установлен системный инструмент Debian update-ca-certificates из пакета ca-certificates.");
        var path = DebianPath(root);
        DemandRegularFile(path);
        var exists = File.Exists(path);
        var installed = exists && MatchesDebianPath(path, root);
        if (installed && DebianTrustContains(root)) return;
        if (!installed)
        {
            var marker = path + ".pnt-managed";
            var managed = OwnsDebianPath(marker, root);
            if (!managed)
            {
                if (exists) throw new IOException("Путь доверенного сертификата Debian занят другим файлом.");
                await WriteDebianFile(marker, Ownership(root) + "\n", overwrite: false, token);
            }
            await WriteDebianFile(path, root.ExportCertificatePem() + "\n", overwrite: exists, token);
        }

        await RefreshDebianTrust(token);
        if (!DebianTrustContains(root))
            throw new IOException("Обновлённое хранилище Debian не содержит подтверждённый корень PNT.");
    }

    [SupportedOSPlatform("linux")]
    static async Task<bool> RemoveDebian(X509Certificate2 root, CancellationToken token)
    {
        var path = DebianPath(root);
        var marker = path + ".pnt-managed";
        if (!OwnsDebianPath(marker, root)) return !DebianTrustContains(root);
        DemandRegularFile(path);
        if (File.Exists(path))
        {
            if (!MatchesDebianPath(path, root)) throw new IOException("Файл доверия ЦС PNT заменён другим сертификатом.");
            File.Delete(path);
        }
        if (DebianTrustContains(root)) await RefreshDebianTrust(token);
        File.Delete(marker);
        return !DebianTrustContains(root);
    }

    static string DebianPath(X509Certificate2 root) =>
        Path.Combine(DebianRootDirectory, "pnt-" + PntPkiCrypto.Fingerprint(root) + ".crt");

    static bool OwnsDebianPath(string marker, X509Certificate2 root)
    {
        DemandRegularFile(marker);
        return File.Exists(marker) && new FileInfo(marker).Length < 100 && File.ReadAllText(marker).Trim() == Ownership(root);
    }

    static bool MatchesDebianPath(string path, X509Certificate2 root) =>
        PntPkiCrypto.SameFingerprint(PntPkiCrypto.Fingerprint(root), InstalledFingerprint(path));

    [SupportedOSPlatform("linux")]
    static async Task WriteDebianFile(string path, string value, bool overwrite, CancellationToken token)
    {
        var stage = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead
            };
            using (var output = new FileStream(stage, options))
            {
                await output.WriteAsync(Encoding.ASCII.GetBytes(value), token);
                output.Flush(flushToDisk: true);
            }
            File.Move(stage, path, overwrite);
        }
        finally { File.Delete(stage); }
    }

    static async Task RefreshDebianTrust(CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromMinutes(1));
        using var process = StartDebianRefresh();
        var outputTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var errorTask = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
            await Task.WhenAll(outputTask, errorTask);
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            token.ThrowIfCancellationRequested();
            throw new IOException("Истекло время установки доверенного корня PNT в Debian.");
        }
        if (process.ExitCode != 0) throw new IOException($"update-ca-certificates завершилась с кодом {process.ExitCode}.");
    }

    static string InstalledFingerprint(string path)
    {
        try
        {
            using var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(path));
            return PntPkiCrypto.Fingerprint(certificate);
        }
        catch (CryptographicException) { return ""; }
    }

    static Process StartDebianRefresh()
    {
        try
        {
            return Process.Start(new ProcessStartInfo(DebianRefreshTrust)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            }) ?? throw new IOException("Не удалось запустить update-ca-certificates.");
        }
        catch (Win32Exception error) { throw new IOException("Не удалось запустить update-ca-certificates.", error); }
    }

    static bool DebianTrustContains(X509Certificate2 root)
    {
        if (!File.Exists(DebianTrustedRoots)) return false;
        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPemFile(DebianTrustedRoots);
            return collection.Cast<X509Certificate2>().Any(certificate => certificate.RawData.AsSpan().SequenceEqual(root.RawData));
        }
        finally
        {
            foreach (var certificate in collection) certificate.Dispose();
        }
    }

    static void DemandRegularFile(string path)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (FileNotFoundException) { return; }
        if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new IOException("Файл доверия PNT должен быть обычным файлом.");
    }
}
