using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Pnt.Proxy;

static class ProxyPacketHelper
{
    internal static async Task<string> Ensure(CancellationToken token)
    {
        var os = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsLinux() ? "linux" :
            throw new PlatformNotSupportedException("Прокси через TAP поддерживается на Linux и Windows.");
        var arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            Architecture.X86 => "x86",
            _ => throw new PlatformNotSupportedException("Для этой архитектуры нет обработчика пакетов прокси PNT.")
        };
        var rid = $"{os}-{arch}";
        using var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream($"pnt.proxy-packets.{rid}.gz") ??
            throw new IOException($"В сборке PNT отсутствует обработчик пакетов прокси для {rid}.");
        using var gzip = new GZipStream(resource, CompressionMode.Decompress);
        using var content = new MemoryStream();
        await gzip.CopyToAsync(content, token);
        var data = content.ToArray();
        var hash = SHA256.HashData(data);
        var folder = Path.Combine(App.ConfigDir, "proxy");
        if (OperatingSystem.IsWindows()) ProxyDependency.PrepareWindowsDirectory(folder);
        else
        {
            Directory.CreateDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Каталог прокси PNT не должен быть ссылкой.");
        }
        var path = Path.Combine(folder, $"packets-{rid}-{Convert.ToHexStringLower(hash.AsSpan(0, 12))}" +
            (OperatingSystem.IsWindows() ? ".exe" : ""));
        if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
        {
            await using var installed = File.OpenRead(path);
            if ((await SHA256.HashDataAsync(installed, token)).AsSpan().SequenceEqual(hash)) return path;
        }
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(temporary, data, token);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.Move(temporary, path, overwrite: true);
        }
        finally { File.Delete(temporary); }
        return path;
    }
}
