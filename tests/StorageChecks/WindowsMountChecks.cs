using System.Runtime.Versioning;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Pnt;

[SupportedOSPlatform("windows")]
static class WindowsMountChecks
{
    public static void Main(string[] args)
    {
        using var user = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
            throw new Exception("Run the WinFsp test from a normal Windows session.");
        var sandbox = Directory.CreateTempSubdirectory("pnt-winfsp-check-");
        try
        {
            using var cert = Certificate.Load(Path.Combine(sandbox.FullName, "node.pfx"));
            using var metadata = new Store(Path.Combine(sandbox.FullName, "node.db"));
            using var core = new StorageControl(sandbox.FullName, Certificate.Id(cert), cert, installationDirectory: sandbox.FullName);
            var network = new StorageNetwork(metadata, cert);
            core.Start(default);
            var areas = core.UseFiles(files => files.Areas(), default);
            using var general = new StorageWinFspMount(core, network, areas.Single(area => area.Name == "general"));
            using var system = new StorageWinFspMount(core, network, areas.Single(area => area.Name == "system"));
            if (args is ["--explorer", var stop])
            {
                var sample = Path.Combine(general.Path + "\\", "PNT-Explorer-Check.txt");
                File.WriteAllText(sample, "first revision");
                File.WriteAllText(sample, "second revision");
                Console.WriteLine(sample);
                var deadline = Environment.TickCount64 + 300_000;
                while (!File.Exists(stop) && Environment.TickCount64 < deadline) Thread.Sleep(250);
                return;
            }
            var folder = Path.Combine(general.Path + "\\", "files");
            Directory.CreateDirectory(folder);
            var first = Path.Combine(folder, "first.txt");
            var second = Path.Combine(folder, "second.txt");
            File.WriteAllText(first, "write");
            File.AppendAllText(first, " append");
            File.WriteAllText(second, "replace");
            File.Move(first, second, overwrite: true);
            if (File.ReadAllText(second) != "write append") throw new Exception("WinFsp did not persist and replace a file.");
            CheckProperties(second);
            File.Copy(second, first);
            if (File.ReadAllText(first) != "write append") throw new Exception("Windows could not copy a file on WinFsp.");
            File.Delete(first);
            if (new DriveInfo(general.Path + "\\").TotalSize <= 0) throw new Exception("WinFsp did not report the Storage pool size.");
            CheckBasicInformation(folder);
            var owner = Path.Combine(system.Path + "\\", ".pnt", "local", "node.json");
            if (!File.ReadAllText(owner).Contains(Certificate.Id(cert), StringComparison.Ordinal))
                throw new Exception("The owning node cannot read its physical passport through WinFsp.");
            try
            {
                File.WriteAllText(Path.Combine(system.Path + "\\", "denied.txt"), "denied");
                throw new Exception("WinFsp accepted a user write to system.");
            }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException) { }
            try
            {
                File.SetLastWriteTimeUtc(owner, new DateTime(2024, 2, 3, 4, 5, 6, DateTimeKind.Utc));
                throw new Exception("WinFsp accepted a metadata change to system.");
            }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException) { }
            File.Delete(second);
            Directory.Delete(folder);
            if (Directory.Exists(folder)) throw new Exception("WinFsp did not delete the directory.");
            Console.WriteLine("PASS: native WinFsp writes, file and directory metadata, pool size, system protection and version inspection through file handles.");
        }
        finally { sandbox.Delete(recursive: true); }
    }

    static void CheckBasicInformation(string folder)
    {
        var directory = Path.Combine(folder, "Folder With Spaces");
        Directory.CreateDirectory(directory);
        var created = new DateTime(2024, 2, 3, 4, 5, 6, DateTimeKind.Utc);
        var modified = created.AddDays(1);
        Directory.SetCreationTimeUtc(directory, created);
        Directory.SetLastWriteTimeUtc(directory, modified);
        File.SetAttributes(directory, FileAttributes.Hidden);
        if (Directory.GetCreationTimeUtc(directory) != created || Directory.GetLastWriteTimeUtc(directory) != modified ||
            (File.GetAttributes(directory) & (FileAttributes.Directory | FileAttributes.Hidden)) != (FileAttributes.Directory | FileAttributes.Hidden))
            throw new Exception("WinFsp did not retain directory attributes and timestamps.");

        var file = Path.Combine(directory, "file.txt");
        File.WriteAllText(file, "data");
        File.SetCreationTimeUtc(file, created);
        File.SetLastAccessTimeUtc(file, modified);
        File.SetAttributes(file, FileAttributes.Hidden | FileAttributes.Archive);
        using (var write = File.OpenHandle(file, FileMode.Open, FileAccess.ReadWrite))
        {
            RandomAccess.Write(write, "D"u8, 0);
            var ticks = modified.ToFileTimeUtc();
            if (!SetFileTime(write, IntPtr.Zero, IntPtr.Zero, ref ticks))
                throw new IOException($"WinFsp SetFileTime failed with {Marshal.GetLastPInvokeError()}.");
        }

        var renamed = Path.Combine(directory, "renamed.txt");
        File.Move(file, renamed);
        if (File.GetCreationTimeUtc(renamed) != created || File.GetLastAccessTimeUtc(renamed) != modified ||
            File.GetLastWriteTimeUtc(renamed) != modified || File.GetAttributes(renamed) != (FileAttributes.Hidden | FileAttributes.Archive) ||
            File.ReadAllText(renamed) != "Data")
            throw new Exception("WinFsp lost file attributes, timestamps or data during write, close or rename.");
        File.Delete(renamed);
        Directory.Delete(directory);
    }

    static void CheckProperties(string path)
    {
        using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var info = Control(read, WindowsStorageProperties.QueryCode, "info");
        if (!info.Contains("Область\tgeneral", StringComparison.Ordinal)) throw new Exception("The ordinary user cannot inspect the mounted file.");
        var blocks = Control(read, WindowsStorageProperties.QueryCode, "blocks\t0");
        if (blocks.Split('\n')[1].Split('\t') is not ["0", "12", { Length: 64 }, { Length: > 0 }, _])
            throw new Exception("The block page is missing the file's published extent.");
        var versions = Control(read, WindowsStorageProperties.QueryCode, "versions\t0");
        var previous = versions.Split('\n').Skip(1).Select(line => line.Split('\t')).Single(row => row is [_, _, "5", _, ""])[0];
        var denied = false;
        try { Control(read, WindowsStorageProperties.RestoreCode, previous); }
        catch (IOException) { denied = true; }
        if (!denied) throw new Exception("A read-only handle could request restoration.");
        using (var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
            if (!Control(write, WindowsStorageProperties.RestoreCode, previous).StartsWith("PNT1\t", StringComparison.Ordinal))
                throw new Exception("A writable file handle could not restore the selected version.");
        if (File.ReadAllText(path) != "write") throw new Exception("The restored version did not become the current content.");
        File.WriteAllText(path, "write append");
    }

    static string Control(SafeFileHandle file, uint code, string command)
    {
        var input = Encoding.Unicode.GetBytes(command);
        var output = new byte[WindowsStorageProperties.BufferSize];
        if (!DeviceIoControl(file, code, input, input.Length, output, output.Length, out var returned, IntPtr.Zero))
            throw new IOException($"WinFsp control failed with {Marshal.GetLastPInvokeError()}.");
        return Encoding.Unicode.GetString(output, 0, returned);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool DeviceIoControl(SafeFileHandle file, uint code, byte[] input, int inputLength,
        [Out] byte[] output, int outputLength, out int returned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetFileTime(SafeFileHandle file, IntPtr creationTime, IntPtr lastAccessTime, ref long lastWriteTime);
}
