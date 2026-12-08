using System.Runtime.Versioning;
using System.Security.Principal;

namespace Pnt;

[SupportedOSPlatform("windows")]
static class WindowsMountChecks
{
    public static void Main()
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
            var folder = Path.Combine(general.Path + "\\", "files");
            Directory.CreateDirectory(folder);
            var first = Path.Combine(folder, "first.txt");
            var second = Path.Combine(folder, "second.txt");
            File.WriteAllText(first, "write");
            File.AppendAllText(first, " append");
            File.WriteAllText(second, "replace");
            File.Move(first, second, overwrite: true);
            if (File.ReadAllText(second) != "write append") throw new Exception("WinFsp did not persist and replace a file.");
            File.Copy(second, first);
            if (File.ReadAllText(first) != "write append") throw new Exception("Windows could not copy a file on WinFsp.");
            File.Delete(first);
            if (new DriveInfo(general.Path + "\\").TotalSize <= 0) throw new Exception("WinFsp did not report the Storage pool size.");
            var owner = Path.Combine(system.Path + "\\", ".pnt", "local", "node.json");
            if (!File.ReadAllText(owner).Contains(Certificate.Id(cert), StringComparison.Ordinal))
                throw new Exception("The owning node cannot read its physical passport through WinFsp.");
            try
            {
                File.WriteAllText(Path.Combine(system.Path + "\\", "denied.txt"), "denied");
                throw new Exception("WinFsp accepted a user write to system.");
            }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException) { }
            File.Delete(second);
            Directory.Delete(folder);
            if (Directory.Exists(folder)) throw new Exception("WinFsp did not delete the directory.");
            Console.WriteLine("PASS: native WinFsp writes, append, replacement, deletion, pool size, and system protection without elevation.");
        }
        finally { sandbox.Delete(recursive: true); }
    }
}
