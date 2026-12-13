using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using Pnt.Storage;

namespace Pnt.Update;

internal static partial class UpdateTempFiles
{
    const string DistributionPrefix = "pnt-distribution-";
    const string ReleasePrefix = "pnt-release-";
    const string RolloutBuildPrefix = "pnt-rollout-build-";
    const string LeaseName = ".pnt-lease";
    const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    static readonly TimeSpan LegacyGrace = TimeSpan.FromMinutes(2);

    [GeneratedRegex(@"^pnt-(?:distribution|release|rollout-build)-(?:[A-Za-z0-9]{6}|[a-z0-9]{8}\.[a-z0-9]{3}|[a-f0-9]{32})$", RegexOptions.CultureInvariant)]
    private static partial Regex WorkspaceName();

    [GeneratedRegex(@"^(?:[a-f0-9]{64}(?:\.blob(?:\.part)?|\.json(?:\.[a-f0-9]{32}\.part)?)|[a-f0-9]{32}\.part)$", RegexOptions.CultureInvariant)]
    private static partial Regex DistributionFile();

    [GeneratedRegex(@"^pnt-install\.[a-zA-Z0-9]{8}$", RegexOptions.CultureInvariant)]
    private static partial Regex LinuxInstallationName();

    [GeneratedRegex(@"^build-[a-f0-9]{32}$", RegexOptions.CultureInvariant)]
    private static partial Regex WindowsInstallationName();

    internal sealed class Workspace : IDisposable
    {
        readonly DirectoryInfo directory;
        readonly FileStream lease;
        int disposed;

        internal Workspace(string? parent, string prefix = DistributionPrefix)
        {
            if (prefix is not (DistributionPrefix or ReleasePrefix or RolloutBuildPrefix))
                throw new ArgumentException("Неизвестный тип временного каталога обновления PNT.", nameof(prefix));
            if (parent is null) directory = Directory.CreateTempSubdirectory(prefix);
            else
            {
                StorageDisk.CheckPath(parent);
                var path = Path.Combine(parent, prefix + Guid.NewGuid().ToString("N"));
                directory = OperatingSystem.IsLinux() ? Directory.CreateDirectory(path, PrivateDirectory) : Directory.CreateDirectory(path);
            }
            try
            {
                StorageDisk.ProtectDirectory(directory.FullName);
                lease = OpenLease(Path.Combine(directory.FullName, LeaseName), FileMode.CreateNew);
            }
            catch
            {
                try { directory.Delete(); }
                catch (Exception error) when (FileError(error)) { }
                throw;
            }
        }

        internal string FullName => directory.FullName;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            try
            {
                DeleteWorkspaceFiles(directory, CancellationToken.None);
            }
            catch (Exception error) when (FileError(error))
            { Console.Error.WriteLine("pnt: distribution cleanup: " + error.Message); }
            finally { lease.Dispose(); }
            try { DeleteEmptyWorkspace(directory); }
            catch (Exception error) when (FileError(error))
            { Console.Error.WriteLine("pnt: distribution cleanup: " + error.Message); }
        }
    }

    internal static Workspace ReleaseWorkspace() => new(null, ReleasePrefix);
    internal static Workspace RolloutBuildWorkspace() => new(null, RolloutBuildPrefix);

    internal static long Clean(CancellationToken token = default, string? workspaceParent = null)
    {
        var location = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
        string fallback = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SystemTemp") : "/tmp";
        var roots = new[] { location, fallback }.Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        var legacyCutoff = FindLegacyCutoff();
        long reclaimed = 0;
        foreach (var root in roots)
            reclaimed += CleanWorkspaces(root, legacyCutoff, token);
        if (OperatingSystem.IsLinux())
        {
            using var maintenance = OpenExistingLease("/run/pnt-maintenance.lock");
            if (maintenance is not null)
                foreach (var root in roots)
                    reclaimed += CleanInstallerWorkspaces(root, LinuxInstallationName(), token);
        }
        else if (OperatingSystem.IsWindows())
        {
            using var maintenance = OpenExistingLease(Path.Combine(App.InstallationDirectory, "maintenance.lock"));
            if (maintenance is not null)
                reclaimed += CleanInstallerWorkspaces(App.InstallationDirectory, WindowsInstallationName(), token);
        }
        return reclaimed + (workspaceParent is null ? 0 : CleanWorkspaceParent(workspaceParent, token));
    }

    internal static long CleanWorkspaceParent(string workspaceParent, CancellationToken token = default)
    {
        // Private plan directories only gained workspaces with this version, so unmarked caches here stay untouched.
        var reclaimed = CleanWorkspaces(workspaceParent, DateTime.MinValue, token);
        if (!OperatingSystem.IsLinux()) return reclaimed;
        using var maintenance = OpenExistingLease("/run/pnt-maintenance.lock");
        return maintenance is null ? reclaimed : reclaimed + CleanInstallerWorkspaces(workspaceParent, LinuxInstallationName(), token);
    }

    internal static long CleanWorkspaces(string root, DateTime legacyCutoff, CancellationToken token)
    {
        long reclaimed = 0;
        foreach (var directory in Candidates(root, WorkspaceName()))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (!Private(directory)) continue;
                var marker = Path.Combine(directory.FullName, LeaseName);
                var marked = File.Exists(marker);
                var entries = directory.GetFileSystemInfos();
                if (entries.Any(entry => !RegularFile(entry) ||
                    entry.Name != LeaseName && !WorkspaceFile(directory.Name, entry.Name)))
                    continue;
                using (var lease = marked ? OpenExistingLease(marker) : null)
                {
                    if (marked ? lease is null : directory.CreationTimeUtc >= legacyCutoff ||
                        directory.LastWriteTimeUtc >= legacyCutoff || entries.Any(entry => entry.LastWriteTimeUtc >= legacyCutoff))
                        continue;
                    reclaimed += DeleteWorkspaceFiles(directory, token);
                }
                DeleteEmptyWorkspace(directory);
            }
            catch (Exception error) when (FileError(error))
            { Console.Error.WriteLine("pnt: distribution cleanup: " + error.Message); }
        }
        return reclaimed;
    }

    static bool WorkspaceFile(string directory, string file)
    {
        if (directory.StartsWith(ReleasePrefix, StringComparison.Ordinal)) return file is "release.tar.gz" or "release.zip";
        if (directory.StartsWith(RolloutBuildPrefix, StringComparison.Ordinal)) return file is "kit.tar.gz" or "kit.zip";
        return DistributionFile().IsMatch(file);
    }

    static long DeleteWorkspaceFiles(DirectoryInfo directory, CancellationToken token)
    {
        long reclaimed = 0;
        foreach (var entry in directory.GetFileSystemInfos())
        {
            token.ThrowIfCancellationRequested();
            if (!WorkspaceFile(directory.Name, entry.Name) || entry is not FileInfo file || !RegularFile(file)) continue;
            var size = file.Length;
            file.Delete();
            reclaimed += size;
        }
        return reclaimed;
    }

    static void DeleteEmptyWorkspace(DirectoryInfo directory)
    {
        if (!directory.Exists) return;
        var marker = Path.Combine(directory.FullName, LeaseName);
        if (File.Exists(marker)) File.Delete(marker);
        if (!directory.EnumerateFileSystemInfos().Any()) directory.Delete();
    }

    static DateTime FindLegacyCutoff()
    {
        // Old caches have no lease. A live PNT process can still reopen an archive with no file descriptor held.
        var cutoff = DateTime.UtcNow - LegacyGrace;
        using var current = Process.GetCurrentProcess();
        foreach (var name in new[] { "pnt", current.ProcessName }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var processes = Process.GetProcessesByName(name);
            try
            {
                foreach (var process in processes)
                {
                    try
                    {
                        var started = process.StartTime.ToUniversalTime();
                        if (started < cutoff) cutoff = started;
                    }
                    catch (InvalidOperationException) { }
                    catch (Win32Exception) { cutoff = DateTime.MinValue; }
                }
            }
            finally { foreach (var process in processes) process.Dispose(); }
        }
        return cutoff;
    }

    static long CleanInstallerWorkspaces(string root, Regex name, CancellationToken token)
    {
        long reclaimed = 0;
        foreach (var directory in Candidates(root, name))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (!Private(directory)) continue;
                long bytes = 0;
                var pending = new Stack<DirectoryInfo>();
                pending.Push(directory);
                while (pending.TryPop(out var parent))
                {
                    token.ThrowIfCancellationRequested();
                    foreach (var entry in parent.EnumerateFileSystemInfos())
                    {
                        // Refuse an entire tree if anything can redirect traversal outside the install work directory.
                        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Ссылка в каталоге временных файлов установки PNT.");
                        if (entry is DirectoryInfo child) pending.Push(child);
                        else if (entry is FileInfo file) bytes += file.Length;
                    }
                }
                directory.Delete(recursive: true);
                reclaimed += bytes;
            }
            catch (Exception error) when (FileError(error))
            { Console.Error.WriteLine("pnt: installer workspace cleanup: " + error.Message); }
        }
        return reclaimed;
    }

    static DirectoryInfo[] Candidates(string root, Regex name)
    {
        try
        {
            StorageDisk.CheckPath(root);
            if (OperatingSystem.IsLinux())
            {
                if (root == "/tmp")
                {
                    if ((File.GetUnixFileMode(root) & UnixFileMode.StickyBit) == 0) return [];
                }
                else StorageDisk.VerifyPrivateLinuxDirectory(root);
            }
            else if (OperatingSystem.IsWindows() && !PrivateWindows(new DirectoryInfo(root))) return [];
            return new DirectoryInfo(root).EnumerateDirectories().Where(directory => name.IsMatch(directory.Name)).ToArray();
        }
        catch (Exception error) when (FileError(error)) { return []; }
    }

    static FileStream? OpenExistingLease(string path)
    {
        try
        {
            if (!RegularFile(new FileInfo(path))) return null;
            return OpenLease(path, FileMode.Open);
        }
        catch (Exception error) when (FileError(error)) { return null; }
    }

    static FileStream OpenLease(string path, FileMode mode)
    {
        var stream = new FileStream(path, mode, FileAccess.ReadWrite, FileShare.None);
        // Also enforce the same native lock as the Linux installer when managed file locking is disabled.
        if (!OperatingSystem.IsLinux() || Flock(stream.SafeFileHandle, 2 | 4) == 0) return stream;
        stream.Dispose();
        throw new IOException("Временный каталог используется установщиком или службой PNT.");
    }

    [DllImport("libc", EntryPoint = "flock", SetLastError = true)]
    static extern int Flock(SafeFileHandle file, int operation);

    static bool Private(DirectoryInfo directory)
    {
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        if (OperatingSystem.IsLinux())
        {
            StorageDisk.VerifyPrivateLinuxDirectory(directory.FullName);
            return true;
        }
        return OperatingSystem.IsWindows() && PrivateWindows(directory);
    }

    [SupportedOSPlatform("windows")]
    static bool PrivateWindows(DirectoryInfo directory)
    {
        const FileSystemRights mutation = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        var security = directory.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        using var identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier? owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var user = identity.User;
        bool Trusted(SecurityIdentifier? sid) => sid is not null && (user is not null && sid.Equals(user) ||
            sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        return Trusted(owner) && security.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
            .All(rule => rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & mutation) == 0 ||
                Trusted(rule.IdentityReference as SecurityIdentifier));
    }

    static bool RegularFile(FileSystemInfo entry) => entry is FileInfo && entry.Exists &&
        (entry.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) == 0;

    static bool FileError(Exception error) => error is IOException or UnauthorizedAccessException;
}
