using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Pnt.Storage;

internal sealed class StorageDisk : IDisposable
{
    // Linux ARM and ARM64 assign different bits to O_DIRECTORY and O_NOFOLLOW.
    static readonly bool ArmDirectoryFlags = RuntimeInformation.ProcessArchitecture is Architecture.Arm or Architecture.Arm64;
    static readonly int OpenDirectory = ArmDirectoryFlags ? 0x4000 : 0x10000;
    static readonly int NoFollow = ArmDirectoryFlags ? 0x8000 : 0x20000;
    const int CloseOnExec = 0x80000;
    const int AtCurrentDirectory = -100;
    const long BtrfsMagic = 0x9123683e;
    const UnixFileMode PrivateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    readonly SafeFileHandle handle;
    readonly string path;
    readonly string? windowsVolume;
    readonly int windowsAllocationUnit;

    internal string Root { get; }
    internal string Identity { get; }
    internal string Location { get; }
    internal bool SupportsBlocks { get; }

    StorageDisk(string path, SafeFileHandle handle, LinuxStatFs stats)
    {
        this.path = path;
        this.handle = handle;
        Root = "/proc/self/fd/" + handle.DangerousGetHandle();
        Location = LinuxLocation(handle, path);
        if (stats.Type == BtrfsMagic)
        {
            // statfs can report a different ID for each subvolume. All of them
            // share the same space and must share the disk reservation budget.
            BtrfsFsInfo info = default;
            if (ioctl(handle, BtrfsIocFsInfo, ref info) != 0) throw NativeError(path);
            // Keep the on-disk UUID byte order rather than Guid's mixed-endian text format.
            Identity = $"linux:{stats.Type:x}:{Convert.ToHexStringLower(info.Fsid.ToByteArray())}";
            SupportsBlocks = info.Fsid != Guid.Empty;
            return;
        }
        Identity = $"linux:{stats.Type:x}:{stats.Id0:x8}{stats.Id1:x8}";
        SupportsBlocks = stats.Type is 0xef53 or 0x58465342 && (stats.Id0 != 0 || stats.Id1 != 0);
    }

    StorageDisk(string path, SafeFileHandle handle, string finalPath, string volume, int allocationUnit, bool supportsBlocks)
    {
        this.path = path;
        this.handle = handle;
        Root = finalPath;
        windowsVolume = volume;
        Identity = volume.ToUpperInvariant();
        Location = "\\" + finalPath[volume.Length..];
        windowsAllocationUnit = allocationUnit;
        SupportsBlocks = supportsBlocks;
    }

    internal static StorageDisk Open(string path)
    {
        CheckPath(path);
        if (OperatingSystem.IsWindows()) return OpenWindows(path);
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var handle = OpenLinux(path, true);
        try { return new StorageDisk(path, handle, Stat(handle)); }
        catch { handle.Dispose(); throw; }
    }

    [SupportedOSPlatform("windows")]
    static StorageDisk OpenWindows(string path)
    {
        // Keep the origin open without FILE_SHARE_DELETE throughout a disk operation.
        var handle = CreateFileW(Extended(path), 0x80, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid || !GetFileInformationByHandleEx(handle, 9, out var attributes, 8))
                throw NativeError(path);
            if ((attributes.Attributes & (uint)FileAttributes.ReparsePoint) != 0)
                throw new IOException("Каталог Storage не может быть точкой повторного анализа.");
            var root = new StringBuilder(32768);
            var name = new StringBuilder(64);
            var format = new StringBuilder(32);
            var finalPath = new StringBuilder(32768);
            if (!GetVolumePathNameW(path, root, root.Capacity) ||
                !GetVolumeNameForVolumeMountPointW(root.ToString(), name, name.Capacity) ||
                !GetVolumeInformationW(root.ToString(), IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, format, format.Capacity) ||
                !GetDiskFreeSpaceW(root.ToString(), out var sectors, out var sectorBytes, IntPtr.Zero, IntPtr.Zero))
                throw NativeError(path);
            var length = GetFinalPathNameByHandleW(handle, finalPath, (uint)finalPath.Capacity, 1);
            if (length == 0 || length >= finalPath.Capacity ||
                !finalPath.ToString().StartsWith(name.ToString(), StringComparison.OrdinalIgnoreCase))
                throw new IOException("Не удалось подтвердить расположение каталога на томе Storage.");
            return new StorageDisk(path, handle, finalPath.ToString(), name.ToString(),
                checked((int)(sectors * sectorBytes)), format.ToString().Equals("NTFS", StringComparison.OrdinalIgnoreCase));
        }
        catch { handle.Dispose(); throw; }
    }

    internal (long Total, long Free, int AllocationUnit) Space()
    {
        if (windowsVolume is not null)
        {
            if (!GetDiskFreeSpaceExW(windowsVolume, out var available, out var total, out _)) throw NativeError(path);
            return (checked((long)total), checked((long)available), windowsAllocationUnit);
        }
        var info = Stat(handle);
        var size = info.FragmentSize > 0 ? info.FragmentSize : info.BlockSize;
        return (checked((long)info.Blocks * size), checked((long)info.Available * size), checked((int)size));
    }

    internal static void CheckPath(string directory)
    {
        for (var part = new DirectoryInfo(directory); part is not null; part = part.Parent)
        {
            var attributes = File.GetAttributes(part.FullName);
            if ((attributes & FileAttributes.ReparsePoint) != 0 || (attributes & FileAttributes.Directory) == 0)
                throw new IOException("В пути Storage обнаружена ссылка или не каталог: " + part.FullName);
        }
    }

    internal static void ProtectDirectory(string directory)
    {
        CheckPath(directory);
        if (OperatingSystem.IsWindows())
        {
            ProtectWindows(directory);
            return;
        }
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        using var handle = OpenLinux(directory, true);
        RequireOwnedDirectory(handle, directory);
        File.SetUnixFileMode(handle, PrivateMode);
    }

    [SupportedOSPlatform("linux")]
    internal static void VerifyPrivateLinuxDirectory(string directory)
    {
        CheckPath(directory);
        using var handle = OpenLinux(directory, true);
        RequireOwnedDirectory(handle, directory);
        if (File.GetUnixFileMode(handle) != PrivateMode)
            throw new UnauthorizedAccessException("Изменены права каталога обновления PNT: " + directory);
    }

    static void RequireOwnedDirectory(SafeFileHandle handle, string directory)
    {
        if (statx(handle, "", 0x1000, 0x8, out var owner) != 0) throw NativeError(directory);
        if ((owner.Mask & 0x8) == 0 || owner.User != geteuid())
            throw new UnauthorizedAccessException("Каталог Storage должен принадлежать пользователю службы PNT.");
    }

    [SupportedOSPlatform("windows")]
    static void ProtectWindows(string directory)
    {
        var info = new DirectoryInfo(directory);
        using var identity = WindowsIdentity.GetCurrent();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var permitted = new[] { system, admins, identity.User! }.Distinct().ToArray();
        var owner = info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
        if (!permitted.Contains(owner))
            throw new UnauthorizedAccessException("Каталог Storage должен принадлежать администратору или службе PNT.");
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (var sid in permitted)
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        info.SetAccessControl(acl);
    }

    internal static void Publish(string from, string to)
    {
        if (OperatingSystem.IsWindows())
        {
            if (!MoveFileExW(Extended(from), Extended(to), 8)) throw NativeError(to);
        }
        else if (renameat2(AtCurrentDirectory, from, AtCurrentDirectory, to, 1) != 0) throw NativeError(to);
    }

    internal static void SyncDirectory(string directory)
    {
        if (!OperatingSystem.IsLinux()) return;
        // The path may refer to a directory reached through our own /proc/self/fd handle.
        using var handle = OpenLinux(directory, false);
        if (fsync(handle) != 0) throw NativeError(directory);
    }

    static string Extended(string path) => path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path : @"\\?\" + path;
    static IOException NativeError(string path)
    {
        var error = new Win32Exception(Marshal.GetLastPInvokeError());
        return new IOException($"Ошибка файловой системы Storage для {path}: {error.Message}", error);
    }

    static SafeFileHandle OpenLinux(string path, bool noFollow)
    {
        var fd = open(path, OpenDirectory | CloseOnExec | (noFollow ? NoFollow : 0));
        if (fd < 0) throw NativeError(path);
        return new SafeFileHandle((IntPtr)fd, ownsHandle: true);
    }

    static LinuxStatFs Stat(SafeFileHandle handle) => fstatfs(handle, out var value) == 0 ? value : throw NativeError("fstatfs");

    static string LinuxLocation(SafeFileHandle handle, string path)
    {
        // Bind mounts have different mount IDs, but mountinfo exposes their common root on disk.
        const uint mountId = 0x1000;
        if (statx(handle, "", 0x1000, mountId, out var entry) != 0) throw NativeError(path);
        if ((entry.Mask & mountId) != 0)
        {
            var id = entry.Mount.ToString(CultureInfo.InvariantCulture);
            foreach (var line in File.ReadLines("/proc/self/mountinfo"))
            {
                if (!line.StartsWith(id + " ", StringComparison.Ordinal)) continue;
                var fields = line.Split(' ');
                if (fields.Length < 6) break;
                var mount = UnescapeMount(fields[4]);
                var relative = Path.GetRelativePath(mount, path);
                if (relative == ".." || relative.StartsWith("../", StringComparison.Ordinal)) break;
                return Path.GetFullPath(Path.Combine(UnescapeMount(fields[3]), relative));
            }
        }
        throw new IOException("Не удалось подтвердить путь каталога в файловой системе Storage: " + path);
    }

    static string UnescapeMount(string value) => Regex.Replace(value, @"\\([0-7]{3})",
        match => ((char)Convert.ToInt32(match.Groups[1].Value, 8)).ToString());

    public void Dispose() => handle.Dispose();

    [StructLayout(LayoutKind.Sequential)]
    struct LinuxStatFs
    {
        public long Type, BlockSize;
        public ulong Blocks, Free, Available, Files, FreeFiles;
        public uint Id0, Id1;
        public long NameLength, FragmentSize, Flags, Spare0, Spare1, Spare2, Spare3;
    }

    // linux/btrfs.h: _IOR(0x94, 31, struct btrfs_ioctl_fs_info_args) on x64 and arm64.
    const uint BtrfsIocFsInfo = 0x8400941f;
    [StructLayout(LayoutKind.Explicit, Size = 1024)]
    struct BtrfsFsInfo
    {
        [FieldOffset(16)] public Guid Fsid;
    }

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    struct LinuxStatx
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(20)] public uint User;
        [FieldOffset(144)] public ulong Mount;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FileAttributesTag { public uint Attributes, ReparseTag; }

    [DllImport("libc", SetLastError = true)] static extern int open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);
    [DllImport("libc", SetLastError = true)] static extern int fstatfs(SafeFileHandle handle, out LinuxStatFs value);
    [DllImport("libc", SetLastError = true)] static extern int ioctl(SafeFileHandle handle, nuint request, ref BtrfsFsInfo info);
    [DllImport("libc", SetLastError = true)] static extern int statx(SafeFileHandle handle, string path, int flags, uint mask, out LinuxStatx value);
    [DllImport("libc", SetLastError = true)] static extern int fsync(SafeFileHandle handle);
    [DllImport("libc")] static extern uint geteuid();
    [DllImport("libc", SetLastError = true)] static extern int renameat2(int fromDirectory, string from, int toDirectory, string to, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, out FileAttributesTag info, uint length);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumePathNameW(string path, StringBuilder volume, int length);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumeNameForVolumeMountPointW(string path, StringBuilder volume, int length);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumeInformationW(string path, IntPtr name, int nameLength, IntPtr serial, IntPtr maxName, IntPtr flags, StringBuilder format, int formatLength);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetDiskFreeSpaceW(string path, out uint sectorsPerCluster, out uint bytesPerSector, IntPtr freeClusters, IntPtr totalClusters);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetDiskFreeSpaceExW(string path, out ulong available, out ulong total, out ulong free);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool MoveFileExW(string from, string to, uint flags);
}
