using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Pnt.Storage;

internal sealed class StorageSystemLocalFiles
{
    internal const string Profile = "pnt-system-local";
    const int ReadChunk = 128 * 1024;

    readonly record struct FileState(ulong Volume, ulong File, long Size, long Modified);

    internal sealed record Source(string VirtualPath, string PhysicalPath, bool AppendOnly = false);

    internal sealed class Snapshot
    {
        readonly FileState state;
        internal Source Source { get; }
        internal long Size => state.Size;
        internal long Modified => state.Modified;

        Snapshot(Source source, FileState state)
        {
            Source = source;
            this.state = state;
        }

        internal static Snapshot? Describe(Source source)
        {
            try
            {
                using var handle = Open(source.PhysicalPath, out var state);
                return new(source, state);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or OverflowException)
            { return null; }
        }

        internal IEnumerable<ReadOnlyMemory<byte>> Read(long offset, long? length, CancellationToken token)
        {
            if (offset < 0 || offset > Size || length is < 0)
                throw new ArgumentException("Недопустимый диапазон локального файла PNT.");
            token.ThrowIfCancellationRequested();
            var remaining = Math.Min(length ?? long.MaxValue, Size - offset);
            if (remaining == 0) yield break;
            using var handle = Open(Source.PhysicalPath, out var opened);
            if (opened.Volume != state.Volume || opened.File != state.File || opened.Size < Size ||
                (!Source.AppendOnly && (opened.Size != Size || opened.Modified != Modified)))
                throw new IOException("Локальный файл PNT изменился. Откройте его снова.");
            while (remaining > 0)
            {
                token.ThrowIfCancellationRequested();
                var buffer = new byte[(int)Math.Min(remaining, ReadChunk)];
                var count = RandomAccess.Read(handle, buffer, offset);
                if (count == 0) throw new EndOfStreamException("Локальный файл PNT был усечён.");
                yield return buffer.AsMemory(0, count);
                offset += count;
                remaining -= count;
            }
        }
    }

    internal Source[] Sources { get; }

    internal StorageSystemLocalFiles(IEnumerable<Source> sources) => Sources = sources.ToArray();

    internal static StorageSystemLocalFiles ForService(string data, string config, string executable)
    {
        var sources = new List<Source>
        {
            new("/etc/pnt/local/source-dir", Path.GetFullPath(Path.Combine(config, "source-dir"))),
            new("/etc/pnt/local/invoker", Path.GetFullPath(Path.Combine(config, "invoker"))),
            new("/var/logs/local/startup.log", Path.GetFullPath(StorageServiceDiagnostics.StartupPath(data)), true),
            new("/var/logs/local/startup.log.previous", Path.GetFullPath(StorageServiceDiagnostics.StartupPath(data) + ".previous"), true)
        };
        if (OperatingSystem.IsWindows())
        {
            sources.Add(new("/var/logs/local/service.log", Path.GetFullPath(Path.Combine(data, "service.log")), true));
            sources.Add(new("/var/logs/local/service.log.previous", Path.GetFullPath(Path.Combine(data, "service.log.previous")), true));
        }
        else if (OperatingSystem.IsLinux())
            sources.Add(new("/etc/pnt/local/pnt.service", "/etc/systemd/system/pnt.service"));
        if (Path.GetFileNameWithoutExtension(executable).Equals("pnt", StringComparison.OrdinalIgnoreCase))
            sources.Add(new("/bin/pnt/" + (OperatingSystem.IsWindows() ? "pnt.exe" : "pnt"), Path.GetFullPath(executable)));
        return new(sources);
    }

    internal Snapshot? Describe(Source source) => Snapshot.Describe(source);

    internal static bool IsRestricted(StorageFileInfo info) => info.Heads.Any(head => head.Profile == Profile);

    static SafeFileHandle Open(string path, out FileState state)
    {
        if (!Path.IsPathFullyQualified(path)) throw new IOException("Локальный файл PNT требует абсолютного пути.");
        if (OperatingSystem.IsWindows()) return OpenWindows(path, out state);
        if (OperatingSystem.IsLinux()) return OpenLinux(path, out state);
        throw new PlatformNotSupportedException();
    }

    static SafeFileHandle OpenLinux(string path, out FileState state)
    {
        const int closeOnExec = 0x80000, nonBlocking = 0x800;
        // The ARM UAPI assigns different bits to O_DIRECTORY and O_NOFOLLOW than asm-generic.
        var arm = RuntimeInformation.ProcessArchitecture is Architecture.Arm or Architecture.Arm64;
        var directory = arm ? 0x4000 : 0x10000;
        var noFollow = arm ? 0x8000 : 0x20000;
        var components = Path.GetFullPath(path).Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (components.Length == 0) throw new IOException("Локальный ресурс PNT должен быть обычным файлом.");
        var ancestor = OpenDescriptor(open("/", directory | noFollow | closeOnExec));
        try
        {
            foreach (var component in components.AsSpan(0, components.Length - 1))
            {
                var next = OpenDescriptor(openat(ancestor, component, directory | noFollow | closeOnExec));
                ancestor.Dispose();
                ancestor = next;
            }
            // Nonblocking open prevents a substituted FIFO from hanging a reader before its mode is checked.
            var file = OpenDescriptor(openat(ancestor, components[^1], noFollow | closeOnExec | nonBlocking));
            try
            {
                if (statx(file, "", 0x1000, 0x341, out var info) != 0) throw OpenError();
                if ((info.Mask & 0x341) != 0x341 || (info.Mode & 0xf000) != 0x8000)
                    throw new IOException("Локальный ресурс PNT должен быть обычным файлом.");
                state = new(Join(info.DeviceMajor, info.DeviceMinor), info.Inode, checked((long)info.Size),
                    checked(info.ModifiedSeconds * 1000 + info.ModifiedNanoseconds / 1_000_000));
                return file;
            }
            catch { file.Dispose(); throw; }
        }
        finally { ancestor.Dispose(); }
    }

    static SafeFileHandle OpenDescriptor(int descriptor)
    {
        if (descriptor < 0) throw OpenError();
        return new SafeFileHandle((IntPtr)descriptor, ownsHandle: true);
    }

    static SafeFileHandle OpenWindows(string path, out FileState state)
    {
        const uint readData = 0x80000000, readAttributes = 0x80;
        const uint directoryFlag = 0x02000000, noFollow = 0x00200000;
        const uint shareReadWrite = 3, shareReadWriteDelete = 7;
        path = Path.GetFullPath(path);
        var root = Path.GetPathRoot(path)!;
        if (root.Length != 3 || root[1] != ':' || path.AsSpan(root.Length).Contains(':'))
            throw new IOException("Локальный файл PNT должен находиться на диске Windows.");
        var components = path[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (components.Length == 0) throw new IOException("Локальный ресурс PNT должен быть обычным файлом.");
        var ancestors = new List<SafeFileHandle>();
        try
        {
            var parent = root;
            HoldDirectory(parent);
            foreach (var component in components.AsSpan(0, components.Length - 1))
            {
                parent = Path.Combine(parent, component);
                HoldDirectory(parent);
            }
            var file = OpenWindowsHandle(path, readData, shareReadWriteDelete, noFollow, directory: false, out var info);
            try
            {
                state = new(info.Volume, Join(info.IndexHigh, info.IndexLow), checked((long)Join(info.SizeHigh, info.SizeLow)),
                    DateTimeOffset.FromFileTime(checked((long)Join(info.ModifiedHigh, info.ModifiedLow))).ToUnixTimeMilliseconds());
                return file;
            }
            catch { file.Dispose(); throw; }
        }
        finally { foreach (var ancestor in ancestors) ancestor.Dispose(); }

        // Prevent replacement of path components while the final handle is being opened.
        void HoldDirectory(string directory) => ancestors.Add(OpenWindowsHandle(directory, readAttributes, shareReadWrite,
            directoryFlag | noFollow, directory: true, out _));
    }

    static SafeFileHandle OpenWindowsHandle(string path, uint access, uint share, uint flags, bool directory, out WindowsInfo info)
    {
        var handle = CreateFileW(@"\\?\" + path, access, share, IntPtr.Zero, 3, flags, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid || !GetFileInformationByHandle(handle, out info)) throw OpenError();
            var attributes = (FileAttributes)info.Attributes;
            if ((attributes & FileAttributes.ReparsePoint) != 0 || ((attributes & FileAttributes.Directory) != 0) != directory)
                throw new IOException("Путь локального ресурса PNT содержит ссылку или объект другого типа.");
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    static ulong Join(uint high, uint low) => ((ulong)high << 32) | low;
    static IOException OpenError() => new("Не удалось открыть локальный файл PNT.", new Win32Exception(Marshal.GetLastPInvokeError()));

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    struct LinuxInfo
    {
        [FieldOffset(0)] internal uint Mask;
        [FieldOffset(28)] internal ushort Mode;
        [FieldOffset(32)] internal ulong Inode;
        [FieldOffset(40)] internal ulong Size;
        [FieldOffset(112)] internal long ModifiedSeconds;
        [FieldOffset(120)] internal uint ModifiedNanoseconds;
        [FieldOffset(136)] internal uint DeviceMajor;
        [FieldOffset(140)] internal uint DeviceMinor;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WindowsInfo
    {
        internal uint Attributes, CreatedLow, CreatedHigh, AccessedLow, AccessedHigh, ModifiedLow, ModifiedHigh,
            Volume, SizeHigh, SizeLow, LinkCount, IndexHigh, IndexLow;
    }

    [DllImport("libc", SetLastError = true)] static extern int open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);
    [DllImport("libc", SetLastError = true)] static extern int openat(SafeFileHandle directory,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);
    [DllImport("libc", SetLastError = true)] static extern int statx(SafeFileHandle file,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, out LinuxInfo info);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, out WindowsInfo info);
}
