using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Pnt.Storage;
using Pnt.Update;

namespace Pnt.Core;

internal sealed record NodeMetricSample(long Time, double? Cpu, long? RamUsedBytes, long? RamTotalBytes, int? LogicalProcessors);
internal sealed record NodeMetricDisk(string Name, string Mount, long TotalBytes, long FreeBytes);
internal sealed record NodeMetricsResult(string Status, NodeMetricSample[] Series, NodeMetricDisk[] Disks,
    string? OsVersion = null, string? HostName = null, string? Version = null, string? Commit = null)
{
    internal static NodeMetricsResult Empty(string status) => new(status, [], []);
}

internal sealed partial class NodeMetrics
{
    internal const int IntervalMs = 5_000;
    internal const int HistoryMs = 300_000;
    internal const int FreshnessMs = 15_000;
    internal const int MaximumSamples = HistoryMs / IntervalMs + 1;
    internal const int MaximumDisks = 64;
    internal const int MaximumLabelLength = 1024;
    static readonly HashSet<string> LocalFileSystems = new(StringComparer.Ordinal)
    {
        "bcachefs", "btrfs", "exfat", "ext2", "ext3", "ext4", "f2fs", "jfs", "nilfs2",
        "ntfs", "ntfs3", "overlay", "reiserfs", "squashfs", "ubifs", "ufs", "vfat", "xfs", "zfs"
    };
    static readonly Regex MountEscaping = new(@"\\([0-7]{3})", RegexOptions.CultureInvariant);
    readonly NodeMetricSample[] samples = new NodeMetricSample[MaximumSamples];
    readonly object guard = new();
    readonly string? osVersion = DescribeOs();
    readonly string? hostName = Label(Environment.MachineName);
    readonly string? version = Label(ComponentRelease.InstalledVersion);
    readonly string? commit = Label(ComponentRelease.Installed);
    int next;
    int count;
    long sampledAt;
    NodeMetricDisk[] disks = [];
    CpuReading? previousCpu;

    readonly record struct CpuReading(ulong Total, ulong Idle, int? Processors);

    internal void Sample()
    {
        var cgroup = OperatingSystem.IsLinux() ? ReadLinuxCgroup() : default;
        var tick = Environment.TickCount64;
        var cpu = cgroup.Cpu is null ? ReadCpu() : null;
        var memory = ReadMemory();
        if (cgroup.MemoryUsed is { } groupUsed && (cgroup.MemoryLimit ?? memory?.Total) is > 0 and var total)
        {
            total = Math.Min(total, memory?.Total ?? total);
            memory = (Math.Min(groupUsed, total), total);
        }
        var currentDisks = ReadDisks();
        var time = App.Now;
        double? percent = null;
        var processors = cpu?.Processors;
        if (cgroup.Cpu is { } groupCpu)
        {
            percent = CgroupCpuPercent(groupCpu, previousCgroupCpu, tick - previousCgroupTick);
            processors = (int)Math.Clamp(Math.Ceiling(groupCpu.Capacity), 1, int.MaxValue);
        }
        else if (cpu is { } current && previousCpu is { } last && current.Total > last.Total && current.Idle >= last.Idle)
        {
            var elapsed = current.Total - last.Total;
            var idle = current.Idle - last.Idle;
            percent = Math.Round(100d * (elapsed - Math.Min(idle, elapsed)) / elapsed, 1);
        }
        previousCpu = cpu;
        previousCgroupCpu = cgroup.Cpu;
        previousCgroupTick = tick;
        var point = new NodeMetricSample(time, percent, memory?.Used, memory?.Total, processors);

        lock (guard)
        {
            if (count > 0 && time < samples[(next + MaximumSamples - 1) % MaximumSamples].Time)
                count = next = 0;

            samples[next] = point;
            next = (next + 1) % MaximumSamples;
            count = Math.Min(count + 1, MaximumSamples);
            sampledAt = Environment.TickCount64;
            disks = currentDisks;
        }
    }

    internal NodeMetricsResult Read()
    {
        lock (guard)
        {
            if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
                return new("unsupported", [], [], osVersion, hostName, version, commit);
            if (count == 0 || Environment.TickCount64 - sampledAt >= FreshnessMs)
                return new("unavailable", [], [], osVersion, hostName, version, commit);

            var result = new List<NodeMetricSample>(count);
            var time = samples[(next + MaximumSamples - 1) % MaximumSamples].Time;
            for (var index = 0; index < count; index++)
            {
                var sample = samples[(next + MaximumSamples - count + index) % MaximumSamples];
                if (time - sample.Time <= HistoryMs) result.Add(sample);
            }
            return new("ready", [.. result], disks, osVersion, hostName, version, commit);
        }
    }

    static CpuReading? ReadCpu()
    {
        try
        {
            if (OperatingSystem.IsWindows()) return ReadWindowsCpu();
            if (!OperatingSystem.IsLinux()) return null;

            using var rows = File.ReadLines("/proc/stat").GetEnumerator();
            if (!rows.MoveNext()) return null;
            var fields = rows.Current.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 5 || fields[0] != "cpu") return null;
            ulong total = 0, idle = 0;
            // user, nice, system, idle, iowait, irq, softirq and steal. Guest is already counted in user/nice.
            for (var i = 1; i < Math.Min(fields.Length, 9); i++)
            {
                if (!ulong.TryParse(fields[i], NumberStyles.None, CultureInfo.InvariantCulture, out var value)) return null;
                total = checked(total + value);
                if (i is 4 or 5) idle = checked(idle + value);
            }
            var processors = 0;
            while (rows.MoveNext() && rows.Current is ['c', 'p', 'u', >= '0' and <= '9', ..]) processors++;
            return new(total, idle, processors > 0 ? processors : null);
        }
        catch (Exception error) when (SamplingError(error)) { return null; }
    }

    static (long Used, long Total)? ReadMemory()
    {
        try
        {
            if (OperatingSystem.IsWindows()) return ReadWindowsMemory();
            if (!OperatingSystem.IsLinux()) return null;
            long? total = null, available = null;
            long free = 0, buffers = 0, cached = 0, reclaimable = 0, shmem = 0;
            foreach (var line in File.ReadLines("/proc/meminfo"))
            {
                var colon = line.IndexOf(':');
                if (colon < 0) continue;
                var fields = line[(colon + 1)..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length == 0 || !long.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out var kb)) continue;
                switch (line[..colon])
                {
                    case "MemTotal": total = kb; break;
                    case "MemAvailable": available = kb; break;
                    case "MemFree": free = kb; break;
                    case "Buffers": buffers = kb; break;
                    case "Cached": cached = kb; break;
                    case "SReclaimable": reclaimable = kb; break;
                    case "Shmem": shmem = kb; break;
                }
            }

            if (total is not > 0) return null;
            var usable = available ?? checked(free + buffers + cached + reclaimable - shmem);
            return (checked((total.Value - Math.Clamp(usable, 0, total.Value)) * 1024), checked(total.Value * 1024));
        }
        catch (Exception error) when (SamplingError(error)) { return null; }
    }

    static NodeMetricDisk[] ReadDisks()
    {
        try
        {
            if (OperatingSystem.IsWindows()) return WindowsDisks();
            if (!OperatingSystem.IsLinux()) return [];

            // A bind mount shares a device with its source. Report it once, preferring
            // the mount of the filesystem root (or the shortest visible path in a container).
            var devices = new Dictionary<string, (string Name, string Mount, bool Root)>(StringComparer.Ordinal);
            foreach (var line in File.ReadLines("/proc/self/mountinfo"))
            {
                var separator = line.IndexOf(" - ", StringComparison.Ordinal);
                if (separator < 0) continue;
                var fields = line[..separator].Split(' ');
                var mount = line[(separator + 3)..].Split(' ');
                if (fields.Length < 5 || mount.Length < 2 || !LocalFileSystems.Contains(mount[0])) continue;

                var path = UnescapeMount(fields[4]);
                if (!path.StartsWith('/') || !ValidLabel(path) || StorageMounts.IsMountedPath(path)) continue;
                var name = Label(UnescapeMount(mount[1])) ?? mount[0];
                var root = fields[3] == "/";
                if (!devices.TryGetValue(fields[2], out var existing) || path == "/" ||
                    root && !existing.Root || root == existing.Root && path.Length < existing.Mount.Length)
                    devices[fields[2]] = (name, path, root);
            }

            return devices.Values.OrderBy(disk => disk.Mount, StringComparer.Ordinal)
                .Select(disk => ReadDrive(new DriveInfo(disk.Mount), disk.Name)).OfType<NodeMetricDisk>().Take(MaximumDisks).ToArray();
        }
        catch (Exception error) when (SamplingError(error)) { return []; }
    }

    [SupportedOSPlatform("windows")]
    static NodeMetricDisk[] WindowsDisks() => DriveInfo.GetDrives()
        .Where(drive => !StorageMounts.IsMountedPath(drive.Name))
        .OrderBy(drive => drive.Name, StringComparer.OrdinalIgnoreCase)
        .Select(drive => ReadDrive(drive, null, fixedOnly: true))
        .OfType<NodeMetricDisk>().Take(MaximumDisks).ToArray();

    static NodeMetricDisk? ReadDrive(DriveInfo drive, string? name, bool fixedOnly = false)
    {
        try
        {
            if (fixedOnly && drive.DriveType != DriveType.Fixed || !drive.IsReady) return null;
            var total = drive.TotalSize;
            if (total <= 0) return null;
            return new(name ?? Label(drive.VolumeLabel) ?? drive.Name.TrimEnd('\\'), drive.Name, total,
                Math.Clamp(drive.TotalFreeSpace, 0, total));
        }
        catch (Exception error) when (SamplingError(error)) { return null; }
    }

    static string UnescapeMount(string value) => MountEscaping.Replace(value,
        match => ((char)Convert.ToInt32(match.Groups[1].Value, 8)).ToString());

    static bool SamplingError(Exception error) => error is IOException or UnauthorizedAccessException or ArgumentException or
        OverflowException or InvalidOperationException or NotSupportedException;

    internal static bool ValidLabel(string? value) => value is { Length: > 0 and <= MaximumLabelLength } &&
        !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);

    internal static bool ValidRemote(NodeMetricsResult result)
    {
        if (result is not { Status: "ready" or "unavailable" or "unsupported", Series: { Length: <= NodeMetrics.MaximumSamples },
                Disks: { Length: <= NodeMetrics.MaximumDisks } } ||
            !OptionalLabel(result.OsVersion) || !OptionalLabel(result.HostName) || !OptionalLabel(result.Version) || !OptionalLabel(result.Commit))
            return false;
        if (result.Status != "ready") return result.Series.Length == 0 && result.Disks.Length == 0;
        if (result.Series.Length == 0 || result.Series[0] is null) return false;
        var now = App.Now;
        var previous = result.Series[0].Time;
        if (previous < now - NodeMetrics.HistoryMs - 60_000 || previous > now + 60_000) return false;
        foreach (var sample in result.Series)
        {
            if (sample is null || sample.Time < previous || sample.Time > now + 60_000 || sample.Cpu is < 0 or > 100 ||
                sample.LogicalProcessors is <= 0 || sample.RamTotalBytes is <= 0 || sample.RamUsedBytes is < 0 ||
                (sample.RamTotalBytes is null) != (sample.RamUsedBytes is null) || sample.RamUsedBytes > sample.RamTotalBytes)
                return false;
            previous = sample.Time;
        }
        return previous >= now - 60_000 && previous - result.Series[0].Time <= NodeMetrics.HistoryMs &&
            result.Disks.All(disk => disk is { TotalBytes: > 0, FreeBytes: >= 0 } && disk.FreeBytes <= disk.TotalBytes &&
                NodeMetrics.ValidLabel(disk.Name) && NodeMetrics.ValidLabel(disk.Mount));

        static bool OptionalLabel(string? value) => value is null || NodeMetrics.ValidLabel(value);
    }

    static string? Label(string? value)
    {
        var trimmed = value?.Trim();
        return ValidLabel(trimmed) ? trimmed : null;
    }

    static string? DescribeOs()
    {
        if (OperatingSystem.IsLinux())
        {
            foreach (var path in new[] { "/etc/os-release", "/usr/lib/os-release" })
            {
                try
                {
                    var entry = File.ReadLines(path).FirstOrDefault(line => line.StartsWith("PRETTY_NAME=", StringComparison.Ordinal));
                    if (entry is null) continue;
                    var value = entry["PRETTY_NAME=".Length..].Trim();
                    if (value is ['"', .., '"'] or ['\'', .., '\''])
                        value = value[1..^1];
                    value = value.Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
                    if (Label(value) is { } description) return description;
                }
                catch (Exception error) when (SamplingError(error)) { }
            }
        }
        return Label(RuntimeInformation.OSDescription);
    }

    [SupportedOSPlatform("windows")]
    static CpuReading? ReadWindowsCpu()
    {
        if (!GetSystemTimes(out var idle, out var kernel, out var user)) return null;
        var processors = GetActiveProcessorCount(ushort.MaxValue);
        return new(checked(kernel.Ticks + user.Ticks), idle.Ticks,
            processors is > 0 and <= int.MaxValue ? (int)processors : null);
    }

    [SupportedOSPlatform("windows")]
    static (long Used, long Total)? ReadWindowsMemory()
    {
        var status = new WindowsMemory { Length = (uint)Marshal.SizeOf<WindowsMemory>() };
        if (!GlobalMemoryStatusEx(ref status) || status.TotalPhysical is 0 or > long.MaxValue) return null;
        return ((long)(status.TotalPhysical - Math.Min(status.AvailablePhysical, status.TotalPhysical)), (long)status.TotalPhysical);
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FileTime
    {
        internal uint Low, High;
        internal readonly ulong Ticks => (ulong)High << 32 | Low;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WindowsMemory
    {
        internal uint Length, Load;
        internal ulong TotalPhysical, AvailablePhysical, TotalPageFile, AvailablePageFile, TotalVirtual, AvailableVirtual, AvailableExtendedVirtual;
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

    [DllImport("kernel32.dll")]
    static extern uint GetActiveProcessorCount(ushort groupNumber);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GlobalMemoryStatusEx(ref WindowsMemory status);
}
