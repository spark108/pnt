using System.Globalization;

namespace Pnt.Core;

internal sealed partial class NodeMetrics
{
    internal readonly record struct CgroupCpu(string Path, ulong UsageMicroseconds, double Capacity);
    internal readonly record struct CgroupReading(CgroupCpu? Cpu, long? MemoryUsed, long? MemoryLimit);
    readonly record struct CgroupScope(string Path, double? CpuLimit, long? MemoryLimit);

    CgroupCpu? previousCgroupCpu;
    long previousCgroupTick;

    static CgroupReading ReadLinuxCgroup()
    {
        try
        {
            bool container = File.Exists("/.dockerenv") || File.Exists("/run/.containerenv") ||
                ReadCgroupValue("/run/systemd/container") is "docker" or "lxc" or "lxc-libvirt" or "podman";
            return ReadCgroupV2(File.ReadLines("/proc/self/cgroup"), File.ReadLines("/proc/self/mountinfo"),
                container, Environment.ProcessorCount, ReadCgroupValue);
        }
        catch (Exception error) when (SamplingError(error)) { return default; }
    }

    static string? ReadCgroupValue(string path)
    {
        try { return File.ReadAllText(path).Trim(); }
        catch (Exception error) when (SamplingError(error)) { return null; }
    }

    internal static CgroupReading ReadCgroupV2(IEnumerable<string> memberships, IEnumerable<string> mounts,
        bool containerHint, int processorCount, Func<string, string?> read)
    {
        var membership = memberships.FirstOrDefault(line => line.StartsWith("0::/", StringComparison.Ordinal))?[3..];
        if (membership is null || !AbsoluteCgroupPath(membership)) return default;

        var candidates = new List<(string Root, string Mount)>();
        foreach (var line in mounts)
        {
            var separator = line.IndexOf(" - cgroup2 ", StringComparison.Ordinal);
            if (separator < 0) continue;
            var fields = line[..separator].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 5) continue;
            var root = UnescapeMount(fields[3]);
            var mount = UnescapeMount(fields[4]);
            if (AbsoluteCgroupPath(root) && AbsoluteCgroupPath(mount)) candidates.Add((root, mount));
        }
        var selected = candidates.Where(candidate => UnderCgroup(membership, candidate.Root))
            .OrderBy(candidate => candidate.Root.Length).FirstOrDefault();
        var namespaced = selected.Mount is null;
        if (namespaced)
        {
            selected = candidates.FirstOrDefault(candidate => candidate.Mount == "/sys/fs/cgroup" &&
                (containerHint || IsContainerPath(candidate.Root)));
        }
        if (selected.Mount is not { } mountPoint) return default;

        var relative = (namespaced ? membership : membership[selected.Root.Length..]).Trim('/');
        var leaf = DevicePath(mountPoint, relative);
        var scopes = new List<CgroupScope>();
        for (var path = leaf;; path = path[..Math.Max(1, path.LastIndexOf('/'))])
        {
            scopes.Add(new(path, CpuQuota(read(DevicePath(path, "cpu.max"))),
                PositiveLong(read(DevicePath(path, "memory.max")))));
            if (path == mountPoint) break;
        }

        var containerIndex = scopes.FindIndex(scope => IsContainerPath(scope.Path));
        if (containerIndex < 0 && (containerHint || IsContainerPath(selected.Root))) containerIndex = scopes.Count - 1;
        var cpuIndex = containerIndex >= 0 ? containerIndex : scopes.FindIndex(scope => scope.CpuLimit is not null);
        var memIndex = containerIndex >= 0 ? containerIndex : scopes.FindIndex(scope => scope.MemoryLimit is not null);

        CgroupCpu? cpu = null;
        if (cpuIndex >= 0)
        {
            var cpuPath = scopes[cpuIndex].Path;
            var slots = CountCpuList(read(DevicePath(cpuPath, "cpuset.cpus.effective"))) ?? processorCount;
            var capacity = scopes.Skip(cpuIndex).Aggregate((double)slots,
                (current, scope) => scope.CpuLimit is { } quota ? Math.Min(current, quota) : current);
            if (capacity > 0 && CgroupCounter(read(DevicePath(cpuPath, "cpu.stat")), "usage_usec") is { } usage)
                cpu = new(cpuPath, usage, capacity);
        }

        if (memIndex < 0) return new(cpu, null, null);
        var memoryPath = scopes[memIndex].Path;
        var memoryUsed = NonNegativeLong(read(DevicePath(memoryPath, "memory.current")));
        if (memoryUsed is { } used && CgroupCounter(read(DevicePath(memoryPath, "memory.stat")), "inactive_file") is { } inactive)
            memoryUsed = used - (long)Math.Min((ulong)used, inactive);
        var memoryLimit = scopes.Skip(memIndex).Select(scope => scope.MemoryLimit).Min();
        return new(cpu, memoryUsed, memoryLimit);
    }

    internal static double? CgroupCpuPercent(CgroupCpu current, CgroupCpu? previous, long elapsedMs)
    {
        if (previous is not { } last || current.Path != last.Path || current.Capacity != last.Capacity ||
            current.UsageMicroseconds < last.UsageMicroseconds || elapsedMs <= 0)
            return null;
        var elapsedCapacity = elapsedMs * 1000d * current.Capacity;
        return Math.Round(Math.Min(100d, (current.UsageMicroseconds - last.UsageMicroseconds) * 100d / elapsedCapacity), 1);
    }

    static string DevicePath(string root, string name) => name.Length == 0 ? root : root.TrimEnd('/') + "/" + name;

    static bool AbsoluteCgroupPath(string value) => value.StartsWith('/') && !value.Split('/').Any(part => part is "." or "..");

    static bool UnderCgroup(string path, string root) => root == "/" || path == root || path.StartsWith(root + '/', StringComparison.Ordinal);

    static bool IsContainerPath(string path)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) return false;
        var name = parts[^1];
        return (name.EndsWith(".scope", StringComparison.Ordinal) &&
                (name.StartsWith("docker-", StringComparison.Ordinal) || name.StartsWith("libpod-", StringComparison.Ordinal) ||
                 name.StartsWith("cri-containerd-", StringComparison.Ordinal) || name.StartsWith("crio-", StringComparison.Ordinal))) ||
            name.StartsWith("lxc.payload.", StringComparison.Ordinal) ||
            parts.Length > 1 && parts[^2] is "docker" or "lxc" or "libpod";
    }

    static double? CpuQuota(string? value)
    {
        var fields = value?.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        return fields is [var quota, var period] && PositiveLong(quota) is { } numerator && PositiveLong(period) is { } denominator
            ? (double)numerator / denominator : null;
    }

    static ulong? CgroupCounter(string? stats, string counter)
    {
        if (stats is null) return null;
        foreach (var line in stats.Split('\n'))
        {
            var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields is [var name, var number] && name == counter &&
                ulong.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var usage))
                return usage;
        }
        return null;
    }

    static int? CountCpuList(string? list)
    {
        if (string.IsNullOrWhiteSpace(list)) return null;
        long count = 0, previousEnd = -1;
        foreach (var range in list.Trim().Split(','))
        {
            var parts = range.Split('-', 2);
            var first = NonNegativeLong(parts[0]);
            var last = NonNegativeLong(parts[^1]);
            if (first is null || last is null || first <= previousEnd || last < first || last >= int.MaxValue) return null;
            count += last.Value - first.Value + 1;
            previousEnd = last.Value;
        }
        return count is > 0 and <= int.MaxValue ? (int)count : null;
    }

    static long? PositiveLong(string? value) => NonNegativeLong(value) is > 0 and var number ? number : null;

    static long? NonNegativeLong(string? value) => long.TryParse(value?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
        ? number : null;
}
