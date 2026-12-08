using System.Collections.Concurrent;

namespace Pnt;

internal record StorageMountStatus(Guid Area, string Name, string? Path, bool Mounted, string? Error);

internal sealed class StorageMounts(StorageControl core, StorageNetwork network, string root, string directory)
{
    static readonly ConcurrentDictionary<string, byte> windowsPaths = new(StringComparer.OrdinalIgnoreCase);
    readonly ConcurrentDictionary<Guid, StorageMountStatus> reports = new();
    readonly Dictionary<Guid, StorageFuseMount> linux = new();
#if PNT_WINFSP
    readonly Dictionary<Guid, IDisposable> windows = new();
#endif
    StorageFuseLibrary? fuse;
    long retryAt;

    internal static bool IsMountedPath(string path) => OperatingSystem.IsWindows()
        ? Path.GetPathRoot(path) is { } drive && windowsPaths.ContainsKey(drive)
        : IsWithin(path, StorageControl.LinuxMountRoot);

    internal static bool IsWithin(string path, string root)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(path, root, comparison) || path.StartsWith(root + Path.DirectorySeparatorChar, comparison);
    }

    internal StorageMountStatus[] Status(StorageArea[] areas) => areas.Select(area => reports.GetValueOrDefault(area.Id) ??
        new StorageMountStatus(area.Id, area.Name, OperatingSystem.IsLinux() ? Path.Combine(root, area.Name) : null, false,
            OperatingSystem.IsWindows() ? "Адаптер WinFsp недоступен." : null)).ToArray();

    internal async Task Run(CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
            do
            {
                token.ThrowIfCancellationRequested();
                if (Environment.TickCount64 >= retryAt)
                {
                    try
                    {
                        if (OperatingSystem.IsLinux()) RefreshLinux(token);
#if PNT_WINFSP
                        else if (OperatingSystem.IsWindows()) RefreshWindows(token);
#endif
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
                    { Console.Error.WriteLine("pnt: Storage mount: " + e.Message); retryAt = Environment.TickCount64 + 60_000; }
                }
            }
            while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            foreach (var mount in linux.Values) mount.Dispose();
#if PNT_WINFSP
            if (OperatingSystem.IsWindows()) foreach (var id in windows.Keys.ToArray()) UnmountWindows(id);
#endif
            fuse?.Dispose();
            linux.Clear();
            reports.Clear();
        }
    }

#if PNT_WINFSP
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    void UnmountWindows(Guid id)
    {
        windows[id].Dispose();
        windows.Remove(id);
        if (reports.TryRemove(id, out var report) && report.Path is { } path) windowsPaths.TryRemove(path + '\\', out _);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    void RefreshWindows(CancellationToken token)
    {
        var areas = core.UseFiles(files => files.Areas(), token);
        foreach (var id in windows.Keys.Where(id => !areas.Any(area => area.Id == id)).ToArray())
            UnmountWindows(id);
        foreach (var area in areas.OrderByDescending(area => area.Id == StorageMetadata.SystemArea))
        {
            if (windows.ContainsKey(area.Id)) continue;
            token.ThrowIfCancellationRequested();
            try
            {
                if (!WindowsRuntime.WinFspReady()) throw new IOException("Драйвер WinFsp отсутствует или требует обновления.");
                var mount = new StorageWinFspMount(core, network, area);
                windows.Add(area.Id, mount);
                windowsPaths.TryAdd(mount.Path + '\\', 0);
                reports[area.Id] = new(area.Id, area.Name, mount.Path, true, null);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or DllNotFoundException or
                TypeInitializationException or EntryPointNotFoundException or BadImageFormatException)
            {
                reports[area.Id] = new(area.Id, area.Name, null, false, error.GetBaseException().Message);
                retryAt = Environment.TickCount64 + 30_000;
            }
        }
    }
#endif

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    void RefreshLinux(CancellationToken token)
    {
        var areas = core.UseFiles(files => files.Areas(), token);
        foreach (var key in linux.Keys.Where(key => !areas.Any(area => area.Id == key) || !linux[key].Running).ToArray())
        {
            linux[key].Dispose();
            linux.Remove(key);
            reports.TryRemove(key, out _);
        }
        try
        {
            if (!File.Exists("/dev/fuse")) throw new IOException("Устройство /dev/fuse недоступно.");
            fuse ??= new StorageFuseLibrary(directory);
            StorageDisk.CheckPath(Path.GetDirectoryName(root)!);
            Directory.CreateDirectory(root);
            StorageDisk.CheckPath(root);
            File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
        {
            foreach (var area in areas) reports[area.Id] = new(area.Id, area.Name, Path.Combine(root, area.Name), false, error.Message);
            retryAt = Environment.TickCount64 + 60_000;
            return;
        }

        foreach (var area in areas)
        {
            if (linux.ContainsKey(area.Id)) continue;
            token.ThrowIfCancellationRequested();
            var path = Path.Combine(root, area.Name);
            try
            {
                Directory.CreateDirectory(path);
                StorageDisk.ProtectDirectory(path);
                if (Directory.EnumerateFileSystemEntries(path).Any()) throw new IOException("Точка монтирования Storage не пуста.");
                linux.Add(area.Id, new(core, network, fuse, area.Name, path));
                reports[area.Id] = new(area.Id, area.Name, path, true, null);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            { reports[area.Id] = new(area.Id, area.Name, path, false, error.Message); }
        }
    }
}
