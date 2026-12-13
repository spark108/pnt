using System.Collections.Concurrent;
using Pnt.Platform;

namespace Pnt.Storage;

internal record StorageMountStatus(Guid Area, string Name, string? Path, bool Mounted, string? Error, bool Enabled = true);

internal sealed class StorageMounts(StorageControl core, StorageNetwork network, string root, string directory)
{
    static readonly ConcurrentDictionary<string, byte> windowsPaths = new(StringComparer.OrdinalIgnoreCase);
    readonly ConcurrentDictionary<Guid, StorageMountStatus> reports = new();
    readonly SemaphoreSlim reconcile = new(1);
    readonly Dictionary<Guid, StorageFuseMount> linux = new();
#if PNT_WINFSP
    readonly Dictionary<Guid, IDisposable> windows = new();
#endif
    StorageFuseLibrary? fuse;
    long retryAt;
    bool stopped;

    internal static bool IsMountedPath(string path) => OperatingSystem.IsWindows()
        ? Path.GetPathRoot(path) is { } drive && windowsPaths.ContainsKey(drive)
        : IsWithin(path, StorageControl.LinuxMountRoot);

    internal static bool IsWithin(string path, string root)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(path, root, comparison) || path.StartsWith(root + Path.DirectorySeparatorChar, comparison);
    }

    string? ExpectedPath(StorageArea area) => OperatingSystem.IsLinux() ? Path.Combine(root, area.Name) : null;

    StorageMountStatus Status(StorageArea area, bool enabled) => enabled
        ? reports.GetValueOrDefault(area.Id) ?? new(area.Id, area.Name, ExpectedPath(area), false, null)
        : new(area.Id, area.Name, ExpectedPath(area), false, null, Enabled: false);

    internal StorageMountStatus[] Status(CancellationToken token)
    {
        var (areas, disabled) = core.UseFiles(files => files.MountSettings(), token);
        return areas.Select(area => Status(area, !disabled.Contains(area.Id))).ToArray();
    }

    internal async Task<StorageMountStatus> Configure(string name, bool enabled, CancellationToken token)
    {
        await reconcile.WaitAsync(token);
        try
        {
            if (stopped) throw new IOException("Служба монтирования PNT Storage остановлена.");
            var area = core.UseFiles(files => files.UserMutation(() => files.SetMount(name, enabled)), token);
            if (enabled) Refresh(token);
            else Unmount(area.Id);
            return Status(area, enabled);
        }
        finally { reconcile.Release(); }
    }

    void Refresh(CancellationToken token)
    {
        retryAt = 0;
        var (known, disabled) = core.UseFiles(files => files.MountSettings(), token);
        var areas = known.Where(area => !disabled.Contains(area.Id)).ToArray();
        foreach (var id in reports.Keys.Where(id => !areas.Any(area => area.Id == id)).ToArray()) Unmount(id);
        if (OperatingSystem.IsLinux()) RefreshLinux(areas, token);
#if PNT_WINFSP
        else if (OperatingSystem.IsWindows()) RefreshWindows(areas, token);
#else
        else if (OperatingSystem.IsWindows())
            foreach (var area in areas) reports[area.Id] = new(area.Id, area.Name, null, false,
                "Эта сборка PNT не содержит адаптер WinFsp. Обновите PNT штатным установщиком.");
#endif
    }

    internal async Task Run(CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
            do
            {
                token.ThrowIfCancellationRequested();
                await reconcile.WaitAsync(token);
                try
                {
                    if (Environment.TickCount64 >= retryAt)
                    {
                        try { Refresh(token); }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
                        { Console.Error.WriteLine("pnt: Storage mount: " + e.Message); retryAt = Environment.TickCount64 + 60_000; }
                    }
                }
                finally { reconcile.Release(); }
            }
            while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            await reconcile.WaitAsync();
            try
            {
                stopped = true;
                foreach (var id in reports.Keys.ToArray()) Unmount(id);
                fuse?.Dispose();
            }
            finally { reconcile.Release(); }
        }
    }

    void Unmount(Guid id)
    {
        if (linux.TryGetValue(id, out var mount))
        {
            mount.Dispose();
            linux.Remove(id);
        }
#if PNT_WINFSP
        if (windows.TryGetValue(id, out var windowsMount))
        {
            windowsMount.Dispose();
            windows.Remove(id);
            if (reports.GetValueOrDefault(id)?.Path is { } path) windowsPaths.TryRemove(path + '\\', out _);
        }
#endif
        reports.TryRemove(id, out _);
    }

#if PNT_WINFSP
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    void RefreshWindows(StorageArea[] areas, CancellationToken token)
    {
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
    void RefreshLinux(StorageArea[] areas, CancellationToken token)
    {
        foreach (var key in linux.Keys.Where(key => !linux[key].Running).ToArray()) Unmount(key);
        var pending = areas.Where(area => !linux.ContainsKey(area.Id)).ToArray();
        if (pending.Length == 0) return;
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
            foreach (var area in pending) reports[area.Id] = new(area.Id, area.Name, Path.Combine(root, area.Name), false, error.Message);
            retryAt = Environment.TickCount64 + 60_000;
            return;
        }

        foreach (var area in pending)
        {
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
