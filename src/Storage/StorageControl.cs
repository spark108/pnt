using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using Pnt.Cli;
using Pnt.Platform;
using Pnt.Transport;

namespace Pnt.Storage;

internal sealed partial class StorageControl : IDisposable
{
    internal const string LinuxMountRoot = "/opt/pnt/storage";
    internal const string Request = "storage-local";
    const string Result = "storage-local-result";
    const string Ready = "storage-local-ready";
    const string ReportPending = "coordinator-report-pending";
    const string ReportFailed = "coordinator-report-failed";
    const string Authority = "authority.key";
    enum AdministrativeAction
    {
        VolumeBalance, VolumeAdd, VolumeLimit, VolumeMode, VolumeRemove, VolumeDrain,
        Reserve, Mount, Unmount, Scrub, GcTemporary, Repair, SyncRestore,
        AreaCreate, AreaJoin, AreaRemove, NodeAdmit, NodeRevoke, PolicyPriority, PolicySet, PolicyClear
    }

    static readonly HashSet<string> NodeReportKinds = Enum.GetValues<AdministrativeAction>()
        .Select(ReportKind).ToHashSet(StringComparer.Ordinal);
    readonly string directory;
    readonly string node;
    readonly X509Certificate2? identity;
    readonly string mountRoot;
    readonly string? defaultVolume;
    readonly bool automaticMount;
    readonly StorageOwnerFiles ownerFiles;
    readonly StorageSystemLocalFiles? systemLocalFiles;
    readonly object gate = new();
    readonly ReaderWriterLockSlim auditGate = new(LockRecursionPolicy.SupportsRecursion);
    readonly Func<bool>? auditReadOnly;
    readonly Func<bool>? auditSystemWrites;
    readonly byte[]? authority;
    readonly string? initializationError;
    StorageBlockStore? store;
    StorageFileSystem? files;
    volatile Func<string, CancellationToken, Task<byte[]?>>? webAssetReader;
    volatile StorageDevice[] devices = [];
    int active;
    bool stopped;
    internal long Created { get; } = App.Now;
    internal Func<string, CancellationToken, Task<byte[]?>>? WebAssetReader { get => webAssetReader; set => webAssetReader = value; }
    internal StorageDevice[] Devices { private get => devices; set => devices = StorageDevice.Validate(value); }

    internal StorageControl(string data, string node, X509Certificate2? identity = null, bool automaticMount = false,
        string? installationDirectory = null, StorageSystemLocalFiles? systemLocalFiles = null,
        Func<bool>? auditReadOnly = null, Func<bool>? auditSystemWrites = null)
    {
        directory = Path.Combine(data, "storage");
        ownerFiles = new StorageOwnerFiles(Path.Combine(directory, "owner"));
        this.node = node;
        this.identity = identity;
        this.automaticMount = automaticMount;
        this.auditReadOnly = auditReadOnly;
        this.auditSystemWrites = auditSystemWrites;
        this.systemLocalFiles = systemLocalFiles ?? (automaticMount
            ? StorageSystemLocalFiles.ForService(data, App.ConfigDir, Environment.ProcessPath ?? "") : null);
        defaultVolume = installationDirectory is null ? null : Path.GetFullPath(Path.Combine(installationDirectory, "blocks"));
        mountRoot = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PNT", "mount", "storage")
            : LinuxMountRoot;
        try
        {
            StorageDisk.CheckPath(data);
            Directory.CreateDirectory(directory);
            StorageDisk.ProtectDirectory(directory);
            Created = new DateTimeOffset(Directory.GetCreationTimeUtc(directory)).ToUnixTimeMilliseconds();
            var key = Path.Combine(directory, Authority);
            if (!File.Exists(key)) CreateAuthority(key);
            authority = ReadAuthority(key);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            initializationError = e.Message;
            Console.Error.WriteLine("pnt: Storage: " + initializationError);
        }
        if (authority is not null)
        {
            try { ownerFiles.Write("node.json", JsonSerializer.SerializeToUtf8Bytes(new { Owner = node, Platform = App.Platform }, App.Json)); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            { Console.Error.WriteLine("pnt: Storage owner files: " + error.Message); }
        }
    }

    StorageMounts? mounts;
    volatile StoragePeerStatus[] poolPeers = [];
    StorageNetwork? clusterNetwork;

    internal void Attach(StorageNetwork network) => clusterNetwork = network;

    internal bool AuditReadOnly => auditReadOnly?.Invoke() == true;

    internal bool AuditReady(CancellationToken token = default)
    {
        if (!AuditReadOnly) return false;
        try
        {
            return UseFiles(files =>
            {
                auditGate.EnterReadLock();
                try { return AuditReadOnly && files.Area("system").Id == StorageMetadata.SystemArea; }
                finally { auditGate.ExitReadLock(); }
            }, token);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException or ObjectDisposedException)
        { return false; }
    }

    internal T ChangeAuditState<T>(Func<T> change)
    {
        lock (gate)
        {
            if (stopped) throw new ObjectDisposedException(nameof(StorageControl));
            active++;
        }
        try
        {
            // Allow independent writes until switching the durable mode needs an exclusive barrier.
            auditGate.EnterWriteLock();
            try { return change(); }
            finally { auditGate.ExitWriteLock(); }
        }
        finally { Leave(); }
    }

    internal void Start(CancellationToken token)
    {
        if (defaultVolume is null || authority is null) return;
        try { UseFiles(_ => true, token); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { Console.Error.WriteLine("pnt: Storage: " + error.Message); }
    }

    internal Task RunMounts(StorageNetwork network, CancellationToken token)
    {
        if (!automaticMount || authority is null) return Task.CompletedTask;
        mounts = new(this, network, mountRoot, directory);
        return mounts.Run(token);
    }

    static void CreateAuthority(string path)
    {
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(RandomNumberGenerator.GetBytes(32));
                file.Flush(flushToDisk: true);
            }
            StorageDisk.Publish(temp, path);
            StorageDisk.SyncDirectory(Path.GetDirectoryName(path)!);
        }
        finally { File.Delete(temp); }
    }

    static byte[] ReadAuthority(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Недопустимая ссылка на ключ управления PNT Storage.");
        using var file = File.OpenRead(path);
        if (file.Length != 32) throw new IOException("Повреждён ключ управления PNT Storage.");
        var bytes = new byte[32];
        file.ReadExactly(bytes);
        return bytes;
    }

    internal static string ReadLocalAuthority(string directory)
    {
        var key = ReadAuthority(Path.Combine(directory, "storage", Authority));
        try { return Convert.ToBase64String(key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    (StorageBlockStore Blocks, StorageFileSystem Files) Enter(CancellationToken token)
    {
        lock (gate)
        {
            token.ThrowIfCancellationRequested();
            if (stopped || authority is null) throw new IOException(initializationError ?? "Служба PNT Storage недоступна.");
            var localBlocks = store ??= new StorageBlockStore(Path.Combine(directory, "metadata"), mountRoot, node, cancellation: token,
                auditGate: auditGate, auditReadOnly: auditReadOnly);
            if (defaultVolume is not null) localBlocks.EnsureDefaultVolume(defaultVolume);
            var localFiles = files ??= new StorageFileSystem(localBlocks, node, identity, () => clusterNetwork?.StorageMembers() ?? [],
                () => clusterNetwork?.StorageTapDevices() ?? [], () => ownerFiles.Read("node.json"), systemLocalFiles,
                () => clusterNetwork?.StoragePlacements() ?? [], auditGate, auditReadOnly, auditSystemWrites, () => Devices,
                (path, cancellation) => WebAssetReader?.Invoke(path, cancellation) ?? Task.FromResult<byte[]?>(null));
            active++;
            return (localBlocks, localFiles);
        }
    }

    void Leave()
    {
        lock (gate) { active--; Monitor.PulseAll(gate); }
    }

    internal T UseFiles<T>(Func<StorageFileSystem, T> action, CancellationToken token)
    {
        var core = Enter(token);
        try { return action(core.Files); }
        finally { Leave(); }
    }

    internal async Task<T> UseFilesAsync<T>(Func<StorageFileSystem, Task<T>> action, CancellationToken token)
    {
        var core = Enter(token);
        try { return await action(core.Files); }
        finally { Leave(); }
    }

    internal bool IsClusterDevice(string name) => Devices.Any(device => device.ClusterReadable &&
        device.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    internal Task<byte[]> ReadLocalDevice(string name, CancellationToken token, bool requireClusterReadable = false) => requireClusterReadable
        ? Task.FromResult(UseFiles(files => files.ReadExportableDevice(name), token))
        : ReadDeviceContent(StorageFileSystem.LocalDevicePath(name), token, includeLocal: true);

    internal Task<byte[]> ReadClusterDevice(string name, string node, CancellationToken token) =>
        ReadDeviceContent(StorageFileSystem.ClusterDevicePath(name, node), token);

    internal Task<byte[]> ReadSensorFile(string node, CancellationToken token) => ReadClusterDevice("sensors", node, token);

    internal Task<byte[]> ReadLocalSensors(CancellationToken token) => ReadLocalDevice("sensors", token);

    Task<byte[]> ReadDeviceContent(string path, CancellationToken token, bool includeLocal = false) => UseFilesAsync(async files =>
    {
        var read = await files.OpenAsync("system", path, includeLocal: includeLocal, token: token);
        return read.Content ?? throw new IOException("Содержимое устройства PNT недоступно.");
    }, token);

    internal StorageStatus VolumeStatus(CancellationToken token)
    {
        var core = Enter(token);
        try { return core.Blocks.Status(); }
        finally { Leave(); }
    }

    internal StoragePoolSpace LocalPoolSpace(CancellationToken token)
    {
        var core = Enter(token);
        try { return core.Blocks.PoolSpace(); }
        finally { Leave(); }
    }

    internal void RefreshPool(StoragePeerStatus[] peers) => poolPeers = peers;

    internal (long Total, long Free) MountedSpace(string area, CancellationToken token)
    {
        var local = LocalPoolSpace(token);
        var (id, used) = UseFiles(files => (files.Area(area).Id, files.UniqueBytes()), token);
        var poolArea = id == StorageMetadata.SystemArea ? StorageMetadata.General : id;
        var contributions = poolPeers.Where(peer => peer.Storage?.WritableAreas?.Contains(poolArea) == true)
            .Select(peer => peer.Storage!.Space).OfType<StoragePoolSpace>().Prepend(local).ToArray();
        var total = StorageBlockStore.SumCapped(contributions.Select(space => space.Capacity));
        return (total, Math.Max(0, total - used));
    }

    internal FileStream CreateMountStaging() => new(Path.Combine(directory, "mount-" + Guid.NewGuid().ToString("N") + ".part"),
        FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose | FileOptions.RandomAccess);

    internal bool IsConfigured
    {
        get { lock (gate) return !stopped && authority is not null &&
            (defaultVolume is not null || files is not null || File.Exists(Path.Combine(directory, "metadata", "storage.db"))); }
    }

    internal async Task Serve(Stream stream, Message request, CancellationToken token, StorageNetwork? network = null,
        Func<string, JsonElement?, CancellationToken, Task<bool>>? reportOwnOperation = null)
    {
        Message result;
        StorageFrames? download = null;
        AdministrativeAction? operation = null;
        JsonElement? scope = null;
        var entered = false;
        try
        {
            if (authority is null) throw new IOException(initializationError);
            if (!Authorized(request.Secret)) throw new UnauthorizedAccessException("Управление Storage требует root или администратора.");
            var args = request.StoreData?.Deserialize<string[]>(App.Json);
            if (args is not { Length: > 0 and <= 16 } || args.Any(arg => arg is null || arg.Length > 4096))
                throw new ArgumentException("Недопустимая команда Storage.");
            operation = AdministrativeOperation(args);
            if (operation is not null && AuditReadOnly) throw new StorageAuditReadOnlyException();
            var (localBlocks, localFiles) = Enter(token);
            entered = true;
            object value;
            if (args is ["read", var path, .. var options])
            {
                var read = await localFiles.OpenAsync(Area(options), path, OptionalId(options, "--version"), token: token);
                var offset = OptionNumber(options, "--offset") ?? 0;
                var length = OptionNumber(options, "--length");
                if (offset > read.Version.Size) throw new ArgumentException("Смещение превышает размер файла.");
                await Peer.Send(stream, new Message(Ready), token);
                download = new StorageFrames(stream);
                await foreach (var bytes in localFiles.ReadDistributed(read, offset, length, network, token))
                    await download.Send(bytes, token);
                value = read.Version;
            }
            else if (args is ["write", _, var writePath, .. var writeOptions])
            {
                if (AuditReadOnly) throw new StorageAuditReadOnlyException();
                await Peer.Send(stream, new Message(Ready), token);
                using var upload = new StorageFrames(stream);
                var createOnly = writeOptions.Contains("--new", StringComparer.Ordinal);
                var parameters = writeOptions.Where(option => option != "--new").ToArray();
                value = await localFiles.Write(Area(parameters), writePath, upload, OptionalId(parameters, "--base"), token, network, createOnly);
            }
            else if (args is ["node", "list"])
            {
                if (network is null) throw new IOException("Сетевой транспорт Storage недоступен.");
                value = await network.Discover(localFiles.Peers(), token);
            }
            else if (args is ["mount", "status"])
                value = mounts?.Status(token) ?? Array.Empty<StorageMountStatus>();
            else if (args is ["ls", var listPath, .. var listOptions] &&
                listOptions is ["--view", ..] or ["--area", _, "--view", ..])
                value = ListStorage(localFiles, listPath, listOptions, token);
            else if (args is ["mount", "enable", var mountedArea])
                value = await MountService().Configure(mountedArea, enabled: true, token);
            else if (args is ["unmount", var unmountedArea])
                value = await MountService().Configure(unmountedArea, enabled: false, token);
            else if (args is ["sync", "start", .. var syncOptions])
            {
                if (network is null) throw new IOException("Сетевой транспорт Storage недоступен.");
                value = await network.Sync(this, Option(syncOptions, "--node"), token);
            }
            else if (args is ["sync", "snapshot", _, .. var snapshotOptions])
            {
                if (identity is null) throw new IOException("Сертификат ядра Storage недоступен.");
                await Peer.Send(stream, new Message(Ready), token);
                download = new StorageFrames(stream);
                value = await StorageSnapshot.Export(localFiles, identity, Area(snapshotOptions), download, token);
            }
            else if (args is ["sync", "restore", _])
            {
                if (network is null) throw new IOException("Проверка участников Storage недоступна.");
                if (AuditReadOnly) throw new StorageAuditReadOnlyException();
                await Peer.Send(stream, new Message(Ready), token);
                using var upload = new StorageFrames(stream);
                value = new { Restored = await StorageSnapshot.Restore(localFiles, network, upload, directory, token) };
            }
            else if (args is ["area", "join", var remoteNode, var remoteArea])
            {
                if (network is null) throw new IOException("Сетевой транспорт Storage недоступен.");
                var advertised = await network.Probe(remoteNode, token);
                var area = advertised.Areas.SingleOrDefault(candidate => StoragePath.Key(candidate.Name) == StoragePath.Key(StoragePath.Name(remoteArea))) ??
                    throw new DirectoryNotFoundException("Указанный узел не предоставил область Storage.");
                value = localFiles.JoinArea(area, remoteNode);
            }
            else if (args is ["replicate" or "repair", .. var replicaOptions])
            {
                if (network is null) throw new IOException("Сетевой транспорт Storage недоступен.");
                var replicaPath = Option(replicaOptions, "--path");
                var area = Option(replicaOptions, "--area") ?? (replicaPath is not null ? "general" : null);
                value = await localFiles.Replicate(network, area, replicaPath, args[0] == "repair", token);
            }
            else if (args is ["volume", "mode", var offlineVolume, "offline"])
                value = await localFiles.DetachVolume(Id(offlineVolume), network, token);
            else if (network is not null && args is ["versions", "restore", var restoreVersion, var restorePath, .. var restoreOptions])
                value = await localFiles.RestoreDistributed(Area(restoreOptions), Id(restoreVersion), restorePath, network, token);
            else if (args is ["versions", "resolve", var resolvePath, .. var resolveOptions])
                value = await localFiles.ResolveDistributed(Area(resolveOptions), resolvePath, OptionalId(resolveOptions, "--use"), network, token);
            else value = Execute(localBlocks, localFiles, args, token);
            result = new Message(Result, StoreData: JsonSerializer.SerializeToElement(value, App.Json));
            if (operation is not null && reportOwnOperation is not null)
                scope = ReportScope(args, value);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            result = new Message(Result, Error: e.Message);
        }
        finally
        {
            if (entered) Leave();
        }
        if (result.Error is null && operation is { } action && reportOwnOperation is not null)
        {
            try
            {
                if (!await reportOwnOperation(ReportKind(action), scope, token))
                    result = result with { Name = ReportPending };
            }
            catch (Exception) when (!token.IsCancellationRequested)
            {
                result = result with { Name = ReportFailed };
            }
        }
        if (download is not null) await download.Finish(token);
        await Peer.Send(stream, result, token);
    }

    static string ReportKind(AdministrativeAction action) => "storage-" + JsonNamingPolicy.KebabCaseLower.ConvertName(action.ToString());

    internal static bool IsNodeReportKind(string kind) => NodeReportKinds.Contains(kind);

    static AdministrativeAction? AdministrativeOperation(string[] args) => args switch
    {
        ["volume", "balance", _] => AdministrativeAction.VolumeBalance,
        ["volume", "add", _, ..] => AdministrativeAction.VolumeAdd,
        ["volume", "limit", _, _, ..] => AdministrativeAction.VolumeLimit,
        ["volume", "mode", _, _] => AdministrativeAction.VolumeMode,
        ["volume", "remove", _, "--confirm"] => AdministrativeAction.VolumeRemove,
        ["volume", "drain", _, "--confirm"] => AdministrativeAction.VolumeDrain,
        ["reserve", _] => AdministrativeAction.Reserve,
        ["mount", "enable", _] => AdministrativeAction.Mount,
        ["unmount", _] => AdministrativeAction.Unmount,
        ["scrub"] or ["scrub", "--volume", _] => AdministrativeAction.Scrub,
        ["gc", "--temporary"] => AdministrativeAction.GcTemporary,
        ["repair", ..] => AdministrativeAction.Repair,
        ["sync", "restore", _] => AdministrativeAction.SyncRestore,
        ["area", "create", _, ..] => AdministrativeAction.AreaCreate,
        ["area", "join", _, _] => AdministrativeAction.AreaJoin,
        ["area", "remove", _, "--confirm"] => AdministrativeAction.AreaRemove,
        ["node", "admit", _, ..] => AdministrativeAction.NodeAdmit,
        ["node", "revoke", _, ..] => AdministrativeAction.NodeRevoke,
        ["policy", "priority", _, _, ..] => AdministrativeAction.PolicyPriority,
        ["policy", "set", _, _, ..] => AdministrativeAction.PolicySet,
        ["policy", "clear", _, ..] => AdministrativeAction.PolicyClear,
        _ => null
    };

    // Report configuration state without exposing result data or local paths.
    static JsonElement? ReportScope(string[] args, object value)
    {
        object? scope = value switch
        {
            StorageVolume volume => new { Volume = volume.Id, volume.Mode, volume.Limit, volume.Reserve, volume.SystemReserve },
            StorageDrain drain => new { drain.Volume, drain.Moved, drain.Remaining, Completed = drain.Remaining == 0 && drain.Error is null },
            StoragePoolSpace space => new { space.ReservePercent },
            StorageMountStatus mount => new { mount.Area, mount.Enabled, mount.Mounted },
            StorageArea area => new { Area = area.Id, area.Policy },
            _ => args switch
            {
                ["volume", "balance", var balance] => new { Mode = balance },
                ["volume", "remove", var removed, "--confirm"] => new { Volume = Id(removed) },
                ["scrub", "--volume", var volume] => new { Volume = Id(volume) },
                ["node", "admit" or "revoke", var member, .. var options] => new
                {
                    Node = member.ToLowerInvariant(),
                    Synchronization = args[1] == "admit" && options.Contains("--sync", StringComparer.Ordinal)
                },
                _ => null
            }
        };
        return scope is null ? null : JsonSerializer.SerializeToElement(scope, App.Json);
    }

    StorageFileInfo[] ListStorage(StorageFileSystem files, string path, string[] options, CancellationToken token)
    {
        var areaOption = options is ["--area", var name, ..] ? name : null;
        var flags = options[(areaOption is null ? 1 : 3)..];
        var workingDirectory = flags is ["--cwd", var cwd, ..] ? cwd : null;
        if (workingDirectory is not null) flags = flags[2..];
        var localMounts = (StorageListing.HasDrive(path) || workingDirectory is not null) ? mounts?.Status(token) ?? [] : [];
        var (area, logicalPath) = StorageListing.Resolve(path == "/" && workingDirectory is not null ? "." : path,
            areaOption, localMounts, workingDirectory);
        var entry = files.Stat(area, logicalPath);
        if (!entry.Entry.Directory && (path.EndsWith('/') || path.EndsWith('\\')))
            throw new IOException("Указанный путь ведёт к файлу.");
        if (!entry.Entry.Directory || flags.Contains("--directory", StringComparer.Ordinal)) return [entry];

        var contents = files.List(area, logicalPath);
        if (flags.Contains("--all", StringComparer.Ordinal))
        {
            var parent = logicalPath == "/" ? entry : files.Stat(area, logicalPath[..(logicalPath.LastIndexOf('/') + 1)]);
            return [entry with { Entry = entry.Entry with { Name = "." } },
                parent with { Entry = parent.Entry with { Name = ".." } }, .. contents];
        }
        return flags.Contains("--almost-all", StringComparer.Ordinal) ? contents :
            contents.Where(item => !StoragePath.IsHiddenName(item.Entry.Name)).ToArray();
    }

    bool Authorized(string? encoded)
    {
        Span<byte> buffer = stackalloc byte[32];
        return encoded is { Length: 44 } && Convert.TryFromBase64String(encoded, buffer, out var count) &&
            count == buffer.Length && CryptographicOperations.FixedTimeEquals(buffer, authority);
    }

    internal bool HasLocalAuthority(string? supplied) => Authorized(supplied);

    static object Execute(StorageBlockStore store, StorageFileSystem files, string[] args, CancellationToken token)
    {
        if (args is ["status"]) return store.Status() with { Areas = files.AreaStatus(), Conflicts = files.ReviewConflicts() };
        if (args is ["volume", "list"]) return store.Status();
        if (args is ["volume", "balance"]) return store.BalanceMode();
        if (args is ["volume", "balance", var balance]) return files.UserMutation(() => store.SetBalanceMode(balance));
        if (args is ["reserve"]) return store.PoolSpace();
        if (args is ["reserve", var percent])
        {
            if (!int.TryParse(percent, NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                throw new ArgumentException("Укажите процент от 0 до 100.");
            return files.UserMutation(() =>
            {
                store.PoolReserve(value);
                return store.PoolSpace();
            });
        }
        if (args is ["volume", "status", var which])
            return store.Status().Volumes.SingleOrDefault(item => item.Id == Id(which)) ??
                throw new ArgumentException("Область Storage не найдена.");
        if (args is ["volume", "add", var path, .. var options])
            return files.UserMutation(() => store.Add(path, OptionSize(options, "--limit") ?? long.MaxValue, OptionSize(options, "--reserve") ?? 0,
                OptionInteger(options, "--priority") ?? 0, OptionSize(options, "--system-reserve") ?? 0));
        if (args is ["volume", "limit", var quotaId, var limit, .. var quotaOptions])
            return files.UserMutation(() => store.Configure(Id(quotaId), Size(limit), OptionSize(quotaOptions, "--reserve"),
                systemReserve: OptionSize(quotaOptions, "--system-reserve")));
        if (args is ["volume", "mode", var modeId, var mode])
            return files.UserMutation(() => store.Configure(Id(modeId), mode: mode switch
            {
                "read-write" => StorageVolumeMode.ReadWrite,
                "read-only" => StorageVolumeMode.ReadOnly,
                _ => throw new ArgumentException("Укажите read-write, read-only или offline.")
            }));
        if (args is ["volume", "remove", var removeId, "--confirm"])
        {
            return files.UserMutation(() =>
            {
                store.Remove(Id(removeId));
                return "Пустая область исключена из конфигурации Storage.";
            });
        }
        if (args is ["volume", "drain", var drainId, "--confirm"]) return files.UserMutation(() => store.Drain(Id(drainId), token));
        if (args is ["scrub"]) return files.UserMutation(() => store.Scrub(cancellation: token));
        if (args is ["scrub", "--volume", var scrubId]) return files.UserMutation(() => store.Scrub(Id(scrubId), token));
        if (args is ["gc", "--temporary"]) return files.UserMutation(() => new { RemovedTemporaryFiles = store.CleanTemporary(token) });
        if (args is ["gc", .. var gc] && gc.Contains("--dry-run") && !gc.Contains("--temporary"))
            return files.GcPlan(Option(gc.Where(value => value != "--dry-run").ToArray(), "--area"));
        if (args is ["area", "list"]) return files.Areas();
        if (args is ["import-probe", var importPath, "--area", var importArea])
        {
            var areaValue = files.Area(importArea);
            if (areaValue.Id == StorageMetadata.SystemArea) throw new UnauthorizedAccessException("Импорт в system выполняет только служба PNT.");
            try { return new ImportDestination(true, files.Stat(importArea, importPath).Entry.Directory); }
            catch (FileNotFoundException) { return new ImportDestination(false, false); }
        }
        if (args is ["policy", "show", var policyArea, .. var showPolicy])
        {
            var requestedPath = Option(showPolicy, "--path") ?? "/";
            var policy = files.Policy(policyArea, requestedPath);
            return new { policy.Mode, policy.Minimum, policy.Target, policy.Root, Priority = files.Priority(policyArea, requestedPath).ToString() };
        }
        if (args is ["policy", "priority", var priorityArea, var level, .. var priorityOptions])
        {
            var priority = level.ToLowerInvariant() switch
            {
                "high" => StoragePriority.High,
                "medium" => StoragePriority.Medium,
                "low" => StoragePriority.Low,
                _ => throw new ArgumentException("Приоритет должен быть High, Medium или Low.")
            };
            var recursive = priorityOptions.Contains("--recursive", StringComparer.Ordinal);
            var requestedPath = Option(priorityOptions.Where(option => option != "--recursive").ToArray(), "--path") ?? "/";
            return new { Priority = files.SetPriority(priorityArea, requestedPath, priority, recursive).ToString() };
        }
        if (args is ["policy", "set", var setArea, var storagePolicy, .. var setPolicy])
            return files.SetPolicy(setArea, Option(setPolicy, "--path") ?? "/", StoragePolicy.For(storagePolicy,
                OptionInteger(setPolicy, "--minimum"), OptionInteger(setPolicy, "--target")));
        if (args is ["policy", "clear", var clearArea, .. var clearPolicy])
            return files.SetPolicy(clearArea, Option(clearPolicy, "--path") ?? throw new ArgumentException("Укажите --path."), null);
        if (args is ["sync", "status", .. var syncOptions])
        {
            var node = Option(syncOptions, "--node");
            return files.SyncTargets().Where(peer => node is null || node == peer.Node)
                .Select(peer => new { peer.Node, peer.Area, Streams = files.Streams(peer.Area, peer.Node) }).ToArray();
        }
        if (args is ["node", "admit" or "revoke", var member, .. var membership])
        {
            var sync = membership.Contains("--sync", StringComparer.Ordinal);
            var membershipArea = Area(membership.Where(arg => arg != "--sync").ToArray());
            files.AllowPeer(member, membershipArea, args[1] == "admit", sync);
            return files.Peers(membershipArea);
        }
        if (args is ["area", "status", var area]) return files.Area(area);
        if (args is ["area", "create", var name, .. var areaOptions])
            return files.CreateArea(name, Option(areaOptions, "--policy") ?? "balanced");
        if (args is ["area", "remove", var removed, "--confirm"])
        {
            files.RemoveArea(removed);
            return "Пустая область исключена.";
        }
        if (args is ["ls", .. var list])
        {
            var hasPath = list.Length > 0 && list[0] != "--area";
            return files.List(Area(hasPath ? list[1..] : list), hasPath ? list[0] : "/");
        }
        if (args is ["stat", var stat, .. var statOptions]) return files.Stat(Area(statOptions), stat, token: token);
        if (args is ["mkdir", var directory, .. var directoryOptions]) return files.Mkdir(Area(directoryOptions), directory);
        if (args is ["move", var source, var dest, .. var moveOptions]) return files.Move(Area(moveOptions), source, dest);
        if (args is ["copy", var copySource, var copyDest, .. var copyOptions])
            return files.Copy(Area(copyOptions), copySource, copyDest, OptionalId(copyOptions, "--version"), token);
        if (args is ["remove", var entry, .. var removeOptions])
        {
            var recursive = removeOptions.Contains("--recursive", StringComparer.Ordinal);
            if (recursive && !removeOptions.Contains("--confirm", StringComparer.Ordinal))
                throw new ArgumentException("Для рекурсивного удаления требуется --confirm.");
            files.Remove(Area(removeOptions), entry, recursive);
            return "Объект перемещён в корзину.";
        }
        if (args is ["trash", "list", .. var trashOptions])
            return files.ListTrash(Area(trashOptions)).Select(item => new TrashListRow(
                item.Id, item.Path, item.Directory, item.DeletedAt, item.Size, item.Node)).ToArray();
        if (args is ["trash", "restore", var trashRestore, .. var trashRestoreOptions])
            return files.RestoreTrash(Area(trashRestoreOptions), TrashId(trashRestore), Option(trashRestoreOptions, "--to"));
        if (args is ["trash", "purge", var trashPurge, .. var trashPurgeOptions] && TrashConfirmed(trashPurgeOptions))
        {
            var id = TrashId(trashPurge);
            files.PurgeTrash(Area(trashPurgeOptions), id);
            return new { Purged = id };
        }
        if (args is ["trash", "empty", .. var trashEmptyOptions] && TrashConfirmed(trashEmptyOptions))
            return new { Removed = files.EmptyTrash(Area(trashEmptyOptions)) };
        if (args is ["versions", "list", var history, .. var historyOptions])
            return files.Versions(Area(historyOptions), history, historyOptions.Contains("--deleted", StringComparer.Ordinal));
        if (args is ["versions", "restore", var restoreId, var restorePath, .. var restoreOptions])
            return files.Restore(Area(restoreOptions), Id(restoreId), restorePath, token);
        throw new ArgumentException("Неизвестная или неподтверждённая команда Storage.");
    }

    static string Area(string[] args) => Option(args, "--area") ?? "general";
    static Guid? OptionalId(string[] args, string name) => Option(args, name) is { } value ? Id(value) : null;

    static long? OptionNumber(string[] args, string name) => Option(args, name) is not { } value ? null :
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number :
        throw new ArgumentException("Диапазон указывается целым числом байт.");

    static Guid Id(string value) => Guid.TryParse(value, out var id) && id != Guid.Empty
        ? id : throw new ArgumentException("Укажите корректный идентификатор области Storage.");

    sealed record TrashListRow(Guid Id, string Path, bool Directory, long DeletedAt, long Size, string Node);

    static Guid TrashId(string value) => Guid.TryParse(value, out var id) && id != Guid.Empty
        ? id : throw new ArgumentException("Укажите корректный ID объекта в корзине.");

    static bool TrashConfirmed(string[] options) => options is ["--confirm"] or ["--area", _, "--confirm"];

    static string? Option(string[] options, string name)
    {
        for (var i = 0; i < options.Length - 1; i += 2)
            if (options[i] == name) return options[i + 1];
        return null;
    }

    static long? OptionSize(string[] options, string name) => Option(options, name) is { } value ? Size(value) : null;

    static int? OptionInteger(string[] options, string name) => Option(options, name) is not { } value ? null :
        int.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var result) ? result :
        throw new ArgumentException("Приоритет должен быть целым числом.");

    static long Size(string value)
    {
        long unit = 1;
        var suffix = value.Length >= 3 ? value[^3..].ToLowerInvariant() : "";
        if (suffix is "kib" or "mib" or "gib")
        {
            value = value[..^3];
            unit = suffix switch { "kib" => 1024L, "mib" => 1024L * 1024, _ => 1024L * 1024 * 1024 };
        }
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var result) || result > long.MaxValue / unit)
            throw new ArgumentException("Укажите неотрицательный размер в байтах, KiB, MiB или GiB.");
        return result * unit;
    }

    internal static async Task<int> Command(string data, X509Certificate2 cert, string[] args,
        int port = 442, CancellationToken cancellation = default)
    {
        LocalAccess.DemandAdministrator();
        if (args is ["volume" or "area", "remove" or "drain", var id] && !Console.IsInputRedirected)
        {
            var operation = args[1] == "drain" ? "Перенести блоки с тома" : "Исключить пустую область";
            Console.Error.Write($"{operation} {id}? [y/N] ");
            if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase)) return 1;
            args = [.. args, "--confirm"];
        }
        if (args is ["volume" or "area", "remove" or "drain", _])
            throw new ArgumentException("Для операции требуется --confirm или интерактивное подтверждение.");
        if ((args is ["trash", "purge", _, .. var purgeOptions] && !TrashConfirmed(purgeOptions)) ||
            (args is ["trash", "empty", .. var emptyOptions] && !TrashConfirmed(emptyOptions)))
        {
            if (Console.IsInputRedirected)
                throw new ArgumentException("Для операции требуется --confirm или интерактивное подтверждение.");
            var operation = args[1] == "purge" ? $"Безвозвратно удалить объект {TrashId(args[2])} из корзины" :
                $"Безвозвратно очистить корзину области {Area(args[2..])}";
            Console.Error.Write($"{operation}? [y/N] ");
            if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase)) return 1;
            args = [.. args, "--confirm"];
        }
        if (args is ["volume", "add", var path, .. _]) args[2] = Path.GetFullPath(path);
        var authorityPath = Path.Combine(data, "storage", Authority);
        if (!File.Exists(authorityPath))
            throw new IOException("Ключ управления Storage недоступен. Проверьте запуск обновлённой службы PNT и права администратора.");
        var secret = ReadLocalAuthority(data);
        if (args is ["import", var importSource, var importDestination, .. var importOptions])
            return await Import(cert, port, secret, importSource, importDestination, importOptions, cancellation);
        var input = args switch { ["write", ..] => 1, ["sync", "restore", _] => 2, _ => 0 };
        using var source = input != 0
            ? new FileStream(args[input], FileMode.Open, FileAccess.Read, FileShare.Read, 65536, useAsync: true) : null;
        if (source is not null) args[input] = "-";
        string? snapshot = null;
        if (args is ["sync", "snapshot", var snapshotPath, .. _])
        {
            snapshot = snapshotPath;
            args[2] = "-";
        }
        var requestArgs = args;
        string[]? listingOutput = null;
        if (args is ["ls", var listPath, .. var listOptions])
        {
            var area = listOptions is ["--area", var name, ..] ? name : null;
            listingOutput = area is null ? listOptions : listOptions[2..];
            var selection = listingOutput is ["--color", _, .. var flags] ? flags : listingOutput;
            string[] areaOption = area is null ? [] : ["--area", area];
            string[] cwdOption = area is null && StorageListing.IsRelative(listPath) ? ["--cwd", Directory.GetCurrentDirectory()] : [];
            if (OperatingSystem.IsWindows() && StorageListing.HasDrive(listPath) && listPath.Length > 2 && listPath[2] is not ('/' or '\\'))
                listPath = Path.GetFullPath(listPath);
            requestArgs = ["ls", listPath == "." ? "/" : listPath, .. areaOption, "--view", .. cwdOption, .. selection.Where(option =>
                option is "--directory" or "--all" or "--almost-all")];
        }
        using var peer = await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(cert), cert, cancellation, port);
        await Peer.Send(peer.Stream, new Message(Request, Secret: secret,
            StoreData: JsonSerializer.SerializeToElement(requestArgs, App.Json)), cancellation);
        var response = await Peer.Read(peer.Stream, cancellation);
        if (response?.Type == Ready && source is not null)
            response = await Upload(peer.Stream, source, cancellation);
        if (response?.Type == Ready && args is ["read", _, .. var readOptions])
        {
            await Download(peer.Stream, Option(readOptions, "--output"), cancellation);
            return 0;
        }
        if (response?.Type == Ready && snapshot is not null)
        {
            await Download(peer.Stream, snapshot, cancellation);
            return 0;
        }
        CheckResult(response);
        if (response!.Name == ReportPending)
            Console.Error.WriteLine("Настройка Storage применена локально. Отчёт координатору ожидает отправки.");
        else if (response.Name == ReportFailed)
            Console.Error.WriteLine("Настройка Storage применена локально. Сохранить отчёт координатору не удалось.");
        var payload = response.StoreData ?? throw new IOException("Ядро PNT не вернуло данные Storage.");
        if (args is ["status"] or ["volume", "list"])
        {
            var status = payload.Deserialize<StorageStatus>(App.Json)!;
            CliOutput.Table(["ID", "Каталог", "Состояние", "Занято", "Резерв", "Резерв system", "Доступно для записи", "Осталось блоков", "Причина"],
                status.Volumes.Select(volume => new CliCell[] { volume.Id.ToString("N"), volume.Path + (volume.Default ? " [по умолчанию]" : ""),
                    VolumeState(volume.State), volume.Used.ToString(), volume.Reserve.ToString(), volume.SystemReserve.ToString(),
                    volume.Writable.ToString(), volume.Remaining?.ToString() ?? "", volume.Error ?? VolumeReason(volume.StateReason) }));
            Console.WriteLine($"Физические тома: доступно {status.Free} / {status.Capacity} байт. Резерв метаданных: {status.MetadataReserve} байт.");
            if (status.FreeAfterReserve is { } available)
                Console.WriteLine($"На узле после резерва: {available} байт." +
                    (status.PressureDisabled ? " Запись новых обычных блоков приостановлена." : ""));
            if (status.DefaultVolumeError is { } defaultError)
                Console.Error.WriteLine("pnt: том Storage по умолчанию: " + defaultError);
            if (args is ["status"] && status.Areas is { Length: > 0 } areas)
            {
                Console.WriteLine();
                CliOutput.Table(["Область", "Уникальные блоки", "Сэкономлено, байт", "Сэкономлено, %", "Блоки ниже цели"],
                    areas.Select(area =>
                    {
                        var saved = area.LogicalBytes - area.UniqueBytes;
                        var percent = area.LogicalBytes == 0 ? 0m : 100m * saved / area.LogicalBytes;
                        var displayPercent = percent is > 0 and < 0.01m ? "< 0,01" : percent > 99.99m ? "> 99,99" :
                            percent.ToString("0.##", CultureInfo.GetCultureInfo("ru-RU"));
                        return new CliCell[] { area.Name, area.Blocks.ToString(), saved.ToString(), displayPercent,
                            area.UnderReplicatedBlocks.ToString() };
                    }));
            }
            if (args is ["status"] && status.Conflicts is { Files.Length: > 0 } conflicts)
            {
                Console.WriteLine();
                CliOutput.Table(["Область", "Файл", "ID файла", "Конфликт", "Версии"], conflicts.Files.Select(file =>
                {
                    var reason = file.Kind == "deleted-and-edited" ? "Удаление и изменение" :
                        file.SameContent ? "Одинаковое содержимое" : "Различающиеся версии";
                    var versions = string.Join(", ", file.Versions);
                    if (file.HeadCount > file.Versions.Length) versions += $" и ещё {file.HeadCount - file.Versions.Length}";
                    return new CliCell[] { file.Area, file.Name, file.File.ToString("D"), reason, versions };
                }));
                if (conflicts.More) Console.WriteLine("Показаны первые 128 конфликтов PNT Storage.");
            }
        }
        else if (args is ["volume", "balance", ..])
            Console.WriteLine($"Режим балансировки локальных томов: {payload.GetString()}.");
        else if (args is ["mount" or "unmount", ..])
        {
            var readableJson = new JsonSerializerOptions(App.Json)
                { WriteIndented = true, Encoder = JavaScriptEncoder.Create(UnicodeRanges.All) };
            Console.WriteLine(JsonSerializer.Serialize(payload, readableJson));
            if (args is ["mount", "enable", _] && payload.Deserialize<StorageMountStatus>(App.Json)?.Mounted != true) return 1;
        }
        else if (listingOutput is not null)
            StorageListing.Print(payload.Deserialize<StorageFileInfo[]>(App.Json)!, listingOutput);
        else if (args is ["trash", "list", ..])
        {
            if (args is ["trash", "list", "--json"] or ["trash", "list", "--area", _, "--json"])
                Console.WriteLine(JsonSerializer.Serialize(payload, new JsonSerializerOptions(App.Json)
                    { WriteIndented = true, Encoder = JavaScriptEncoder.Create(UnicodeRanges.All) }));
            else
            {
                var items = payload.Deserialize<TrashListRow[]>(App.Json)!;
                if (items.Length == 0) Console.WriteLine("Корзина пуста.");
                else CliOutput.Table(["ID", "Путь", "Тип", "Размер, байт", "Удалено, UTC", "Узел"],
                    items.Select(item => new CliCell[] { item.Id.ToString(), item.Path, item.Directory ? "Каталог" : "Файл",
                        item.Size.ToString(CultureInfo.InvariantCulture),
                        DateTimeOffset.FromUnixTimeMilliseconds(item.DeletedAt).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                        item.Node }));
            }
        }
        else if (args is ["sync", "status", ..] && !args.Contains("--json", StringComparer.Ordinal))
            StorageSyncOutput.Print(payload);
        else Console.WriteLine(JsonSerializer.Serialize(payload, new JsonSerializerOptions(App.Json) { WriteIndented = true }));
        return 0;
    }

    static string VolumeState(StorageVolumeMode mode) => mode switch
    {
        StorageVolumeMode.ReadWrite => "Чтение и запись",
        StorageVolumeMode.Draining => "Без новых блоков",
        StorageVolumeMode.ReadOnly => "Только чтение",
        StorageVolumeMode.Offline => "Отключён",
        _ => "Нет доступа"
    };

    static string VolumeReason(string? reason) => reason switch
    {
        "manual" => "Отключение вручную",
        "node-space" => "Мало места на узле",
        "disk-space" => "Мало места на файловой системе",
        _ => ""
    };

    StorageMounts MountService() => mounts ?? throw new IOException("Служба монтирования PNT Storage недоступна.");

    static void CheckResult(Message? response)
    {
        if (response?.Type != Result) throw new IOException(response?.Error ?? "Ядро PNT не поддерживает локальное хранилище.");
        if (response.Error is { } error) throw new IOException(error);
    }

    static async Task<Message?> Upload(Stream connection, Stream source, CancellationToken token)
    {
        var frames = new StorageFrames(connection);
        var buffer = new byte[1024 * 1024];
        try
        {
            int count;
            while ((count = await source.ReadAsync(buffer, token)) != 0)
                await frames.Send(buffer.AsMemory(0, count), token);
            await frames.Finish(token);
        }
        catch (IOException transfer)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            var response = await Peer.Read(connection, deadline.Token);
            if (response?.Error is { } error) throw new IOException(error, transfer);
            throw;
        }
        return await Peer.Read(connection, token);
    }

    static async Task Download(Stream connection, string? path, CancellationToken token)
    {
        var frames = new StorageFrames(connection);
        if (path is null)
        {
            await frames.CopyToAsync(Console.OpenStandardOutput(), token);
            CheckResult(await Peer.Read(connection, token));
            return;
        }
        var destination = Path.GetFullPath(path);
        var temporary = destination + ".pnt-read-" + Guid.NewGuid().ToString("N");
        try
        {
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, useAsync: true))
                await frames.CopyToAsync(output, token);
            CheckResult(await Peer.Read(connection, token));
            File.Move(temporary, destination, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (stopped) return;
            stopped = true;
            while (active > 0) Monitor.Wait(gate);
            store?.Dispose();
            auditGate.Dispose();
            if (authority is not null) CryptographicOperations.ZeroMemory(authority);
        }
    }
}
