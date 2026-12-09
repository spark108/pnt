using System.Runtime.CompilerServices;
using System.Text.Json;

namespace Pnt;

internal record StorageVolumeStatus(Guid Id, string Node, string Path, string Disk, StorageVolumeMode Mode,
    StorageVolumeMode State, long Limit, long Reserve, int Priority, long Used, long Reserved,
    long Total, long Free, long Writable, string? Error, long SystemReserve);
internal record StorageStatus(StorageVolumeStatus[] Volumes, long Capacity, long Free, long MetadataReserve,
    string? DefaultVolumeError = null, StorageAreaStatus[]? Areas = null);
internal record StorageReceipt(StorageBlockId Block, Guid Volume, int Size, bool Reused);
internal record StorageScrub(Guid Volume, int Verified, int Recovered, int Missing, int Damaged, long Quarantined);
internal record StorageDrain(Guid Volume, int Moved, int Remaining, string? Error);
internal record StorageVolumeMarker(Guid Id, string Node, string Disk);
internal record StoragePoolSpace(long Capacity, long Reserve, long Free, int ReservePercent);
internal sealed class StorageCapacityException(string message) : IOException(message);

internal sealed class StorageBlockStore : IDisposable
{
    internal const long DefaultMetadataReserve = 64L * 1024 * 1024;
    internal const string SameVolume = "same-volume";
    const string MostFree = "most-free", Priority = "priority";
    const string MarkerName = "volume.json";
    readonly string metadata;
    readonly string mountRoot;
    readonly string node;
    readonly long metadataReserve;
    readonly StorageIndex index;
    readonly ReaderWriterLockSlim layout = new();
    readonly object accounting = new();
    readonly object[] blocks = Enumerable.Range(0, 64).Select(_ => new object()).ToArray();
    readonly Dictionary<Guid, Volume> volumes = [];
    readonly SemaphoreSlim detaching = new(1);
    long retryAt;
    long defaultRetryAt;
    volatile bool defaultVolumeInitialized;
    volatile string balanceMode;
    string? defaultVolumeError;

    // A volume can be unavailable while its saved index and its quota remain known.
    internal sealed class Volume(StorageVolume config)
    {
        internal StorageVolume Config = config;
        internal long Used, Reserved, Quarantined;
        internal bool Detaching;
        internal volatile string? Error;
    }

    // Keeps an optional reservation for one writer until it finishes or falls back.
    internal sealed class FilePlacement(StorageBlockStore owner, string mode, long? length) : IDisposable
    {
        internal readonly string Mode = mode;
        internal long? Remaining = length;
        internal Volume? Preferred;
        internal long Reserved;
        internal bool SelectVolume = mode == SameVolume;

        internal void Advance(int bytes)
        {
            if (Remaining is { } remaining) Remaining = Math.Max(0, remaining - bytes);
        }

        internal void Release()
        {
            if (Preferred is { } volume) volume.Reserved -= Reserved;
            Preferred = null;
            Reserved = 0;
        }

        public void Dispose()
        {
            lock (owner.accounting) Release();
        }
    }

    internal StorageBlockStore(string metadata, string mountRoot, string node,
        long metadataReserve = DefaultMetadataReserve, CancellationToken cancellation = default)
    {
        if (metadataReserve < 0) throw new ArgumentOutOfRangeException(nameof(metadataReserve));
        this.metadata = Path.GetFullPath(metadata);
        this.mountRoot = Path.GetFullPath(mountRoot);
        this.node = node;
        this.metadataReserve = metadataReserve;
        var parent = Path.GetDirectoryName(this.metadata)!;
        StorageDisk.CheckPath(parent);
        Directory.CreateDirectory(this.metadata);
        StorageDisk.ProtectDirectory(this.metadata);
        var database = Path.Combine(this.metadata, "storage.db");
        foreach (var path in new[] { database, database + "-wal", database + "-shm", database + "-journal" })
            if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Обнаружена ссылка на файл базы Storage.");
        index = new StorageIndex(database);
        try
        {
            balanceMode = index.BalanceMode();
            defaultVolumeInitialized = index.DefaultVolumeInitialized();
            foreach (var config in index.Volumes())
            {
                var volume = new Volume(config) { Used = index.Allocated(config.Id) };
                volumes.Add(config.Id, volume);
                if (config.Mode != StorageVolumeMode.Offline)
                    TryRecover(volume, verify: false, cancellation);
            }
        }
        catch { index.Dispose(); throw; }
    }

    internal StorageVolume Add(string path, long limit, long reserve, int priority, long systemReserve = 0)
    {
        ValidateCapacity(limit, reserve);
        ValidateSystemReserve(limit, systemReserve);
        if (!Path.IsPathFullyQualified(path)) throw new ArgumentException("Укажите абсолютный путь к каталогу.");
        path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        layout.EnterWriteLock();
        try { return AddVolume(path, limit, reserve, priority, systemReserve); }
        finally { layout.ExitWriteLock(); }
    }

    internal void EnsureDefaultVolume(string path)
    {
        if (defaultVolumeInitialized || Environment.TickCount64 < Volatile.Read(ref defaultRetryAt)) return;
        layout.EnterWriteLock();
        try
        {
            if (defaultVolumeInitialized || Environment.TickCount64 < defaultRetryAt) return;
            // Persist the first registration so removing an empty volume also survives a restart.
            if (!index.DefaultVolumeInitialized())
                AddVolume(path, long.MaxValue, 0, int.MinValue, 0, initializeDefault: true);
            defaultVolumeError = null;
            defaultVolumeInitialized = true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
            JsonException or Microsoft.Data.Sqlite.SqliteException)
        {
            if (defaultVolumeError != error.Message)
                Console.Error.WriteLine($"pnt: Storage: {path}: {error.Message}");
            defaultVolumeError = error.Message;
            Volatile.Write(ref defaultRetryAt, Environment.TickCount64 + 30_000);
        }
        finally { layout.ExitWriteLock(); }
    }

    StorageVolume AddVolume(string path, long limit, long reserve, int priority, long systemReserve, bool initializeDefault = false)
    {
        var existing = volumes.Values.FirstOrDefault(volume => SamePath(volume.Config.Path, path));
        if (existing is not null)
        {
            if (initializeDefault) index.RememberDefaultVolume();
            return existing.Config;
        }
        if (PathsOverlap(path, metadata) || PathsOverlap(path, mountRoot) ||
            volumes.Values.Any(volume => PathsOverlap(volume.Config.Path, path)))
            throw new ArgumentException("Каталог пересекается с другой областью, метаданными или точкой монтирования.");
        if (initializeDefault)
        {
            StorageDisk.CheckPath(Path.GetDirectoryName(path)!);
            Directory.CreateDirectory(path);
        }
        using var disk = StorageDisk.Open(path);
        if (!disk.SupportsBlocks) throw new IOException("Файловая система тома не поддерживает устойчивую запись PNT Storage.");
        if (OverlapsOnDisk(disk, metadata) || OverlapsOnDisk(disk, mountRoot) ||
            volumes.Values.Any(volume => disk.Identity == volume.Config.Disk && PathsOverlap(disk.Location, volume.Config.Location)))
            throw new ArgumentException("Каталог пересекается с другой областью или защищённым путём через точку монтирования.");
        var markerPath = Path.Combine(disk.Root, MarkerName);
        if (!File.Exists(markerPath) && Directory.EnumerateFileSystemEntries(disk.Root).Any())
            throw new IOException("Для новой области нужен пустой выделенный каталог.");
        StorageDisk.ProtectDirectory(path);
        var marker = File.Exists(markerPath) ? ReadMarker(markerPath) : CreateMarker(disk);
        if (marker.Node != node || marker.Disk != disk.Identity || volumes.ContainsKey(marker.Id))
            throw new IOException("Область принадлежит другому узлу, находится на другом диске или уже зарегистрирована.");
        var config = new StorageVolume(marker.Id, path, marker.Disk, disk.Location, limit, reserve, priority,
            StorageVolumeMode.ReadWrite, systemReserve);
        var registered = new Volume(config);
        index.Save(config, initializeDefault);
        volumes.Add(config.Id, registered);
        TryRecover(registered, verify: false);
        return config;
    }

    internal StorageVolume Configure(Guid id, long? limit = null, long? reserve = null, StorageVolumeMode? mode = null,
        long? systemReserve = null)
    {
        if (mode == StorageVolumeMode.Offline)
            throw new ArgumentException("Для отключения тома требуется проверка переноса блоков.");
        layout.EnterWriteLock();
        try
        {
            var volume = Find(id);
            if (volume.Detaching) throw new IOException("Выполняется отключение тома Storage.");
            var current = volume.Config;
            var next = current with
            {
                Limit = limit ?? current.Limit, Reserve = reserve ?? current.Reserve,
                Mode = mode ?? current.Mode, SystemReserve = systemReserve ?? current.SystemReserve
            };
            ValidateCapacity(next.Limit, next.Reserve);
            ValidateSystemReserve(next.Limit, next.SystemReserve);
            if (next.Mode == StorageVolumeMode.Error) throw new ArgumentException("Режим Error устанавливается ядром.");
            index.Save(next);
            volume.Config = next;
            if (current.Mode == StorageVolumeMode.Offline && next.Mode != StorageVolumeMode.Offline)
                TryRecover(volume, verify: false);
            return next;
        }
        finally { layout.ExitWriteLock(); }
    }

    internal void Remove(Guid id)
    {
        layout.EnterWriteLock();
        try
        {
            var volume = Find(id);
            if (volume.Detaching) throw new IOException("Выполняется отключение тома Storage.");
            using var disk = Open(volume, ignoreOffline: true);
            // Unregister only an empty volume. Inspect the filesystem as well as the index.
            if (index.Blocks(id).Count != 0 || new[] { "blocks", "quarantine", "staging" }.Any(name =>
                Files(Subdirectory(disk.Root, name), 4).Any()))
                throw new IOException("В области сохранены блоки или временные данные. Сначала освободите область.");
            index.RemoveVolume(id);
            volumes.Remove(id);
            // Preserve the marker so a retry can re-register the same empty area.
        }
        finally { layout.ExitWriteLock(); }
    }

    internal StorageStatus Status()
    {
        RetryRecovery();
        layout.EnterReadLock();
        try
        {
            using var metadataDisk = StorageDisk.Open(metadata);
            lock (accounting)
            {
                var reports = volumes.Values.OrderBy(volume => volume.Config.Path, StringComparer.Ordinal)
                    .Select(volume => Report(volume, metadataDisk.Identity)).ToArray();
                var disks = reports.Where(report => report.State != StorageVolumeMode.Offline && report.Total > 0)
                    .GroupBy(report => report.Disk).Select(group => group.First()).ToArray();
                return new(reports, disks.Sum(disk => disk.Total), disks.Sum(disk => disk.Free), metadataReserve, defaultVolumeError);
            }
        }
        finally { layout.ExitReadLock(); }
    }

    internal int PoolReserve(int? percent = null)
    {
        if (percent is < 0 or > 100) throw new ArgumentOutOfRangeException(nameof(percent), "Укажите процент от 0 до 100.");
        return Metadata(index => index.PoolReserve(percent));
    }

    internal string BalanceMode() => balanceMode;

    internal string SetBalanceMode(string mode)
    {
        if (mode is not (SameVolume or MostFree or Priority))
            throw new ArgumentException("Укажите same-volume, most-free или priority.", nameof(mode));
        return Metadata(state => balanceMode = state.BalanceMode(mode));
    }

    internal FilePlacement BeginFile(Stream input, long? size = null)
    {
        var mode = balanceMode;
        return new(this, mode, mode == SameVolume ? size ?? Remaining(input) : null);
    }

    static long? Remaining(Stream input)
    {
        try { return Math.Max(0, input.Length - input.Position); }
        catch (Exception error) when (error is NotSupportedException or IOException) { return null; }
    }

    internal StoragePoolSpace PoolSpace()
    {
        layout.EnterReadLock();
        try
        {
            using var metadataDisk = StorageDisk.Open(metadata);
            lock (accounting)
            {
                var percent = index.PoolReserve();
                var reports = volumes.Values.Select(volume => Report(volume, metadataDisk.Identity)).ToArray();
                long capacity = 0, reserve = 0, free = 0;
                foreach (var group in reports.Where(report => report.State is StorageVolumeMode.ReadWrite or StorageVolumeMode.ReadOnly)
                    .GroupBy(report => report.Disk))
                {
                    var disk = group.Select(report => volumes[report.Id]).ToArray();
                    var writable = group.Where(report => report.State == StorageVolumeMode.ReadWrite).ToArray();
                    var raw = writable.Length == 0 ? group.Sum(report => report.Used) : Budget(disk, writable[0].Free);
                    var withheld = PercentOf(raw, percent);
                    var cache = writable.Sum(report => index.CachedBytes(report.Id));
                    var available = writable.Length == 0 ? 0 : Math.Min(SumCapped(writable.Select(report => report.Writable)),
                        writable[0].Free);
                    capacity += raw - withheld;
                    reserve += withheld;
                    free += Math.Min(raw - withheld, SumCapped([available, cache]));
                }
                return new(capacity, reserve, free, percent);
            }
        }
        finally { layout.ExitReadLock(); }
    }

    static long Budget(Volume[] disk, long free) => Math.Min(SumCapped([free, .. disk.Select(volume => volume.Used)]),
        SumCapped(disk.Select(volume => volume.Config.Mode == StorageVolumeMode.ReadWrite
            ? Math.Max(volume.Config.Limit, volume.Used) : volume.Used)));

    internal static long PercentOf(long bytes, int percent) => bytes / 100 * percent + bytes % 100 * percent / 100;

    internal static long SumCapped(IEnumerable<long> values) => values.Aggregate(0L, (sum, value) => sum + Math.Min(value, long.MaxValue - sum));

    StorageVolumeStatus Report(Volume volume, string metadataDisk)
    {
        var config = volume.Config;
        var total = 0L;
        var free = 0L;
        var writable = 0L;
        var state = config.Mode;
        var error = volume.Error;
        if (config.Mode != StorageVolumeMode.Offline)
        {
            try
            {
                using var disk = Open(volume);
                (total, free, _) = disk.Space();
                if (error is not null) state = StorageVolumeMode.Error;
                if (state == StorageVolumeMode.ReadWrite) writable = Writable(volume, free, metadataDisk);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
            {
                state = StorageVolumeMode.Offline;
                error = e.Message;
            }
        }
        return new(config.Id, node, config.Path, config.Disk, config.Mode, state, config.Limit, config.Reserve,
            config.Priority, volume.Used + volume.Quarantined, volume.Reserved, total, free, writable, error, config.SystemReserve);
    }

    internal StorageReceipt Put(Guid domain, ReadOnlySpan<byte> bytes, CancellationToken cancellation = default, bool stableOnly = false,
        (string Source, Guid Version)? cache = null, FilePlacement? placement = null)
    {
        var id = StorageBlockFile.Identify(domain, bytes);
        RetryRecovery(cancellation);
        layout.EnterReadLock();
        try
        {
            lock (Stripe(id)) return PutLocked(id, bytes, cancellation, stableOnly: stableOnly, cache: cache, placement: placement);
        }
        finally { layout.ExitReadLock(); }
    }

    StorageReceipt PutLocked(StorageBlockId id, ReadOnlySpan<byte> bytes, CancellationToken cancellation, Guid? excluded = null,
        bool stableOnly = false, (string Source, Guid Version)? cache = null, FilePlacement? placement = null)
    {
        cancellation.ThrowIfCancellationRequested();
        if (TryRead(id, out _, out var location, cancellation, excluded, stableOnly))
        {
            if (cache is null) lock (accounting) index.Promote(location!);
            return new(id, location!.Volume, location.Length, true);
        }
        using var metadataDisk = StorageDisk.Open(metadata);
        if (metadataDisk.Space().Free <= metadataReserve)
            throw new IOException("Достигнут резерв свободного места для метаданных Storage.");
        string? lastError = null;
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            BlockCandidate? candidate;
            lock (accounting)
                candidate = SelectBlockVolume(id.Domain, bytes.Length, metadataDisk.Identity, excluded, cache is not null, placement, ref lastError);
            if (candidate is null) break;
            using var disk = candidate.Disk;
            var volume = candidate.Volume;
            try
            {
                Save(disk, volume, id, bytes, candidate.Allocated, cancellation, cache);
                return new(id, volume.Config.Id, bytes.Length, false);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                volume.Error = e.Message;
                lastError = e.Message;
            }
            catch (Microsoft.Data.Sqlite.SqliteException e)
            {
                volume.Error = e.Message;
                throw;
            }
            finally { lock (accounting) volume.Reserved -= candidate.Allocated; }
        }
        throw new StorageCapacityException(lastError ?? "На доступных областях Storage недостаточно места с учётом квот и резервов.");
    }

    sealed record BlockCandidate(Volume Volume, StorageDisk Disk, long Free, long Allocated, long FileReservation, bool Pin);

    // Call under accounting so ranking and acquiring space use the same snapshot.
    BlockCandidate? SelectBlockVolume(Guid domain, int length, string metadataDisk, Guid? excluded, bool cache,
        FilePlacement? placement, ref string? lastError)
    {
        bool Eligible(Volume volume) => volume.Config.Id != excluded && volume.Config.Mode == StorageVolumeMode.ReadWrite && volume.Error is null;
        if (placement?.Preferred is { } preferred)
        {
            if (volumes.GetValueOrDefault(preferred.Config.Id) == preferred && Eligible(preferred) &&
                CheckBlockVolume(preferred, domain, length, metadataDisk, cache, placement.Reserved, null, false, ref lastError) is { } onPreferred)
            {
                var credit = Math.Min(placement.Reserved, onPreferred.Allocated);
                placement.Reserved -= credit;
                preferred.Reserved += onPreferred.Allocated - credit;
                return onPreferred;
            }
            placement.Release();
        }

        var byPriority = (placement?.Mode ?? balanceMode) == Priority;
        var eligible = volumes.Values.Where(Eligible);
        if (byPriority) eligible = eligible.OrderByDescending(volume => volume.Config.Priority).ThenBy(volume => volume.Config.Id);
        var pin = placement?.SelectVolume == true;
        BlockCandidate? best = null;
        try
        {
            foreach (var volume in eligible)
            {
                var candidate = CheckBlockVolume(volume, domain, length, metadataDisk, cache, 0, placement?.Remaining, pin, ref lastError);
                if (candidate is null) continue;
                if (best is not null && Compare(candidate, best) <= 0) { candidate.Disk.Dispose(); continue; }
                best?.Disk.Dispose();
                best = candidate;
                if (byPriority) break;
            }
            if (best is null) return null;
            if (placement is not null)
            {
                placement.SelectVolume = false;
                if (best.Pin)
                {
                    placement.Preferred = best.Volume;
                    placement.Reserved = Math.Max(0, best.FileReservation - best.Allocated);
                }
            }
            best.Volume.Reserved += Math.Max(best.Allocated, best.FileReservation);
            return best;
        }
        catch { best?.Disk.Dispose(); throw; }
    }

    BlockCandidate? CheckBlockVolume(Volume volume, Guid domain, int length, string metadataDisk, bool cache, long credit,
        long? remaining, bool pin, ref string? lastError)
    {
        var disk = TryOpen(volume);
        if (disk is null) return null;
        try
        {
            var space = disk.Space();
            var allocated = Allocate(StorageBlockFile.HeaderSize + length, space.AllocationUnit);
            var free = Writable(volume, space.Free, metadataDisk, domain == StorageMetadata.SystemArea, cache, credit);
            if (allocated > free) return null;
            var file = pin && remaining is { } size ? EstimateFile(Math.Max(length, size), space.AllocationUnit) : 0;
            var candidate = new BlockCandidate(volume, disk, free, allocated, file <= free ? file : 0, pin && file <= free);
            disk = null;
            return candidate;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            volume.Error = lastError = error.Message;
            return null;
        }
        catch (Microsoft.Data.Sqlite.SqliteException error)
        {
            volume.Error = error.Message;
            throw;
        }
        finally { disk?.Dispose(); }
    }

    static int Compare(BlockCandidate left, BlockCandidate right)
    {
        var result = left.Pin.CompareTo(right.Pin);
        if (result == 0) result = left.Free.CompareTo(right.Free);
        if (result == 0) result = left.Volume.Config.Priority.CompareTo(right.Volume.Config.Priority);
        return result != 0 ? result : right.Volume.Config.Id.CompareTo(left.Volume.Config.Id);
    }

    static long EstimateFile(long size, int unit)
    {
        // Every non-final FastCDC chunk is at least Minimum bytes. Include the
        // block header and up to one filesystem allocation unit of padding.
        var blocks = size / StorageChunker.Minimum + (size % StorageChunker.Minimum == 0 ? 0 : 1);
        var overhead = (long)StorageBlockFile.HeaderSize + unit - 1;
        return blocks > (long.MaxValue - size) / overhead ? long.MaxValue : (size + blocks * overhead) / unit * unit;
    }

    internal async IAsyncEnumerable<StorageReceipt> PutStream(Guid domain, Stream input,
        [EnumeratorCancellation] CancellationToken cancellation = default)
    {
        if (domain == Guid.Empty) throw new ArgumentException("Укажите область дедупликации Storage.");
        using var placement = BeginFile(input);
        await foreach (var chunk in StorageChunker.Split(input, cancellation))
        {
            var receipt = Put(domain, chunk, cancellation, placement: placement);
            placement.Advance(chunk.Length);
            yield return receipt;
        }
    }

    internal T Metadata<T>(Func<StorageIndex, T> action)
    {
        layout.EnterReadLock();
        try { lock (accounting) return action(index); }
        finally { layout.ExitReadLock(); }
    }

    internal T MetadataOnReadableVolumes<T>(Func<StorageIndex, Guid[], T> action) => Metadata(index => action(index,
        volumes.Values.Where(volume => volume.Error is null &&
            volume.Config.Mode is StorageVolumeMode.ReadWrite or StorageVolumeMode.ReadOnly or StorageVolumeMode.Draining)
            .Select(volume => volume.Config.Id).ToArray()));

    long Writable(Volume volume, long free, string metadataDisk, bool system = false, bool cache = false, long credit = 0)
    {
        var sameDisk = volumes.Values.Where(item => item.Config.Disk == volume.Config.Disk).ToArray();
        var reserve = sameDisk.Max(item => item.Config.Reserve);
        var pending = sameDisk.Sum(item => item.Reserved) - credit;
        var filesystem = Math.Max(0, free - Math.Min(free, reserve));
        if (volume.Config.Disk == metadataDisk) filesystem = Math.Max(0, filesystem - metadataReserve);
        var quota = Math.Max(0, volume.Config.Limit - volume.Used - volume.Quarantined - (volume.Reserved - credit));
        if (!system)
        {
            foreach (var item in sameDisk.Where(item => item.Config.SystemReserve != 0))
            {
                var withheld = Math.Max(0, item.Config.SystemReserve - index.SystemAllocated(item.Config.Id));
                filesystem = Math.Max(0, filesystem - withheld);
                if (item == volume) quota = Math.Max(0, quota - withheld);
            }
        }
        if (!cache)
        {
            var active = sameDisk.Where(item => item.Config.Mode != StorageVolumeMode.Offline && item.Error is null).ToArray();
            var budget = Budget(active, free);
            var used = active.Sum(item => item.Used);
            filesystem = Math.Min(filesystem, Math.Max(0, budget - PercentOf(budget, index.PoolReserve()) - used));
        }
        return Math.Min(quota, Math.Max(0, filesystem - pending));
    }

    void Save(StorageDisk disk, Volume volume, StorageBlockId id, ReadOnlySpan<byte> bytes, long allocated,
        CancellationToken cancellation, (string Source, Guid Version)? cache = null)
    {
        var staging = EnsureDirectory(disk.Root, "staging");
        var temp = Path.Combine(staging, Guid.NewGuid().ToString("N") + ".part");
        try
        {
            StorageBlockFile.Stage(temp, id, bytes);
            cancellation.ThrowIfCancellationRequested();
            var destination = StorageBlockFile.Name(disk.Root, id);
            var directory = EnsureDirectory(disk.Root, "blocks", "v1", id.Domain.ToString("N"), id.Hash[..2], id.Hash[2..4]);
            // No replacement. Recovery must inspect a pre-existing final name first.
            StorageDisk.Publish(temp, destination);
            StorageDisk.SyncDirectory(directory);
            StorageDisk.SyncDirectory(staging);
            lock (accounting)
            {
                using var transaction = index.Begin();
                var location = new StorageBlockLocation(id, volume.Config.Id, bytes.Length, allocated);
                index.SaveBlock(location, transaction);
                if (cache is { } replica) index.Cache(new(location, replica.Source, replica.Version), transaction);
                transaction.Commit();
                volume.Used += allocated;
            }
        }
        finally { File.Delete(temp); }
    }

    internal bool HasStable(StorageBlockId id, CancellationToken token)
    {
        layout.EnterReadLock();
        try { lock (Stripe(id)) return TryRead(id, out _, out _, token, stableOnly: true, excludeCache: true); }
        finally { layout.ExitReadLock(); }
    }

    internal StorageCachedReplica[] CachedReplicas() => Metadata(index => index.CachedReplicas());

    internal bool Evict(StorageCachedReplica replica, Func<StorageIndex, bool> permitted, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var location = replica.Block;
        layout.EnterReadLock();
        try
        {
            lock (Stripe(location.Block))
            lock (accounting)
            {
                if (!index.IsCached(location) || !permitted(index) ||
                    !volumes.TryGetValue(location.Volume, out var volume) || volume.Config.Mode != StorageVolumeMode.ReadWrite)
                    return false;
                using var disk = Open(volume);
                var file = StorageBlockFile.Name(disk.Root, location.Block);
                EnsureBlockParents(disk.Root, location.Block);
                File.Delete(file);
                StorageDisk.SyncDirectory(Path.GetDirectoryName(file)!);
                index.RemoveBlock(location);
                volume.Used -= location.Allocated;
                return true;
            }
        }
        finally { layout.ExitReadLock(); }
    }

    internal byte[] Read(StorageBlockId id, CancellationToken cancellation = default)
    {
        if (!StorageBlockFile.Valid(id)) throw new ArgumentException("Недопустимый идентификатор блока Storage.");
        RetryRecovery(cancellation);
        layout.EnterReadLock();
        try
        {
            lock (Stripe(id))
            {
                return TryRead(id, out var bytes, out _, cancellation) ? bytes! :
                    throw new IOException("Нет доступной проверенной копии блока Storage.");
            }
        }
        finally { layout.ExitReadLock(); }
    }

    bool TryRead(StorageBlockId id, out byte[]? bytes, out StorageBlockLocation? found, CancellationToken cancellation, Guid? excluded = null,
        bool stableOnly = false, bool excludeCache = false)
    {
        StorageBlockLocation[] locations;
        lock (accounting) locations = index.Locations(id).Where(location => !excludeCache || !index.IsCached(location)).ToArray();
        foreach (var location in locations)
        {
            cancellation.ThrowIfCancellationRequested();
            if (location.Volume == excluded) continue;
            var volume = Find(location.Volume);
            if (stableOnly && volume.Config.Mode is not (StorageVolumeMode.ReadWrite or StorageVolumeMode.ReadOnly)) continue;
            using var disk = TryOpen(volume);
            if (disk is null) continue;
            var path = StorageBlockFile.Name(disk.Root, id);
            try
            {
                EnsureBlockParents(disk.Root, id);
                bytes = StorageBlockFile.Read(path, id);
                found = location;
                return true;
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException or InvalidDataException or EndOfStreamException)
            {
                // A missing path means something different if the volume disappeared during the read.
                using var currentDisk = TryOpen(volume);
                if (currentDisk is null) continue;
                lock (accounting)
                {
                    if (e is InvalidDataException or EndOfStreamException)
                    {
                        try { Quarantine(disk, volume, path, location.Allocated); }
                        catch (Exception quarantine) when (quarantine is IOException or UnauthorizedAccessException)
                        {
                            volume.Error = quarantine.Message;
                            volume.Quarantined += location.Allocated;
                        }
                    }
                    index.RemoveBlock(location);
                    volume.Used -= location.Allocated;
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                volume.Error = e.Message;
            }
        }
        bytes = null;
        found = null;
        return false;
    }

    internal async Task<StorageVolume> Detach(Guid id, CancellationToken token,
        Func<StorageBlockId, byte[], CancellationToken, Task>? placeRemote = null)
    {
        await detaching.WaitAsync(token);
        StorageVolume? previous = null;
        try
        {
            var (current, blocks) = StartDetach(id, token);
            if (current.Mode == StorageVolumeMode.Offline) return current;
            previous = current;
            var local = new Dictionary<StorageBlockId, Guid>();
            foreach (var block in blocks)
            {
                token.ThrowIfCancellationRequested();
                var copy = CopyForDetach(id, block, placeRemote is not null, token);
                if (copy.Volume is { } target) local.Add(block, target);
                else await placeRemote!(block, copy.Bytes!, token);
            }
            var offline = FinishDetach(id, local, token);
            previous = null;
            return offline;
        }
        finally
        {
            try
            {
                if (previous is not null)
                {
                    layout.EnterWriteLock();
                    try
                    {
                        var source = Find(id);
                        source.Detaching = false;
                        index.Save(previous);
                        source.Config = previous;
                    }
                    finally { layout.ExitWriteLock(); }
                }
            }
            finally { detaching.Release(); }
        }
    }

    (StorageVolume Current, StorageBlockId[] Blocks) StartDetach(Guid id, CancellationToken token)
    {
        layout.EnterWriteLock();
        try
        {
            var source = Find(id);
            var current = source.Config;
            if (current.Mode == StorageVolumeMode.Offline) return (current, []);
            using var disk = Open(source);
            var entries = index.Blocks(id).Keys.ToHashSet();
            var root = Subdirectory(Subdirectory(disk.Root, "blocks"), "v1");
            foreach (var path in Files(root, 3))
            {
                token.ThrowIfCancellationRequested();
                // Include blocks committed to disk just before a crash or an index failure.
                if (StorageBlockFile.TryIdentifyPath(root, path, out var block)) entries.Add(block);
            }
            var ordered = entries.OrderByDescending(block => block.Domain == StorageMetadata.SystemArea).ToArray();
            var draining = current with { Mode = StorageVolumeMode.Draining };
            index.Save(draining);
            source.Config = draining;
            source.Detaching = true;
            return (current, ordered);
        }
        finally { layout.ExitWriteLock(); }
    }

    (Guid? Volume, byte[]? Bytes) CopyForDetach(Guid sourceId, StorageBlockId block, bool allowRemote, CancellationToken token)
    {
        layout.EnterReadLock();
        try
        {
            lock (Stripe(block))
            {
                if (TryRead(block, out _, out var existing, token, sourceId, stableOnly: true, excludeCache: true))
                    return (existing!.Volume, null);
                using var disk = Open(Find(sourceId));
                EnsureBlockParents(disk.Root, block);
                var bytes = StorageBlockFile.Read(StorageBlockFile.Name(disk.Root, block), block);
                try { return (PutLocked(block, bytes, token, sourceId, stableOnly: true).Volume, null); }
                catch (Exception error) when (allowRemote && error is (IOException or UnauthorizedAccessException))
                { return (null, bytes); }
            }
        }
        finally { layout.ExitReadLock(); }
    }

    StorageVolume FinishDetach(Guid id, Dictionary<StorageBlockId, Guid> local, CancellationToken token)
    {
        layout.EnterWriteLock();
        try
        {
            var source = Find(id);
            foreach (var group in local.GroupBy(copy => copy.Value))
            {
                token.ThrowIfCancellationRequested();
                var destination = Find(group.Key);
                if (destination.Config.Mode is not (StorageVolumeMode.ReadWrite or StorageVolumeMode.ReadOnly))
                    throw new IOException("Целевой том Storage начал отключаться. Повторите операцию.");
                using var disk = Open(destination);
                foreach (var copy in group)
                {
                    token.ThrowIfCancellationRequested();
                    if (!File.Exists(StorageBlockFile.Name(disk.Root, copy.Key)))
                        throw new IOException("Целевая копия блока Storage недоступна. Повторите операцию.");
                }
            }
            token.ThrowIfCancellationRequested();
            var offline = source.Config with { Mode = StorageVolumeMode.Offline };
            index.Save(offline);
            source.Config = offline;
            source.Detaching = false;
            return offline;
        }
        finally { layout.ExitWriteLock(); }
    }

    internal StorageDrain Drain(Guid id, CancellationToken token)
    {
        layout.EnterWriteLock();
        try
        {
            var source = Find(id);
            if (source.Detaching) throw new IOException("Выполняется отключение тома Storage.");
            if (source.Config.Mode is not (StorageVolumeMode.ReadWrite or StorageVolumeMode.Draining))
                throw new IOException("Для переноса том должен быть доступен для записи.");
            using var disk = Open(source);
            if (source.Config.Mode != StorageVolumeMode.Draining)
            {
                var draining = source.Config with { Mode = StorageVolumeMode.Draining };
                index.Save(draining);
                source.Config = draining;
            }
            var moved = 0;
            string? failure = null;
            foreach (var location in index.Blocks(id).Values.OrderByDescending(value => value.Block.Domain == StorageMetadata.SystemArea).Take(32))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    EnsureBlockParents(disk.Root, location.Block);
                    var path = StorageBlockFile.Name(disk.Root, location.Block);
                    var bytes = StorageBlockFile.Read(path, location.Block);
                    PutLocked(location.Block, bytes, token, excluded: id, stableOnly: true);
                    if (!TryRead(location.Block, out _, out _, token, excluded: id, stableOnly: true, excludeCache: true))
                        throw new IOException("Не удалось подтвердить копию на другом томе.");
                    using var current = Open(source);
                    token.ThrowIfCancellationRequested();
                    File.Delete(path);
                    StorageDisk.SyncDirectory(Path.GetDirectoryName(path)!);
                    index.RemoveBlock(location);
                    source.Used -= location.Allocated;
                    moved++;
                }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
                { failure = error.Message; }
            }
            return new(id, moved, index.Blocks(id).Count, failure);
        }
        finally { layout.ExitWriteLock(); }
    }

    internal int CleanTemporary(CancellationToken token)
    {
        layout.EnterWriteLock();
        try
        {
            var count = 0;
            foreach (var volume in volumes.Values.Where(CanMaintain))
            {
                using var disk = TryOpen(volume);
                if (disk is not null) count += DeleteStages(disk.Root, token);
            }
            return count;
        }
        finally { layout.ExitWriteLock(); }
    }

    static int DeleteStages(string root, CancellationToken token)
    {
        var count = 0;
        foreach (var path in Files(Subdirectory(root, "staging"), 0))
        {
            token.ThrowIfCancellationRequested();
            if (!path.EndsWith(".part", StringComparison.Ordinal) ||
                !Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "N", out _)) continue;
            File.Delete(path);
            count++;
        }
        return count;
    }

    internal StorageScrub[] Scrub(Guid? id = null, CancellationToken cancellation = default)
    {
        layout.EnterWriteLock();
        try
        {
            var selected = id is { } key ? [Find(key)] : volumes.Values.ToArray();
            var reports = new List<StorageScrub>();
            foreach (var volume in selected)
            {
                cancellation.ThrowIfCancellationRequested();
                if (TryRecover(volume, true, cancellation) is { } report) reports.Add(report);
                else if (id is not null) throw new IOException(volume.Error);
            }
            return reports.ToArray();
        }
        finally { layout.ExitWriteLock(); }
    }

    void RetryRecovery(CancellationToken cancellation = default)
    {
        if (Environment.TickCount64 < Volatile.Read(ref retryAt) || !layout.TryEnterWriteLock(0)) return;
        try
        {
            var now = Environment.TickCount64;
            if (now < retryAt) return;
            Volatile.Write(ref retryAt, now + 5000);
            foreach (var volume in volumes.Values)
                if (volume.Error is not null && volume.Config.Mode != StorageVolumeMode.Offline)
                    TryRecover(volume, verify: false, cancellation);
        }
        finally { layout.ExitWriteLock(); }
    }

    StorageScrub? TryRecover(Volume volume, bool verify, CancellationToken cancellation = default)
    {
        try { return Recover(volume, verify, cancellation); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            volume.Error = e.Message;
            return null;
        }
    }

    StorageScrub Recover(Volume volume, bool verify, CancellationToken cancellation)
    {
        using var disk = Open(volume);
        var allocation = disk.Space().AllocationUnit;
        var previous = index.Blocks(volume.Config.Id);
        var visible = new List<StorageBlockLocation>();
        volume.Quarantined = Files(Subdirectory(disk.Root, "quarantine"), 0).Sum(file => Allocate(new FileInfo(file).Length, allocation));
        if (CanMaintain(volume)) DeleteStages(disk.Root, cancellation);
        var basePath = Subdirectory(Subdirectory(disk.Root, "blocks"), "v1");
        var verified = 0;
        var rebuilt = 0;
        var seen = 0;
        var damaged = 0;
        foreach (var path in Files(basePath, 3))
        {
            cancellation.ThrowIfCancellationRequested();
            if (!StorageBlockFile.TryIdentifyPath(basePath, path, out var id))
            {
                // Preserve unknown data while charging it to the area quota.
                volume.Quarantined += Allocate(new FileInfo(path).Length, allocation);
                continue;
            }
            var wasIndexed = previous.TryGetValue(id, out var old);
            if (wasIndexed) seen++;
            var length = new FileInfo(path).Length;
            if (wasIndexed && !verify && length == old!.Length + StorageBlockFile.HeaderSize)
            {
                visible.Add(old);
                continue;
            }
            try
            {
                var bytes = StorageBlockFile.Read(path, id);
                if (!wasIndexed)
                {
                    if (!CanMaintain(volume))
                    {
                        volume.Quarantined += Allocate(length, allocation);
                        continue;
                    }
                    // A file may have reached its final name just before a process crash.
                    using (var file = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.Read))
                        file.Flush(flushToDisk: true);
                    EnsureDirectory(disk.Root, "blocks", "v1", id.Domain.ToString("N"), id.Hash[..2], id.Hash[2..4]);
                    StorageDisk.SyncDirectory(Path.GetDirectoryName(path)!);
                }
                visible.Add(new(id, volume.Config.Id, bytes.Length, Allocate(length, allocation)));
                verified++;
                if (!wasIndexed) rebuilt++;
            }
            catch (Exception e) when (e is InvalidDataException or EndOfStreamException)
            {
                damaged++;
                Quarantine(disk, volume, path, Allocate(length, allocation));
            }
        }
        using var currentDisk = Open(volume);
        index.Reconcile(volume.Config.Id, visible);
        volume.Used = visible.Sum(block => block.Allocated);
        volume.Error = null;
        return new(volume.Config.Id, verified, rebuilt, previous.Count - seen, damaged, volume.Quarantined);
    }

    static bool CanMaintain(Volume volume) => volume.Config.Mode is StorageVolumeMode.ReadWrite or StorageVolumeMode.Draining;

    static void Quarantine(StorageDisk disk, Volume volume, string path, long allocated)
    {
        if (CanMaintain(volume))
        {
            var directory = EnsureDirectory(disk.Root, "quarantine");
            StorageDisk.Publish(path, Path.Combine(directory, Guid.NewGuid().ToString("N") + ".bad"));
            StorageDisk.SyncDirectory(directory);
            StorageDisk.SyncDirectory(Path.GetDirectoryName(path)!);
        }
        volume.Quarantined += allocated;
    }

    StorageDisk? TryOpen(Volume volume)
    {
        try { return Open(volume); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }

    StorageDisk Open(Volume volume, bool ignoreOffline = false)
    {
        if (!ignoreOffline && volume.Config.Mode == StorageVolumeMode.Offline)
            throw new IOException("Область Storage отключена.");
        var disk = StorageDisk.Open(volume.Config.Path);
        try
        {
            if (!disk.SupportsBlocks || disk.Identity != volume.Config.Disk || !SamePath(disk.Location, volume.Config.Location) ||
                ReadMarker(Path.Combine(disk.Root, MarkerName)) != new StorageVolumeMarker(volume.Config.Id, node, disk.Identity))
                throw new IOException("Диск или маркер области Storage изменился.");
            return disk;
        }
        catch { disk.Dispose(); throw; }
    }

    StorageVolumeMarker CreateMarker(StorageDisk disk)
    {
        var marker = new StorageVolumeMarker(Guid.NewGuid(), node, disk.Identity);
        var temp = Path.Combine(disk.Root, Guid.NewGuid().ToString("N") + ".part");
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(output, marker);
                output.Flush(flushToDisk: true);
            }
            StorageDisk.Publish(temp, Path.Combine(disk.Root, MarkerName));
            StorageDisk.SyncDirectory(disk.Root);
            return marker;
        }
        finally { File.Delete(temp); }
    }

    static StorageVolumeMarker ReadMarker(string path)
    {
        var attributes = File.GetAttributes(path);
        if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new IOException("Недопустимый маркер области Storage.");
        using var input = File.OpenRead(path);
        if (input.Length is < 1 or > 4096) throw new IOException("Недопустимый размер маркера области Storage.");
        var marker = JsonSerializer.Deserialize<StorageVolumeMarker>(input);
        return marker is { Id: var id } && id != Guid.Empty ? marker : throw new IOException("Недопустимый маркер области Storage.");
    }

    static string EnsureDirectory(string root, params string[] parts)
    {
        foreach (var part in parts)
        {
            var path = Subdirectory(root, part);
            if (!Directory.Exists(path)) Directory.CreateDirectory(path);
            StorageDisk.SyncDirectory(root);
            root = path;
        }
        return root;
    }

    static string Subdirectory(string parent, string name)
    {
        var path = Path.Combine(parent, name);
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0 || (attributes & FileAttributes.Directory) == 0)
                throw new IOException("Недопустимый каталог Storage: " + path);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { }
        return path;
    }

    static void EnsureBlockParents(string root, StorageBlockId id)
    {
        foreach (var name in new[] { "blocks", "v1", id.Domain.ToString("N"), id.Hash[..2], id.Hash[2..4] })
            root = Subdirectory(root, name);
    }

    static IEnumerable<string> Files(string directory, int depth)
    {
        try
        {
            var attributes = File.GetAttributes(directory);
            if ((attributes & FileAttributes.Directory) == 0 || (attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Недопустимый каталог Storage: " + directory);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return []; }
        return Directory.EnumerateFiles(directory, "*", new EnumerationOptions
        {
            RecurseSubdirectories = depth > 0, MaxRecursionDepth = depth,
            AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false
        });
    }

    static long Allocate(long length, int unit) => checked((length + unit - 1) / unit * unit);
    static void ValidateCapacity(long limit, long reserve)
    {
        if (limit < 0 || reserve < 0) throw new ArgumentException("Квота и резерв должны быть неотрицательными.");
    }
    static void ValidateSystemReserve(long limit, long reserve)
    {
        if (reserve < 0 || reserve > limit) throw new ArgumentException("Резерв system должен укладываться в квоту тома.");
    }
    Volume Find(Guid id) => volumes.TryGetValue(id, out var volume) ? volume : throw new ArgumentException("Область Storage не найдена.");
    object Stripe(StorageBlockId id) => blocks[(int)((uint)id.GetHashCode() % blocks.Length)];
    static StringComparison PathComparison => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    static bool SamePath(string left, string right) => string.Equals(left, right, PathComparison);
    static bool PathsOverlap(string left, string right) =>
        SamePath(left, right) || left.StartsWith(WithSeparator(right), PathComparison) || right.StartsWith(WithSeparator(left), PathComparison);
    static string WithSeparator(string value) => Path.EndsInDirectorySeparator(value) ? value : value + Path.DirectorySeparatorChar;

    static bool OverlapsOnDisk(StorageDisk disk, string path)
    {
        var existing = path;
        while (!Directory.Exists(existing) && Path.GetDirectoryName(existing) is { } parent) existing = parent;
        using var protectedDisk = StorageDisk.Open(existing);
        if (protectedDisk.Identity != disk.Identity) return false;
        var relative = Path.GetRelativePath(existing, path);
        var location = relative == "." ? protectedDisk.Location : Path.Combine(protectedDisk.Location, relative);
        return PathsOverlap(disk.Location, location);
    }

    public void Dispose()
    {
        index.Dispose();
        layout.Dispose();
        detaching.Dispose();
    }
}
