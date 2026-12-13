using System.Security.Cryptography;
using Pnt.Core;
using Pnt.Ftps;
using Pnt.Tap;
using Pnt.Update;
using Pnt.Web;

namespace Pnt.Storage;

internal record StorageFileInfo(StorageEntry Entry, StorageVersion[] Heads, long Created);
internal record StorageRead(Guid Area, StorageVersion Version, byte[]? Content = null,
    StorageSystemLocalFiles.Snapshot? LocalFile = null);

internal sealed class StorageAuditReadOnlyException() : IOException("PNT Storage доступен только для чтения во время аудита.");

internal sealed partial class StorageFileSystem
{
    enum WriteAccess { User, System, Internal }

    readonly StorageBlockStore blocks;
    readonly string node;
    readonly System.Security.Cryptography.X509Certificates.X509Certificate2? identity;
    readonly Func<string[]> generalMembers;
    readonly Func<NodePlacement[]> nodePlacements;
    readonly StorageSystemView systemView;
    readonly ReaderWriterLockSlim? auditGate;
    readonly Func<bool>? auditReadOnly;
    readonly Func<bool>? auditSystemWrites;

    internal StorageFileSystem(StorageBlockStore blocks, string node,
        System.Security.Cryptography.X509Certificates.X509Certificate2? identity = null, Func<Node[]>? members = null,
        Func<TapStatus[]>? tap = null, Func<byte[]?>? ownerNode = null, StorageSystemLocalFiles? systemLocalFiles = null,
        Func<NodePlacement[]>? placements = null, ReaderWriterLockSlim? auditGate = null, Func<bool>? auditReadOnly = null,
        Func<bool>? auditSystemWrites = null, Func<StorageDevice[]>? devices = null,
        Func<string, CancellationToken, Task<byte[]?>>? webAssetReader = null)
    {
        this.blocks = blocks;
        this.node = node;
        this.identity = identity;
        this.auditGate = auditGate;
        this.auditReadOnly = auditReadOnly;
        this.auditSystemWrites = auditSystemWrites;
        this.webAssetReader = webAssetReader;
        this.devices = devices ?? (() => []);
        deviceMembers = members ?? (() => []);
        nodePlacements = placements ?? (() => []);
        generalMembers = () => (members?.Invoke() ?? []).Where(member => member.Id != node).Select(member => member.Id).ToArray();
        systemView = new StorageSystemView(node, members ?? (() => []), tap ?? (() => []), () => blocks.PoolReserve(), ownerNode, systemLocalFiles);
        Change(meta =>
        {
            meta.Initialize();
            meta.InitializeSystemDirectories();
            meta.InitializeWebAssets();
            meta.MarkPublishedDistributionPriorities();
            meta.BootstrapJournal(identity);
            return true;
        }, WriteAccess.Internal);
    }

    bool AuditReadOnly => auditReadOnly?.Invoke() == true;

    void DemandWrite(WriteAccess access)
    {
        if (access != WriteAccess.Internal && AuditReadOnly &&
            (access != WriteAccess.System || auditSystemWrites?.Invoke() != true))
            throw new StorageAuditReadOnlyException();
    }

    T WithWriteAccess<T>(WriteAccess access, Func<T> operation)
    {
        auditGate?.EnterReadLock();
        try
        {
            DemandWrite(access);
            return operation();
        }
        finally { auditGate?.ExitReadLock(); }
    }

    internal T UserMutation<T>(Func<T> operation) => WithWriteAccess(WriteAccess.User, operation);

    T ReadMetadata<T>(Func<StorageMetadata, T> operation) => blocks.Metadata(index => operation(new StorageMetadata(index, members: generalMembers)));
    T Change<T>(Func<StorageMetadata, T> operation, WriteAccess access = WriteAccess.User) => WithWriteAccess(access, () => blocks.Metadata(index =>
    {
        using var transaction = index.Begin();
        var result = operation(new StorageMetadata(index, transaction, generalMembers));
        transaction.Commit();
        return result;
    }));

    internal StorageArea[] Areas() => ReadMetadata(meta => meta.Areas());
    internal (StorageArea[] Areas, HashSet<Guid> Disabled) MountSettings() => ReadMetadata(meta => (meta.Areas(), meta.DisabledMounts()));
    internal StorageArea SetMount(string name, bool enabled) => Change(meta =>
    {
        var area = meta.Area(name);
        meta.SetMount(area.Id, enabled);
        return area;
    }, WriteAccess.Internal);
    internal StorageArea Area(string name) => ReadMetadata(meta => meta.Area(name));
    internal long UniqueBytes() => ReadMetadata(meta => meta.UniqueBytes());
    internal StorageAreaStatus[] AreaStatus() => blocks.MetadataOnReadableVolumes((index, volumes) =>
        new StorageMetadata(index, members: generalMembers).AreaStatus(node, volumes));
    internal StorageGcArea[] GcPlan(string? name) => ReadMetadata(meta => meta.GcPlan(name is null ? null : meta.Area(name).Id));

    internal void AllowPeer(string peer, string area, bool allowed, bool sync = false)
    {
        if (peer.Length != 16 || !peer.All(Uri.IsHexDigit)) throw new ArgumentException("Укажите ID узла PNT.");
        Change(meta =>
        {
            var id = meta.Area(area).Id;
            if (sync && id == StorageMetadata.SystemArea)
                throw new UnauthorizedAccessException("Область system публикуется только службой PNT.");
            meta.AllowPeer(peer.ToLowerInvariant(), id, allowed, sync);
            return true;
        });
    }

    internal string[] Peers(string? area = null) => ReadMetadata(meta => meta.Peers(area));
    internal StorageArea[] AreasFor(string peer) => ReadMetadata(meta => meta.AreasFor(peer));
    internal StorageSyncTarget[] SyncTargets() => ReadMetadata(meta => meta.SyncTargets());
    internal StorageJournalCursor[] Streams(Guid area, string peer) => ReadMetadata(meta =>
    {
        RequireSync(meta, peer, area);
        return meta.Streams(area);
    });
    internal StorageJournalPage JournalPage(Guid area, string peer, StorageJournalCursor cursor) => ReadMetadata(meta =>
    {
        RequireSync(meta, peer, area);
        return meta.JournalPage(area, cursor);
    });
    internal StorageJournalCursor[] SnapshotFrontier(Guid area) => ReadMetadata(meta => meta.Streams(area));
    internal StorageJournalPage SnapshotPage(Guid area, StorageJournalCursor cursor) => ReadMetadata(meta => meta.JournalPage(area, cursor));

    internal void SnapshotAccess(StorageArea area, string publisher) => ReadMetadata(meta =>
    {
        if (meta.Area(area.Name).Id != area.Id || area.Id == StorageMetadata.SystemArea)
            throw new UnauthorizedAccessException("Снимок принадлежит другой области Storage.");
        if (publisher != node) RequireSync(meta, publisher, area.Id);
        return true;
    });

    internal int RestoreSnapshot(Guid area, string publisher, string author, StorageJournalPage page, byte[] key) => Change(meta =>
    {
        if (publisher != node) RequireSync(meta, publisher, area);
        if (author != node) RequireSync(meta, author, area);
        return meta.Import(area, page.Records, key);
    });
    internal int Import(Guid area, string relay, string author, StorageJournalOperation[] operations, byte[] key) => Change(meta =>
    {
        RequireSync(meta, relay, area);
        if (author != node) RequireSync(meta, author, area);
        else throw new UnauthorizedAccessException("Собственный журнал Storage восстанавливается только из проверенной резервной копии.");
        return meta.Import(area, operations, key);
    });

    static void RequireSync(StorageMetadata meta, string peer, Guid area)
    {
        if (!meta.SyncAllowed(peer, area)) throw new UnauthorizedAccessException("Узел не допущен к записи журнала этой области.");
    }

    internal byte[] OpenBlock(string peer, Guid area, Guid version, string hash, CancellationToken token)
    {
        var expected = AuthorizeBlock(peer, area, version, hash);
        var bytes = blocks.Read(new(area, hash), token);
        if (bytes.Length != expected) throw new InvalidDataException("Длина блока не соответствует версии.");
        return bytes;
    }

    internal async Task<byte[]> OpenBlockDistributed(string peer, Guid area, Guid version, string hash, StorageNetwork network,
        CancellationToken token)
    {
        var expected = AuthorizeBlock(peer, area, version, hash);
        var bytes = await ReadLocalOrPlaced(new(area, hash), network, StorageNetwork.PlacementHops, token);
        if (bytes.Length != expected) throw new InvalidDataException("Длина блока не соответствует версии.");
        return bytes;
    }

    int AuthorizeBlock(string peer, Guid area, Guid version, string hash)
    {
        var block = new StorageBlockId(area, hash);
        if (!StorageBlockFile.Valid(block)) throw new ArgumentException("Недопустимый идентификатор блока Storage.");
        var expected = ReadMetadata(meta =>
        {
            if (!meta.AreasFor(peer).Any(value => value.Id == area))
                throw new UnauthorizedAccessException("Для узла нет права чтения этой области.");
            return meta.ReferencedLength(area, version, hash);
        });
        if (expected == 0) throw new FileNotFoundException("В указанной версии нет такого блока.");
        return expected;
    }

    internal StorageArea CreateArea(string name, string policy, StoragePolicy? settings = null)
    {
        name = StoragePath.Name(name);
        if (!KnownPolicy(policy))
            throw new ArgumentException("Неизвестная политика PNT Storage.");
        return Change(meta =>
        {
            if (meta.Areas().Any(area => StoragePath.Key(area.Name) == StoragePath.Key(name)))
                throw new IOException("Область с таким именем уже существует.");
            var area = new StorageArea(Guid.NewGuid(), name, policy, false);
            meta.AddArea(area);
            if (settings is not null && settings != StoragePolicy.Default(area)) meta.PolicySet(area.Id, settings);
            return area;
        });
    }

    internal StorageArea JoinArea(StorageArea area, string peer) => Change(meta =>
    {
        if (area.Id == Guid.Empty || area.Id == StorageMetadata.SystemArea || area.Fixed ||
            StoragePath.Name(area.Name) != area.Name || !KnownPolicy(area.Policy))
            throw new ArgumentException("Указана неверная пользовательская область Storage.");
        var existing = meta.Areas().SingleOrDefault(value => StoragePath.Key(value.Name) == StoragePath.Key(area.Name) || value.Id == area.Id);
        if (existing is not null && existing != area) throw new IOException("Имя или ID области Storage уже заняты.");
        meta.AddArea(area);
        meta.AllowPeer(peer, area.Id, true, sync: true);
        return area;
    });

    static bool KnownPolicy(string policy) => policy is "capacity" or "balanced" or "protected" or "strict";

    internal void RemoveArea(string name) => Change(meta => { meta.RemoveArea(meta.Area(name)); return true; });

    static StorageArea Writable(StorageMetadata meta, string name)
    {
        var area = meta.Area(name);
        if (area.Id == StorageMetadata.SystemArea) throw new UnauthorizedAccessException("Запись в system зарезервирована за службой PNT.");
        return area;
    }

    static void RequireLocalPlacement(StoragePolicy policy)
    {
        if (policy.Minimum > 1)
            throw new IOException("Для публикации по политике нужны подтверждения реплик. Используйте потоковую запись.");
    }

    internal StoragePolicy Policy(string name, string path) => ReadMetadata(meta =>
    {
        var area = meta.Area(name);
        return meta.Policy(area, meta.Resolve(area.Id, StoragePath.Parse(path)).Id);
    });

    internal StoragePolicy SetPolicy(string name, string path, StoragePolicy? policy) => Change(meta =>
    {
        var area = Writable(meta, name);
        var entry = meta.Resolve(area.Id, StoragePath.Parse(path));
        if (policy is null) meta.PolicyClear(entry.Id);
        else meta.PolicySet(entry.Id, policy);
        return meta.Policy(area, entry.Id);
    });

    static StorageEntry Folder(StorageEntry entry)
    {
        if (!entry.Directory || entry.Deleted) throw new DirectoryNotFoundException("Родительский каталог недоступен.");
        return entry;
    }

    static StorageEntry FileEntry(StorageEntry entry)
    {
        if (entry.Directory) throw new IOException("Указан каталог.");
        return entry;
    }

    static (StorageEntry Parent, string Name) Target(StorageMetadata meta, Guid area, string path)
    {
        var parts = StoragePath.Parse(path);
        if (parts.Length == 0) throw new IOException("Корень области PNT Storage защищён.");
        return (Folder(meta.Resolve(area, parts[..^1])), parts[^1]);
    }

    static StorageFileInfo Info(StorageMetadata meta, StorageEntry entry) =>
        new(entry, entry.Directory ? [] : meta.Versions(entry.Id).Where(version => version.Head).ToArray(), meta.Birth(entry.Id));

    internal StorageFileInfo[] List(string area, string path, bool includeLocal = true)
    {
        var parts = StoragePath.Parse(path);
        if (IsSystem(area))
        {
            if (SystemMountTarget(parts) is { } target) return List(target.Area, target.Path, includeLocal: false);
            if (ResolveSystemView(parts, includeLocal) is { } folder) return SystemViewChildren(folder, includeLocal);
        }
        return ReadMetadata(meta => DirectoryChildren(meta, ResolveStored(meta, meta.Area(area), parts), includeLocal));
    }

    internal StorageFileInfo Stat(string area, string path, bool includeLocal = true, CancellationToken token = default)
    {
        var parts = StoragePath.Parse(path);
        if (IsSystem(area))
        {
            if (SystemMountTarget(parts) is { } target)
                return target.Path == "/" ? ReadMetadata(meta => MountRootInfo(meta, meta.Area(target.Area))) :
                    Stat(target.Area, target.Path, includeLocal: false, token: token);
            if (ResolveSystemView(parts, includeLocal) is { } resource) return resource.Info;
        }
        StorageFileInfo Stored() => ReadMetadata(meta => Info(meta, ResolveStored(meta, meta.Area(area), parts)));
        try { return Stored(); }
        catch (FileNotFoundException)
        {
            if (!FetchMissingWebAsset(area, parts, token).GetAwaiter().GetResult()) throw;
            return Stored();
        }
    }

    internal StorageFileInfo[] List(Guid id)
    {
        try { return ReadMetadata(meta => DirectoryChildren(meta, meta.Entry(id), includeLocal: true)); }
        catch (FileNotFoundException)
        {
            var directory = systemVirtualDirectories.SingleOrDefault(path => StorageSystemView.Id(path) == id);
            var folder = directory is null
                ? DeviceDirectory(id) ?? systemView.Resources(includeLocal: true).SingleOrDefault(resource => resource.Info.Entry.Id == id)
                : SystemDirectory(directory, includeLocal: true);
            if (folder is null) throw;
            return SystemViewChildren(folder, includeLocal: true);
        }
    }

    internal StorageEntry Mkdir(string name, string path) => Change(meta =>
    {
        var area = Writable(meta, name);
        var target = Target(meta, area.Id, path);
        if (meta.Child(target.Parent.Id, target.Name) is not null) throw new IOException("Путь PNT Storage уже занят.");
        var entry = meta.Insert(area.Id, target.Parent.Id, target.Name, true);
        meta.RecordCreatedPriority(entry, identity);
        meta.RecordEntry(entry, identity);
        meta.ReconcileIfShared(area.Id, identity);
        return meta.Entry(entry.Id);
    });

    internal StorageEntry Move(string name, string from, string to, bool replace = false, Guid? file = null) => Change(meta =>
    {
        var area = Writable(meta, name);
        var source = file is { } id ? meta.Entry(id) : meta.Resolve(area.Id, StoragePath.Parse(from));
        if (source.Area != area.Id || source.Parent is null || source.Deleted)
            throw new UnauthorizedAccessException("Объект PNT Storage нельзя переместить.");
        var target = Target(meta, area.Id, to);
        for (Guid? ancestor = target.Parent.Id; ancestor is { } parent; ancestor = meta.Entry(parent).Parent)
            if (parent == source.Id) throw new IOException("Перемещение создало бы цикл каталогов.");
        if (meta.Child(target.Parent.Id, target.Name) is { } exists && exists.Id != source.Id)
        {
            if (!replace || exists.Directory != source.Directory) throw new StoragePathOccupiedException();
            Delete(meta, exists, recursive: false);
        }
        meta.Move(source, target.Parent.Id, target.Name);
        meta.RecordEntry(source with { Parent = target.Parent.Id, Name = target.Name }, identity);
        meta.ReconcileIfShared(area.Id, identity);
        return meta.Entry(source.Id);
    });

    internal void Remove(string name, string path, bool recursive, bool? directory = null, Guid? file = null) => Change(meta =>
    {
        var area = Writable(meta, name);
        var entry = file is { } id ? meta.Entry(id) : meta.Resolve(area.Id, StoragePath.Parse(path));
        if (entry.Area != area.Id || entry.Parent is null) throw new UnauthorizedAccessException("Корень области PNT Storage защищён.");
        if (directory is { } required && entry.Directory != required)
            throw new IOException(required ? "Указанный путь не является каталогом." : "Указанный путь является каталогом.");
        if (!entry.Deleted) Delete(meta, entry, recursive);
        meta.ReconcileIfShared(area.Id, identity);
        return true;
    });

    void Delete(StorageMetadata meta, StorageEntry entry, bool recursive)
    {
        if (!recursive && entry.Directory && meta.Children(entry.Id).Length != 0) throw new StorageDirectoryNotEmptyException();
        var removed = identity is not null ? meta.Subtree(entry) : [];
        meta.Delete(entry, recursive);
        meta.RecordDeletion(entry.Area, removed, identity);
    }

    internal StorageVersion[] Versions(string area, string path, bool deleted)
    {
        var parts = StoragePath.Parse(path);
        if (IsSystem(area))
        {
            if (SystemMountTarget(parts) is { } target) return Versions(target.Area, target.Path, deleted);
            var pathName = LogicalPath(parts);
            if (Within(pathName, DeviceRoot))
            {
                var resource = ResolveSystemView(parts, includeLocal: false)!;
                FileEntry(resource.Info.Entry);
                return resource.Info.Heads;
            }
        }
        return ReadMetadata(meta =>
        {
            var view = meta.Area(area);
            return meta.VersionHistory(view.Id, FileEntry(ResolveStored(meta, view, parts, deleted)).Id);
        });
    }

    static StorageVersion Select(StorageMetadata meta, Guid file, Guid? version)
    {
        if (version is { } id)
        {
            var requested = meta.Version(id);
            if (requested.File == file) return requested;
            throw new FileNotFoundException("Версия относится к другому файлу.");
        }
        var heads = meta.Versions(file).Where(value => value.Head).Take(2).ToArray();
        return heads.Length switch
        {
            1 => heads[0],
            0 => throw new FileNotFoundException("У файла нет опубликованной версии."),
            _ => throw new IOException("У файла есть конфликтующие версии. Укажите --version.")
        };
    }

    internal StorageRead Open(string name, string path, Guid? version = null, bool includeLocal = true,
        CancellationToken token = default) => OpenAsync(name, path, version, includeLocal, token).GetAwaiter().GetResult();

    internal async Task<StorageRead> OpenAsync(string name, string path, Guid? version = null, bool includeLocal = true,
        CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var parts = StoragePath.Parse(path);
        if (IsSystem(name))
        {
            if (SystemMountTarget(parts) is { } target)
                return await OpenAsync(target.Area, target.Path, version, includeLocal: false, token).ConfigureAwait(false);
            var resource = ClusterDeviceMember(parts) is { } device
                ? await OpenClusterDevice(device.Name, device.Node, version, token).ConfigureAwait(false)
                : LocalDeviceName(parts) is { } local ? OpenLocalDevice(local, clusterReadable: !includeLocal) : ResolveSystemView(parts, includeLocal);
            if (resource is not null)
            {
                var view = resource.Info.Heads.SingleOrDefault();
                if (view is null || (version is not null && view.Id != version)) throw new FileNotFoundException("Версия ресурса PNT не найдена.");
                return new(StorageMetadata.SystemArea, view, resource.Content, resource.LocalFile);
            }
        }
        try { return OpenStoredFile(name, parts, version); }
        catch (FileNotFoundException) when (version is null)
        {
            if (!await FetchMissingWebAsset(name, parts, token).ConfigureAwait(false)) throw;
            return OpenStoredFile(name, parts, version);
        }
    }

    StorageRead OpenStoredFile(string name, string[] parts, Guid? version) => ReadMetadata(meta =>
    {
        var area = meta.Area(name);
        var entry = FileEntry(ResolveStored(meta, area, parts));
        var value = version is { } selected ? meta.Version(selected) : Select(meta, entry.Id, null);
        if (value.File != entry.Id)
            value = meta.VersionHistory(area.Id, entry.Id).FirstOrDefault(previous => previous.Id == value.Id) ??
                throw new FileNotFoundException("Версия относится к другому файлу.");
        meta.Verify(area.Id, value);
        return new StorageRead(area.Id, value);
    });

    IEnumerable<(StorageExtent Extent, int Start, int Count)> Range(StorageRead read, long offset, long? length, CancellationToken token)
    {
        if (offset < 0 || offset > read.Version.Size || length is < 0)
            throw new ArgumentException("Недопустимый диапазон файла PNT Storage.");
        var end = offset + Math.Min(length ?? long.MaxValue, read.Version.Size - offset);
        while (offset < end)
        {
            token.ThrowIfCancellationRequested();
            var extents = ReadMetadata(meta => meta.ReadExtents(read.Version.Id, offset, end));
            if (extents.Length == 0) throw new InvalidDataException("В манифесте есть пропуск.");
            foreach (var extent in extents)
            {
                token.ThrowIfCancellationRequested();
                if (offset < extent.Offset || offset >= extent.Offset + extent.Length)
                    throw new InvalidDataException("Смещение блока не совпадает с манифестом.");
                var start = checked((int)(offset - extent.Offset));
                var count = (int)Math.Min(end - offset, extent.Length - start);
                offset += count;
                yield return (extent, start, count);
            }
        }
    }

    internal IEnumerable<ReadOnlyMemory<byte>> Read(StorageRead read, long offset, long? length, CancellationToken token)
    {
        if (read.Content is { } content)
        {
            yield return VirtualRange(content, offset, length, token);
            yield break;
        }
        if (read.LocalFile is { } local)
        {
            foreach (var bytes in local.Read(offset, length, token)) yield return bytes;
            yield break;
        }
        foreach (var (extent, start, count) in Range(read, offset, length, token))
            yield return Slice(blocks.Read(new(read.Area, extent.Hash), token), extent.Length, start, count);
    }

    internal async IAsyncEnumerable<ReadOnlyMemory<byte>> ReadDistributed(StorageRead read, long offset, long? length,
        StorageNetwork? network, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken token)
    {
        if (read.Content is { } content)
        {
            yield return VirtualRange(content, offset, length, token);
            yield break;
        }
        if (read.LocalFile is { } local)
        {
            foreach (var bytes in local.Read(offset, length, token)) yield return bytes;
            yield break;
        }
        string[]? peers = null;
        foreach (var (extent, start, count) in Range(read, offset, length, token))
        {
            byte[] bytes;
            var block = new StorageBlockId(read.Area, extent.Hash);
            var hot = RecordRead(block);
            try { bytes = blocks.Read(block, token); }
            catch (Exception e) when (network is not null && e is IOException or InvalidDataException)
            {
                peers ??= ReadMetadata(meta => meta.Peers(read.Area));
                if (peers.Length == 0) throw;
                var placed = ReadMetadata(meta => meta.PlacementHolders(block));
                var downloaded = await network.FindBlockSource(peers, read.Area, read.Version.Id, extent, token, placed);
                bytes = downloaded.Bytes;
                if (hot) await CacheHotRead(network, read, block, downloaded.Source, bytes, token);
            }
            yield return Slice(bytes, extent.Length, start, count);
        }
    }

    static ReadOnlyMemory<byte> VirtualRange(byte[] content, long offset, long? length, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (offset < 0 || offset > content.Length || length is < 0) throw new ArgumentException("Недопустимый диапазон ресурса PNT.");
        return content.AsMemory((int)offset, (int)Math.Min(length ?? long.MaxValue, content.Length - offset));
    }

    static ReadOnlyMemory<byte> Slice(byte[] bytes, int length, int start, int count) => bytes.Length == length
        ? bytes.AsMemory(start, count) : throw new InvalidDataException("Длина блока не совпадает с манифестом.");

    internal Task<StorageVersion> Write(string name, string path, Stream data, Guid? basis, CancellationToken token,
        StorageNetwork? network = null, bool createOnly = false) => WriteCore(name, path, data, basis, token, network, null, createOnly);

    internal Task<StorageVersion> WriteMounted(string name, Guid file, Guid basis, Stream data, StorageNetwork network,
        CancellationToken token) => WriteCore(name, "", data, basis, token, network, null, false, file);

    internal Task<StorageVersion> StoreBootstrapComponent(string path, CachedComponent component, Stream data, CancellationToken token,
        StorageNetwork? network = null)
    {
        var parts = StoragePath.Parse(path);
        if (!ValidBootstrapPath(parts, component) ||
            !StorageBlockFile.Valid(new(StorageMetadata.SystemArea, component.Sha256)) ||
            component.Size is <= 0 or > ComponentCache.MaxSize)
            throw new ArgumentException("Недопустимый системный компонент PNT Storage.");
        return WriteCore("system", path, data, null, token, network, component, createOnly: false);
    }

    async Task<StorageVersion> WriteCore(string name, string path, Stream data, Guid? basis, CancellationToken token,
        StorageNetwork? network, CachedComponent? component, bool createOnly, Guid? file = null, bool requireLive = false,
        bool systemOwned = false, bool systemPriority = false, Action? checkAuthority = null, bool preserveCurrent = false)
    {
        var privileged = component is not null || systemOwned;
        var prioritized = systemPriority || component is not null && SystemPriorityComponent(component.Name);
        // Remotely received components can still be read and staged locally, but only this
        // coordinator's signed publications may be saved to system during audit.
        var access = systemOwned || component?.Publisher == node ? WriteAccess.System : WriteAccess.User;
        var minimum = 1;
        var priority = StoragePriority.Medium;
        StorageSyncTarget[] peers = [];
        var draft = Change(meta =>
        {
            var area = privileged ? meta.Area("system") : Writable(meta, name);
            if (network is not null) peers = meta.SyncTargets().Where(peer => peer.Area == area.Id && peer.Node != node).ToArray();
            if (privileged)
            {
                var parent = meta.Entry(area.Id);
                foreach (var subdir in StoragePath.Parse(path)[..^1])
                    parent = Folder(meta.Child(parent.Id, subdir) ?? meta.Insert(area.Id, parent.Id, subdir, true));
            }
            var current = file is { } id ? meta.Entry(id) : null;
            if (current is not null && (current.Area != area.Id || current.Parent is null))
                throw new UnauthorizedAccessException("Файл принадлежит другой области PNT Storage.");
            var target = current?.Parent is { } currentParent ? (Parent: meta.Entry(currentParent), Name: current.Name) : Target(meta, area.Id, path);
            current ??= meta.Child(target.Parent.Id, target.Name);
            if (createOnly && current is not null) throw new StoragePathOccupiedException();
            if (file is not null && Select(meta, FileEntry(current!).Id, null).Id != basis) throw new StorageWriteConflictException();
            minimum = privileged ? 1 : meta.Policy(area, current?.Id ?? target.Parent.Id).Minimum;
            priority = prioritized ? StoragePriority.System : meta.Priority(area.Id, current?.Id ?? target.Parent.Id);
            if (peers.Length + 1 < minimum) throw new IOException($"Политика требует устойчивого размещения на {minimum} узлах.");
            if (current is not null) basis = Select(meta, FileEntry(current).Id, basis).Id;
            else if (basis is not null) throw new FileNotFoundException("Файл для базовой версии не найден.");
            var pending = new StorageDraft(Guid.NewGuid(), area.Id, target.Parent.Id, current?.Id, target.Name, basis);
            meta.Start(pending);
            return pending;
        }, access);
        try
        {
            using var placement = blocks.BeginFile(data, component?.Size);
            using var digest = component is null ? null : IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var size = 0L;
            var batch = new List<StorageExtent>(32);
            await foreach (var bytes in StorageChunker.Split(data, token))
            {
                var block = StorageBlockFile.Identify(draft.Area, bytes);
                size = checked(size + bytes.Length);
                if (component is not null && size > component.Size) throw new IOException("Размер компонента PNT превышает подписанный.");
                digest?.AppendData(bytes);
                await Place(draft, block, bytes, peers, minimum, network, token, placement, priority, access);
                placement.Advance(bytes.Length);
                batch.Add(new(size - bytes.Length, bytes.Length, block.Hash));
                if (batch.Count < 32) continue;
                Change(meta => { meta.Stage(draft.Id, batch); return true; }, access);
                batch.Clear();
            }
            if (component is not null && (size != component.Size || Convert.ToHexStringLower(digest!.GetHashAndReset()) != component.Sha256))
                throw new IOException("Компонент PNT не совпадает с подписанным манифестом.");
            token.ThrowIfCancellationRequested();
            return Change(meta =>
            {
                checkAuthority?.Invoke();
                meta.Stage(draft.Id, batch);
                if (createOnly && meta.Child(draft.Parent, draft.Name) is not null)
                    throw new IOException("Путь назначения заняли во время импорта.");
                // The open handle identifies the file even across a concurrent rename or deletion.
                var entry = draft.File is { } id ? meta.Entry(id) :
                    meta.Child(Folder(meta.Entry(draft.Parent)).Id, draft.Name) ??
                    NewFile(meta, draft.Area, draft.Parent, draft.Name);
                if (requireLive && entry.Deleted) throw new FileNotFoundException("Файл PNT Storage был удалён.");
                if (file is not null && Select(meta, entry.Id, null).Id != draft.Base) throw new StorageWriteConflictException();
                if (!privileged && meta.Policy(meta.Area(name), entry.Id).Minimum > minimum)
                    throw new IOException("Политика изменилась во время записи. Повторите публикацию.");
                var current = !preserveCurrent || !meta.Versions(entry.Id).Any(version => version.Head);
                var version = meta.Publish(FileEntry(entry).Id, draft.Area, draft.Id, size, node,
                    current && draft.Base is { } parent ? [parent] : [], current);
                if (component is not null && (path.StartsWith(DistributionRoot, StringComparison.Ordinal) ||
                    WebBundle.IsName(component.Name) && path.StartsWith(WebBundle.StorageRoot, StringComparison.Ordinal)))
                    meta.RecordDistribution(path, component);
                if (prioritized) meta.MarkSystemPriority(entry);
                meta.RecordVersion(draft.Area, version, identity);
                return version;
            }, access);
        }
        catch
        {
            // Cleanup must not replace the original error (for example ENOSPC).
            try { Change(meta => { meta.Abandon(draft.Id); return true; }, WriteAccess.Internal); }
            catch (Microsoft.Data.Sqlite.SqliteException) { }
            throw;
        }
    }

    StorageEntry NewFile(StorageMetadata meta, Guid area, Guid parent, string name)
    {
        var entry = meta.Insert(area, parent, name, false);
        meta.RecordCreatedPriority(entry, identity);
        meta.RecordEntry(entry, identity);
        meta.ReconcileIfShared(area, identity);
        return meta.Entry(entry.Id);
    }

    internal StorageVersion Copy(string name, string from, string to, Guid? version, CancellationToken token)
    {
        var read = Open(name, from, version);
        Verify(read, token);
        return PublishCopy(name, to, read.Version, false);
    }

    internal StorageVersion Restore(string name, Guid version, string path, CancellationToken token)
    {
        var read = OpenForRestore(name, version);
        Verify(read, token);
        return PublishCopy(name, path, read.Version, true);
    }

    internal async Task<StorageVersion> RestoreDistributed(string name, Guid version, string path, StorageNetwork network, CancellationToken token)
    {
        var read = OpenForRestore(name, version);
        await using var input = new StorageInput(ReadDistributed(read, 0, null, network, token));
        return await Write(name, path, input, null, token, network);
    }

    StorageRead OpenForRestore(string name, Guid version) => ReadMetadata(meta =>
    {
        var area = Writable(meta, name);
        var source = meta.Version(version);
        if (meta.Entry(source.File).Area != area.Id) throw new IOException("Версия относится к другой области.");
        meta.Verify(area.Id, source);
        return new StorageRead(area.Id, source);
    });

    void Verify(StorageRead read, CancellationToken token)
    {
        foreach (var _ in Read(read, 0, null, token)) { }
    }

    StorageVersion PublishCopy(string name, string to, StorageVersion source, bool restore) => Change(meta =>
    {
        var area = Writable(meta, name);
        var target = Target(meta, area.Id, to);
        var entry = meta.Child(target.Parent.Id, target.Name);
        RequireLocalPlacement(meta.Policy(area, entry?.Id ?? target.Parent.Id));
        if (entry is not null && !restore) throw new IOException("Путь назначения уже занят.");
        entry ??= NewFile(meta, area.Id, target.Parent.Id, target.Name);
        var current = meta.Versions(FileEntry(entry).Id).Where(value => value.Head).Select(value => value.Id).ToArray();
        if (current.Length > 1) throw new IOException("Сначала укажите, как разрешить конфликт в файле назначения.");
        var version = meta.PublishCopy(entry, source, node, current);
        meta.RecordVersion(area.Id, version, identity);
        return version;
    });

    sealed record Resolution(StorageArea Area, StorageEntry File, StorageEntry Parent, string Name, StorageVersion Source,
        Guid[] Heads, StoragePolicy Policy, int Minimum, StoragePriority Priority);

    internal StorageVersion Resolve(string name, string path, Guid? chosen, CancellationToken token) =>
        ResolveDistributed(name, path, chosen, null, token).GetAwaiter().GetResult();

    internal async Task<StorageVersion> ResolveDistributed(string name, string path, Guid? chosen, StorageNetwork? network,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var parts = StoragePath.Parse(path);
        var (resolution, draft, peers) = Change(meta =>
        {
            var plan = FindResolution(meta, name, parts, chosen);
            meta.Verify(plan.Area.Id, plan.Source);
            var targets = network is null ? [] : meta.SyncTargets().Where(peer => peer.Area == plan.Area.Id && peer.Node != node).ToArray();
            if (targets.Length + 1 < plan.Minimum)
                throw new IOException($"Политика требует устойчивого размещения на {plan.Minimum} узлах.");
            var pending = new StorageDraft(Guid.NewGuid(), plan.Area.Id, plan.Parent.Id, plan.File.Id, plan.Name, plan.Source.Id);
            meta.Start(pending);
            return (plan, pending, targets);
        });
        try
        {
            using var placement = blocks.BeginFile(Stream.Null, resolution.Source.Size);
            var batch = new List<StorageExtent>(32);
            var read = new StorageRead(resolution.Area.Id, resolution.Source);
            long offset = 0;
            await foreach (var part in ReadDistributed(read, 0, null, network, token))
            {
                var bytes = part.ToArray();
                var block = StorageBlockFile.Identify(draft.Area, bytes);
                await Place(draft, block, bytes, peers, resolution.Minimum, network, token, placement, resolution.Priority, WriteAccess.User);
                placement.Advance(bytes.Length);
                batch.Add(new(offset, bytes.Length, block.Hash));
                offset = checked(offset + bytes.Length);
                if (batch.Count < 32) continue;
                Change(meta => { meta.Stage(draft.Id, batch); return true; });
                batch.Clear();
            }
            token.ThrowIfCancellationRequested();
            return Change(meta =>
            {
                var latest = FindResolution(meta, name, parts, chosen);
                if (latest.File.Id != resolution.File.Id || latest.File.Deleted != resolution.File.Deleted ||
                    latest.Parent.Id != resolution.Parent.Id || latest.Source.Id != resolution.Source.Id ||
                    !latest.Heads.SequenceEqual(resolution.Heads)) throw new StorageWriteConflictException();
                if (latest.Minimum > resolution.Minimum)
                    throw new IOException("Политика изменилась во время разрешения конфликта. Повторите операцию.");
                var entry = latest.File;
                if (entry.Deleted)
                {
                    // Deletions remain permanent for the old entry ID, including on older peers.
                    entry = NewFile(meta, draft.Area, latest.Parent.Id, latest.Name);
                    if (meta.Priority(draft.Area, entry.Id) != latest.Priority)
                        meta.SetPriority(entry, latest.Priority, recursive: false, identity);
                    if (latest.Policy.Root == latest.File.Id)
                        meta.PolicySet(entry.Id, latest.Policy);
                }
                meta.Stage(draft.Id, batch);
                var version = meta.Publish(entry.Id, draft.Area, draft.Id, resolution.Source.Size, node, latest.Heads);
                meta.RecordVersion(draft.Area, version, identity);
                return version;
            });
        }
        catch
        {
            try { Change(meta => { meta.Abandon(draft.Id); return true; }, WriteAccess.Internal); }
            catch (Microsoft.Data.Sqlite.SqliteException) { }
            throw;
        }
    }

    static Resolution FindResolution(StorageMetadata meta, string name, string[] path, Guid? chosen)
    {
        var area = Writable(meta, name);
        if (path.Length == 0) throw new IOException("Укажите путь к файлу PNT Storage.");
        var parent = Folder(meta.Resolve(area.Id, path[..^1]));
        var occupant = meta.Child(parent.Id, path[^1]);
        var requested = chosen is { } selected ? meta.Version(selected) : null;
        var entry = FileEntry(requested is null ? occupant ?? throw new FileNotFoundException("Укажите --use с ID версии удалённого файла.") :
            meta.Entry(requested.File));
        if (entry.Area != area.Id || !AtResolutionPath(meta, area.Id, entry, path))
            throw new FileNotFoundException("Версия относится к другому файлу.");
        if (occupant is not null && occupant.Id != entry.Id) throw new StoragePathOccupiedException();
        var heads = meta.Versions(entry.Id).Where(version => version.Head).OrderBy(version => version.Id).ToArray();
        if (entry.Deleted ? !meta.HasDeletionConflict(entry.Id) : heads.Length < 2 || requested is not null && !requested.Head)
            throw new IOException("У указанного файла нет открытого конфликта с выбранной версией.");
        if (heads.Length > StorageJournal.ParentLimit)
            throw new IOException("Слишком много конфликтующих версий PNT Storage для одного разрешения.");
        if (requested is null && !meta.SameVersionContents(heads))
            throw new IOException("Укажите --use с ID одной из текущих конфликтующих версий.");
        var policy = meta.Policy(area, entry.Id);
        var minimum = entry.Deleted ? Math.Max(policy.Minimum, meta.Policy(area, parent.Id).Minimum) : policy.Minimum;
        return new(area, entry, parent, path[^1], requested ?? heads[0], heads.Select(head => head.Id).ToArray(), policy,
            minimum, meta.Priority(area.Id, entry.Id));
    }

    static bool AtResolutionPath(StorageMetadata meta, Guid area, StorageEntry entry, string[] path)
    {
        for (var index = path.Length - 1; index >= 0; index--)
        {
            if (entry.Parent is not { } parent || StoragePath.Key(entry.Name) != StoragePath.Key(path[index])) return false;
            entry = meta.Entry(parent);
        }
        return entry.Id == area;
    }
}
