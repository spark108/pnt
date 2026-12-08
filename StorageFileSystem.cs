namespace Pnt;

internal record StorageFileInfo(StorageEntry Entry, StorageVersion[] Heads);
internal record StorageRead(Guid Area, StorageVersion Version);

internal sealed class StorageFileSystem
{
    readonly StorageBlockStore blocks;
    readonly string node;

    internal StorageFileSystem(StorageBlockStore blocks, string node)
    {
        this.blocks = blocks;
        this.node = node;
        Change(meta => { meta.Initialize(); return true; });
    }

    T ReadMetadata<T>(Func<StorageMetadata, T> operation) => blocks.Metadata(index => operation(new StorageMetadata(index)));
    T Change<T>(Func<StorageMetadata, T> operation) => blocks.Metadata(index =>
    {
        using var transaction = index.Begin();
        var result = operation(new StorageMetadata(index, transaction));
        transaction.Commit();
        return result;
    });

    internal StorageArea[] Areas() => ReadMetadata(meta => meta.Areas());
    internal StorageArea Area(string name) => ReadMetadata(meta => meta.Area(name));

    internal void AllowPeer(string peer, string area, bool allowed)
    {
        if (peer.Length != 16 || !peer.All(Uri.IsHexDigit)) throw new ArgumentException("Укажите ID узла PNT.");
        Change(meta => { meta.AllowPeer(peer.ToLowerInvariant(), meta.Area(area).Id, allowed); return true; });
    }

    internal string[] Peers(string? area = null) => ReadMetadata(meta => meta.Peers(area));
    internal StorageArea[] AreasFor(string peer) => ReadMetadata(meta => meta.AreasFor(peer));

    internal byte[] OpenBlock(string peer, Guid area, Guid version, string hash, CancellationToken token)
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
        var bytes = blocks.Read(block, token);
        if (bytes.Length != expected) throw new InvalidDataException("Длина блока не соответствует версии.");
        return bytes;
    }

    internal StorageArea CreateArea(string name, string policy)
    {
        name = StoragePath.Name(name);
        if (policy is not ("capacity" or "balanced" or "protected" or "strict"))
            throw new ArgumentException("Неизвестная политика PNT Storage.");
        return Change(meta =>
        {
            if (meta.Areas().Any(area => StoragePath.Key(area.Name) == StoragePath.Key(name)))
                throw new IOException("Область с таким именем уже существует.");
            var area = new StorageArea(Guid.NewGuid(), name, policy, false);
            meta.AddArea(area);
            return area;
        });
    }

    internal void RemoveArea(string name) => Change(meta => { meta.RemoveArea(meta.Area(name)); return true; });

    static StorageArea Writable(StorageMetadata meta, string name)
    {
        var area = meta.Area(name);
        if (area.Id == StorageMetadata.SystemArea) throw new UnauthorizedAccessException("Запись в system зарезервирована за службой PNT.");
        return area;
    }

    static void RequireLocalPlacement(StorageArea area)
    {
        if (area.Policy == "strict")
            throw new IOException("Для публикации в области Strict нужны подтверждения реплик.");
    }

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
        new(entry, entry.Directory ? [] : meta.Versions(entry.Id).Where(version => version.Head).ToArray());

    internal StorageFileInfo[] List(string area, string path) => ReadMetadata(meta =>
        meta.Children(Folder(meta.Resolve(meta.Area(area).Id, StoragePath.Parse(path))).Id).Select(entry => Info(meta, entry)).ToArray());

    internal StorageFileInfo Stat(string area, string path) =>
        ReadMetadata(meta => Info(meta, meta.Resolve(meta.Area(area).Id, StoragePath.Parse(path))));

    internal StorageEntry Mkdir(string name, string path) => Change(meta =>
    {
        var area = Writable(meta, name);
        var target = Target(meta, area.Id, path);
        if (meta.Child(target.Parent.Id, target.Name) is not null) throw new IOException("Путь PNT Storage уже занят.");
        return meta.Insert(area.Id, target.Parent.Id, target.Name, true);
    });

    internal StorageEntry Move(string name, string from, string to) => Change(meta =>
    {
        var area = Writable(meta, name);
        var source = meta.Resolve(area.Id, StoragePath.Parse(from));
        if (source.Parent is null) throw new IOException("Корень области PNT Storage защищён.");
        var target = Target(meta, area.Id, to);
        if (meta.Child(target.Parent.Id, target.Name) is { } exists && exists.Id != source.Id)
            throw new IOException("Путь назначения уже занят.");
        for (Guid? ancestor = target.Parent.Id; ancestor is { } id; ancestor = meta.Entry(id).Parent)
            if (id == source.Id) throw new IOException("Перемещение создало бы цикл каталогов.");
        meta.Move(source, target.Parent.Id, target.Name);
        return source with { Parent = target.Parent.Id, Name = target.Name };
    });

    internal void Remove(string name, string path, bool recursive) => Change(meta =>
    {
        var area = Writable(meta, name);
        var entry = meta.Resolve(area.Id, StoragePath.Parse(path));
        if (entry.Parent is null) throw new IOException("Корень области PNT Storage защищён.");
        meta.Delete(entry, recursive);
        return true;
    });

    internal StorageVersion[] Versions(string area, string path, bool deleted) => ReadMetadata(meta =>
        meta.Versions(FileEntry(meta.Resolve(meta.Area(area).Id, StoragePath.Parse(path), deleted)).Id));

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

    internal StorageRead Open(string name, string path, Guid? version = null) => ReadMetadata(meta =>
    {
        var area = meta.Area(name);
        var entry = FileEntry(meta.Resolve(area.Id, StoragePath.Parse(path)));
        var value = Select(meta, entry.Id, version);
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
        foreach (var (extent, start, count) in Range(read, offset, length, token))
            yield return Slice(blocks.Read(new(read.Area, extent.Hash), token), extent.Length, start, count);
    }

    internal async IAsyncEnumerable<ReadOnlyMemory<byte>> ReadDistributed(StorageRead read, long offset, long? length,
        StorageNetwork? network, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken token)
    {
        string[]? peers = null;
        foreach (var (extent, start, count) in Range(read, offset, length, token))
        {
            byte[] bytes;
            try { bytes = blocks.Read(new(read.Area, extent.Hash), token); }
            catch (Exception e) when (network is not null && e is IOException or InvalidDataException)
            {
                peers ??= ReadMetadata(meta => meta.Peers(read.Area));
                if (peers.Length == 0) throw;
                bytes = await network.FindBlock(peers, read.Area, read.Version.Id, extent, token);
            }
            yield return Slice(bytes, extent.Length, start, count);
        }
    }

    static ReadOnlyMemory<byte> Slice(byte[] bytes, int length, int start, int count) => bytes.Length == length
        ? bytes.AsMemory(start, count) : throw new InvalidDataException("Длина блока не совпадает с манифестом.");

    internal async Task<StorageVersion> Write(string name, string path, Stream data, Guid? basis, CancellationToken token)
    {
        var draft = Change(meta =>
        {
            var area = Writable(meta, name);
            RequireLocalPlacement(area);
            var target = Target(meta, area.Id, path);
            var current = meta.Child(target.Parent.Id, target.Name);
            if (current is not null) basis = Select(meta, FileEntry(current).Id, basis).Id;
            else if (basis is not null) throw new FileNotFoundException("Файл для базовой версии не найден.");
            var pending = new StorageDraft(Guid.NewGuid(), area.Id, target.Parent.Id, current?.Id, target.Name, basis);
            meta.Start(pending);
            return pending;
        });
        try
        {
            var size = 0L;
            var batch = new List<StorageExtent>(32);
            await foreach (var block in blocks.PutStream(draft.Area, data, token))
            {
                batch.Add(new(size, block.Size, block.Block.Hash));
                size = checked(size + block.Size);
                if (batch.Count < 32) continue;
                Change(meta => { meta.Stage(draft.Id, batch); return true; });
                batch.Clear();
            }
            token.ThrowIfCancellationRequested();
            return Change(meta =>
            {
                meta.Stage(draft.Id, batch);
                // The open handle identifies the file even across a concurrent rename or deletion.
                var entry = draft.File is { } id ? meta.Entry(id) :
                    meta.Child(Folder(meta.Entry(draft.Parent)).Id, draft.Name) ??
                    meta.Insert(draft.Area, draft.Parent, draft.Name, false);
                return meta.Publish(FileEntry(entry).Id, draft.Area, draft.Id, size, node,
                    draft.Base is { } parent ? [parent] : []);
            });
        }
        catch
        {
            // Cleanup must not replace the original error (for example ENOSPC).
            try { Change(meta => { meta.Abandon(draft.Id); return true; }); }
            catch (Microsoft.Data.Sqlite.SqliteException) { }
            throw;
        }
    }

    internal StorageVersion Copy(string name, string from, string to, Guid? version, CancellationToken token)
    {
        var read = Open(name, from, version);
        Verify(read, token);
        return PublishCopy(name, to, read.Version, false);
    }

    internal StorageVersion Restore(string name, Guid version, string path, CancellationToken token)
    {
        var read = ReadMetadata(meta =>
        {
            var area = Writable(meta, name);
            var source = meta.Version(version);
            if (meta.Entry(source.File).Area != area.Id) throw new IOException("Версия относится к другой области.");
            meta.Verify(area.Id, source);
            return new StorageRead(area.Id, source);
        });
        Verify(read, token);
        return PublishCopy(name, path, read.Version, true);
    }

    void Verify(StorageRead read, CancellationToken token)
    {
        foreach (var _ in Read(read, 0, null, token)) { }
    }

    StorageVersion PublishCopy(string name, string to, StorageVersion source, bool restore) => Change(meta =>
    {
        var area = Writable(meta, name);
        RequireLocalPlacement(area);
        var target = Target(meta, area.Id, to);
        var entry = meta.Child(target.Parent.Id, target.Name);
        if (entry is not null && !restore) throw new IOException("Путь назначения уже занят.");
        entry ??= meta.Insert(area.Id, target.Parent.Id, target.Name, false);
        var current = meta.Versions(FileEntry(entry).Id).Where(value => value.Head).Select(value => value.Id).ToArray();
        if (current.Length > 1) throw new IOException("Сначала укажите, как разрешить конфликт в файле назначения.");
        return meta.PublishCopy(entry, source, node, current);
    });

    internal StorageVersion Resolve(string name, string path, Guid chosen, CancellationToken token)
    {
        var read = Open(name, path, chosen);
        Verify(read, token);
        return Change(meta =>
        {
            var area = Writable(meta, name);
            RequireLocalPlacement(area);
            var entry = FileEntry(meta.Resolve(area.Id, StoragePath.Parse(path)));
            var heads = meta.Versions(entry.Id).Where(value => value.Head).Select(value => value.Id).Order().ToArray();
            if (heads.Length < 2 || !heads.Contains(chosen))
                throw new IOException("Выберите одну из текущих конфликтующих версий.");
            return meta.PublishCopy(entry, Select(meta, entry.Id, chosen), node, heads);
        });
    }
}
