using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Pnt;

sealed partial class ComponentCache
{
    readonly ConcurrentDictionary<string, (string Path, long Size)> storedComponents = new(StringComparer.Ordinal);
    StorageControl? storage;
    int catalogPeer;

    internal void BindStorage(StorageControl core) => storage = core;

    internal ComponentCache CreateTransfer(string? workspaceParent = null)
    {
        var transfer = new ComponentCache(db, certificate, workspaceParent: workspaceParent);
        if (storage is { } core) transfer.BindStorage(core);
        return transfer;
    }

    static string LegacyBlob(string sha) => Path.Combine(LegacyDirectory, sha + ".blob");
    static long LegacySize(string sha) => new FileInfo(LegacyBlob(sha)) is { Exists: true, LinkTarget: null } file ? file.Length : 0;

    CachedComponent Sign(string name, string hash, long size)
    {
        using var key = certificate.GetECDsaPrivateKey() ?? throw new IOException("Сертификат узла не позволяет подписать дистрибутив PNT.");
        var component = new CachedComponent(name, hash, size, self, certificate.RawData, []);
        return component with { Signature = key.SignData(Payload(component), HashAlgorithmName.SHA256) };
    }

    async Task Commit(CachedComponent component, CancellationToken token)
    {
        if (!UsesStorage) { StoreManifest(component); return; }
        await using var file = Open(Blob(component.Sha256));
        await CommitToStorage(component, file, token);
    }

    async Task CommitDownloaded(CachedComponent component, CancellationToken token)
    {
        try { await Commit(component, token); }
        catch (IOException error) when (UsesStorage && !token.IsCancellationRequested)
        {
            // The trusted source retains its copy. A read-only node can still stage an update.
            Console.Error.WriteLine("pnt: distribution: " + error.Message);
        }
    }

    async Task CommitToStorage(CachedComponent component, Stream input, CancellationToken token)
    {
        if (!Valid(component)) throw new InvalidDataException("Недействительная подпись дистрибутива PNT.");
        if (storage is { } core)
            await core.StoreDistribution(component, input, token);
        else await StorageControl.PutDistribution(App.Dir, certificate, component, input, token);
    }

    StorageDistributionEntry? ServedDistribution(string? name, string? sha)
    {
        if (!UsesStorage || storage is not { } core || !core.IsConfigured) return null;
        var entry = core.UseFiles(files => files.Distribution(name, sha), CancellationToken.None);
        return entry is not null && Valid(entry.Manifest) ? entry : null;
    }

    async Task<CachedComponent?> LoadDistribution(string? name, string? sha, long limit, CancellationToken token)
    {
        if (storage is { } core)
        {
            var entry = ServedDistribution(name, sha);
            if (entry is null) return null;
            if (entry.Manifest.Size > limit) throw new IOException("Дистрибутив превышает допустимый размер.");
            if (await IsLocal(entry.Manifest.Sha256, entry.Manifest.Size, token)) return entry.Manifest;
            var target = Blob(entry.Manifest.Sha256);
            var partial = target + ".part";
            try
            {
                await using (var output = new FileStream(partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 128 * 1024, true))
                    await core.UseFilesAsync(async files =>
                    {
                        await files.CopyDistribution(entry, (bytes, ct) => output.WriteAsync(bytes, ct).AsTask(), token);
                        return true;
                    }, token);
                await using (var contents = Open(partial))
                    if (contents.Length != entry.Manifest.Size || Convert.ToHexStringLower(await SHA256.HashDataAsync(contents, token)) != entry.Manifest.Sha256)
                        throw new IOException("Повреждён дистрибутив PNT Storage.");
                File.Move(partial, target, overwrite: true);
                return entry.Manifest;
            }
            finally { File.Delete(partial); }
        }
        return await StorageControl.GetDistribution(App.Dir, certificate, name, sha, async (component, input) =>
        {
            if (!Valid(component) || name is not null && component.Name != name || sha is not null && component.Sha256 != sha)
                throw new InvalidDataException("PNT Storage вернул другой дистрибутив.");
            await Save(input, component.Sha256, component.Size, limit, token);
        }, token);
    }

    async Task<CachedComponent?> TryLoadDistribution(string? name, string? sha, long limit, CancellationToken token)
    {
        try { return await LoadDistribution(name, sha, limit, token); }
        catch (IOException error) when (!token.IsCancellationRequested)
        { Console.Error.WriteLine("pnt: distribution: " + error.Message); return null; }
    }

    internal async Task<Stream> OpenPinned(string sha, long limit, Func<CancellationToken, Task<Stream>> origin, CancellationToken token)
    {
        if (!UsesStorage) return Open(await GetPinned(sha, limit, origin, token));
        using var transfer = CreateTransfer();
        var file = await transfer.GetPinned(sha, limit, origin, token);
        // Windows driver bundles are bounded by limit and must stay seekable for ZipArchive.
        return new MemoryStream(await File.ReadAllBytesAsync(file, token), writable: false);
    }

    internal async Task<(string Hash, Stream Data)?> OpenWebBundle(string name, string? current, CancellationToken token)
    {
        if (!WebBundle.IsName(name) || storage is not { } core) return null;
        if (ServedDistribution(name, null) is { } entry)
        {
            if (entry.Manifest.Sha256 == current) return null;
            if (entry.Manifest.Size > WebBundle.Maximum) throw new InvalidDataException("Комплект веб-панели слишком большой.");
            var data = new MemoryStream((int)entry.Manifest.Size);
            try
            {
                await core.UseFilesAsync(async files =>
                {
                    await files.CopyDistribution(entry, (bytes, ct) => data.WriteAsync(bytes, ct).AsTask(), token);
                    return true;
                }, token);
                data.Position = 0;
                return (entry.Manifest.Sha256, data);
            }
            catch { data.Dispose(); throw; }
        }
        (CachedComponent Manifest, byte[] Bytes)? downloaded = null;
        var hash = await Find(name, null, WebBundle.Maximum, token, async (stream, offer, ct) =>
        {
            var contents = new byte[checked((int)offer.Size)];
            await stream.ReadExactlyAsync(contents, ct);
            if (Convert.ToHexStringLower(SHA256.HashData(contents)) != offer.Sha256)
                throw new IOException("Контрольная сумма веб-панели PNT не совпала.");
            downloaded = (offer.Component!, contents);
        });
        if (hash is null || downloaded is not { } web) return null;
        using (var input = new MemoryStream(web.Bytes, writable: false))
        {
            try { await CommitToStorage(web.Manifest, input, token); }
            catch (IOException error) when (!token.IsCancellationRequested)
            { Console.Error.WriteLine("pnt: distribution: " + error.Message); }
        }
        return hash == current ? null : (hash, new MemoryStream(web.Bytes, writable: false));
    }

    async Task<bool> ImportLegacy(CachedComponent component, CancellationToken token)
    {
        var part = LegacyBlob(component.Sha256);
        if (LegacySize(component.Sha256) != component.Size) return false;
        await using var input = Open(part);
        await Save(input, component.Sha256, component.Size, MaxSize, token);
        await CommitDownloaded(component, token);
        return true;
    }

    internal async Task MaintainStorage(CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(45));
            while (await timer.WaitForNextTickAsync(token))
            {
                try
                {
                    if (UsesStorage)
                    {
                        await MigrateDistribution(token);
                        await CloneDistribution(token);
                    }
                    else await MirrorBootstrappingComponents(token);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
                { Console.Error.WriteLine("pnt: Storage components: " + error.Message); }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal async Task<bool> CloneDistribution(CancellationToken token)
    {
        if (storage is not { IsConfigured: true } core || db.Get("cluster") is null || db.Get("left") == "1" ||
            db.Self()?.Removed != false || !CanWriteSystem(core, token)) return false;
        var members = db.Nodes().Where(member => !member.Removed).Select(member => member.Id).Order(StringComparer.Ordinal).ToArray();
        var peers = members.Where(member => member != self).ToArray();
        if (peers.Length == 0) return false;
        var source = peers[catalogPeer++ % peers.Length];
        CachedComponent[]? catalog;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(8));
            using var peer = await routes.Connect(source, cancellation: deadline.Token);
            var request = await RouteTransport.SendTask(peer, new Message(Catalog, self, Target: source)).WaitAsync(deadline.Token);
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(5), deadline.Token);
            catalog = reply.Type == Catalog ? reply.StoreData?.Deserialize<CachedComponent[]>(App.Json) : null;
        }
        catch (Exception error) when (!token.IsCancellationRequested && error is IOException or TimeoutException or
            OperationCanceledException or System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException or JsonException)
        { return false; }
        if (catalog is not { Length: > 0 and <= 24 }) return false;
        foreach (var component in catalog.OrderByDescending(component => StorageFileSystem.SystemPriorityComponent(component.Name)))
        {
            if (!Valid(component) || ServedDistribution(component.Name, component.Sha256) is not null) continue;
            var replicas = members.OrderByDescending(member => ReplicaScore(component.Sha256, member), StringComparer.Ordinal).Take(2);
            if (!replicas.Contains(self)) continue;
            using var transfer = new ComponentCache(db, certificate);
            transfer.BindStorage(core);
            return await transfer.Find(component.Name, component.Sha256, MaxSize, token) is not null &&
                ServedDistribution(component.Name, component.Sha256) is not null;
        }
        return false;
    }

    static string ReplicaScore(string hash, string member) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(hash + member)));

    internal async Task<int> MigrateDistribution(CancellationToken token, string? previousDirectory = null)
    {
        var source = previousDirectory ?? LegacyDirectory;
        if (!UsesStorage || storage is not { IsConfigured: true } core ||
            new DirectoryInfo(source) is not { Exists: true, LinkTarget: null } ||
            !CanWriteSystem(core, token)) return 0;
        var named = new Dictionary<string, List<(string Path, CachedComponent Component)>>(StringComparer.Ordinal);
        foreach (var file in Directory.EnumerateFiles(source, "*.json"))
        {
            token.ThrowIfCancellationRequested();
            if (new FileInfo(file) is not { Length: > 0 and <= 16384, LinkTarget: null }) continue;
            CachedComponent? manifest;
            try { manifest = JsonSerializer.Deserialize<CachedComponent>(await File.ReadAllBytesAsync(file, token), App.Json); }
            catch (JsonException) { continue; }
            if (manifest is null || !Valid(manifest) || file != ManifestPath(source, manifest.Name)) continue;
            if (!named.TryGetValue(manifest.Sha256, out var aliases)) named[manifest.Sha256] = aliases = [];
            aliases.Add((file, manifest));
        }
        var count = 0;
        foreach (var file in Directory.EnumerateFiles(source, "*.blob"))
        {
            token.ThrowIfCancellationRequested();
            var hash = Path.GetFileNameWithoutExtension(file);
            if (!HashIsValid(hash) || new FileInfo(file) is not { Exists: true, LinkTarget: null } original || !SizeIsValid(original.Length)) continue;
            var aliases = named.GetValueOrDefault(hash) ?? [];
            CachedComponent[] manifests = aliases.Count > 0 ? aliases.Select(alias => alias.Component).ToArray()
                : [Sign("sha256-" + hash, hash, original.Length)];
            foreach (var manifest in manifests)
            {
                await using var input = Open(file);
                if (input.Length != manifest.Size || Convert.ToHexStringLower(await SHA256.HashDataAsync(input, token)) != hash)
                    throw new InvalidDataException("Повреждён исходный дистрибутив PNT; копия оставлена на диске.");
                input.Position = 0;
                await CommitToStorage(manifest, input, token);
                var stored = ServedDistribution(manifest.Name, hash) ?? throw new IOException("Не удалось подтвердить перенос дистрибутива.");
                using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await core.UseFilesAsync(async files =>
                {
                    await files.CopyDistribution(stored, (bytes, _) => { digest.AppendData(bytes.Span); return Task.CompletedTask; }, token);
                    return true;
                }, token);
                if (Convert.ToHexStringLower(digest.GetHashAndReset()) != hash)
                    throw new IOException("Проверка перенесённого дистрибутива не пройдена; исходная копия сохранена.");
            }
            File.Delete(file);
            foreach (var alias in aliases) File.Delete(alias.Path);
            if (++count >= 2) break;
        }
        return count;
    }

    internal async Task<int> MirrorBootstrappingComponents(CancellationToken token)
    {
        if (storage is not { IsConfigured: true } core || !Directory.Exists(DirectoryPath) || !BootstrapOnly()) return 0;
        if (!CanWriteSystem(core, token)) return 0;
        var count = 0;
        foreach (var path in Directory.EnumerateFiles(DirectoryPath, "*.json"))
        {
            token.ThrowIfCancellationRequested();
            if (new System.IO.FileInfo(path) is not { Length: > 0 and <= 16384, LinkTarget: null }) continue;
            CachedComponent? component;
            try { component = JsonSerializer.Deserialize<CachedComponent>(await File.ReadAllBytesAsync(path, token), App.Json); }
            catch (JsonException) { continue; }
            if (!Valid(component) || !string.Equals(path, Manifest(component!.Name), StringComparison.Ordinal)) continue;
            var destination = StorageFileSystem.DistributionPath(component);
            var legacy = LegacyBootstrapPath(component);
            if (storedComponents.TryGetValue(component.Sha256, out var saved) && (saved.Path == destination || saved.Path == legacy)) continue;
            var mirrored = core.UseFiles(files =>
            {
                foreach (var candidate in new[] { destination, legacy })
                {
                    try { if (files.Open("system", candidate).Version.Size == component.Size) return candidate; }
                    catch (FileNotFoundException) { }
                }
                return null;
            }, token);
            if (mirrored is null)
            {
                if (Size(component.Sha256) != component.Size) continue;
                await using var source = Open(Blob(component.Sha256));
                await core.UseFilesAsync(files => files.StoreBootstrapComponent(destination, component, source, token), token);
                mirrored = destination;
                count++;
            }
            storedComponents[component.Sha256] = (mirrored, component.Size);
            if (count >= 2) break;
        }
        return count;
    }

    // Older offline bootstraps did not record these mirrors in the distribution catalog.
    static string LegacyBootstrapPath(CachedComponent component)
    {
        const string prefix = "pnt-release-";
        var revisionEnd = prefix.Length + 40;
        if (component.Name.StartsWith(prefix, StringComparison.Ordinal) && component.Name.Length > revisionEnd + 1 &&
            component.Name[revisionEnd] == '-' && component.Name.AsSpan(prefix.Length, 40).ToString().All(Uri.IsHexDigit))
            return $"/pnt/releases/{component.Name[prefix.Length..revisionEnd]}/{component.Name[(revisionEnd + 1)..]}";
        return $"/pnt/dependencies/{component.Name}/{component.Sha256}";
    }

    bool BootstrapOnly() => !db.Nodes().Any(node => node.Id != self && !node.Removed);

    long StoredSize(string sha) => UsesStorage ? ServedDistribution(null, sha)?.Manifest.Size ?? 0 :
        storedComponents.TryGetValue(sha, out var mirror) && BootstrapOnly() ? mirror.Size : 0;

    async Task<bool> SendStorageComponent(string sha, Stream connection, Message request, CancellationToken token)
    {
        if (UsesStorage)
        {
            if (storage is not { } distribution || ServedDistribution(null, sha) is not { } entry) return false;
            await distribution.UseFilesAsync(async files =>
            {
                await Peer.Send(connection, new Message("component-data", RequestId: request.RequestId), token);
                await files.CopyDistribution(entry, (bytes, ct) => connection.WriteAsync(bytes, ct).AsTask(), token);
                await connection.FlushAsync(token);
                return true;
            }, token);
            return true;
        }
        if (storage is not { } core || !storedComponents.TryGetValue(sha, out var item) || !BootstrapOnly()) return false;
        var started = false;
        try
        {
            return await core.UseFilesAsync(async files =>
            {
                var read = files.Open("system", item.Path);
                if (read.Version.Size != item.Size) return false;
                using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                foreach (var bytes in files.Read(read, 0, null, token)) digest.AppendData(bytes.Span);
                if (Convert.ToHexStringLower(digest.GetHashAndReset()) != sha) return false;
                started = true;
                await Peer.Send(connection, new Message("component-data", RequestId: request.RequestId), token);
                foreach (var bytes in files.Read(read, 0, null, token)) await connection.WriteAsync(bytes, token);
                await connection.FlushAsync(token);
                return true;
            }, token);
        }
        catch (Exception error) when (!started && error is (IOException or InvalidDataException or UnauthorizedAccessException))
        { return false; }
    }
}
