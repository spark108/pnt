using System.Buffers;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Pnt;

record CachedComponent(string Name, string Sha256, long Size, string Publisher, byte[] Certificate, byte[] Signature);
record ComponentOffer(string Sha256, long Size, CachedComponent? Component);

sealed partial class ComponentCache(Store db, X509Certificate2 certificate, string? directory = null) : IDisposable
{
    internal const string Info = "component-info";
    internal const string Download = "component-download";
    internal const string Catalog = "component-catalog";
    internal const long MaxSize = 2L * 1024 * 1024 * 1024;
    readonly RouteTransport routes = new(db, certificate);
    readonly string self = Certificate.Id(certificate);
    readonly SemaphoreSlim downloads = new(4);
    readonly Lazy<DirectoryInfo> workspace = new(() => Directory.CreateTempSubdirectory("pnt-distribution-"));
    bool UsesStorage => directory is null;
    static string LegacyDirectory => Path.Combine(App.ConfigDir, "components");
    string DirectoryPath => directory ?? workspace.Value.FullName;
    string Blob(string sha) => Path.Combine(DirectoryPath, sha + ".blob");
    string Manifest(string name) => ManifestPath(DirectoryPath, name);
    static string ManifestPath(string folder, string name) =>
        Path.Combine(folder, Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(name))).ToLowerInvariant() + ".json");

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{0,119}$", RegexOptions.CultureInvariant)]
    private static partial Regex ComponentName();

    static bool NameIsValid(string? name) => name is not null && ComponentName().IsMatch(name);
    static bool HashIsValid(string? hash) => hash is { Length: 64 } && hash.All(Uri.IsHexDigit) && hash == hash.ToLowerInvariant();
    static bool SizeIsValid(long size) => size > 0 && size <= MaxSize;

    void Prepare()
    {
        if (UsesStorage) { _ = workspace.Value; return; }
        if (OperatingSystem.IsWindows())
        {
            if (directory is null) ProxyDependency.PrepareWindowsDirectory(DirectoryPath);
            else Directory.CreateDirectory(DirectoryPath);
        }
        else
        {
            var permissions = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(DirectoryPath, permissions);
            if ((File.GetAttributes(DirectoryPath) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Каталог кэша PNT не должен быть ссылкой.");
            File.SetUnixFileMode(DirectoryPath, permissions);
        }
    }

    static byte[] Payload(CachedComponent component) =>
        JsonSerializer.SerializeToUtf8Bytes(new { component.Name, component.Sha256, component.Size, component.Publisher }, App.Json);

    internal bool Valid(CachedComponent? component)
    {
        if (component is null || !NameIsValid(component.Name) || !HashIsValid(component.Sha256) || !SizeIsValid(component.Size) ||
            component.Certificate is not { Length: > 0 and <= 4096 } || component.Signature is not { Length: > 0 and <= 256 }) return false;
        try
        {
            using var signer = X509CertificateLoader.LoadCertificate(component.Certificate);
            if (Certificate.Id(signer) != component.Publisher) return false;
            var fingerprint = Certificate.Fingerprint(signer);
            var member = db.Resolve(component.Publisher);
            if (member?.Cert != fingerprint && (component.Publisher != self || fingerprint != Certificate.Fingerprint(certificate)))
                return false;
            using var key = signer.GetECDsaPublicKey();
            return key?.VerifyData(Payload(component), component.Signature, HashAlgorithmName.SHA256) == true;
        }
        catch (CryptographicException) { return false; }
    }

    CachedComponent? ReadManifest(string name, string? folder = null)
    {
        try
        {
            var path = folder is null ? Manifest(name) : ManifestPath(folder, name);
            if (!File.Exists(path) || new FileInfo(path).Length > 16_384) return null;
            var candidate = JsonSerializer.Deserialize<CachedComponent>(File.ReadAllBytes(path), App.Json);
            return candidate?.Name == name && Valid(candidate) ? candidate : null;
        }
        catch (Exception e) when (e is IOException or JsonException) { return null; }
    }

    static FileStream Open(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
        128 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);

    long Size(string sha)
    {
        var path = Blob(sha);
        return File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0 ? new FileInfo(path).Length : 0;
    }

    async Task<bool> IsLocal(string sha, long? size, CancellationToken token)
    {
        try
        {
            var length = Size(sha);
            if (!SizeIsValid(length) || size is not null && size != length) return false;
            await using var file = Open(Blob(sha));
            return Convert.ToHexString(await SHA256.HashDataAsync(file, token)).Equals(sha, StringComparison.OrdinalIgnoreCase);
        }
        catch (IOException) { return false; }
    }

    async Task<string> Save(Stream input, string? expectedHash, long? length, long limit, CancellationToken token)
    {
        Prepare();
        var partial = Path.Combine(DirectoryPath, Guid.NewGuid().ToString("N") + ".part");
        var buffer = ArrayPool<byte>.Shared.Rent(128 * 1024);
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var received = 0L;
            await using (var output = new FileStream(partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 128 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                while (length is null || received < length)
                {
                    var count = length is null ? buffer.Length : (int)Math.Min(buffer.Length, length.Value - received);
                    var bytes = await input.ReadAsync(buffer.AsMemory(0, count), token);
                    if (bytes == 0) break;
                    received += bytes;
                    if (received > limit) throw new IOException("Компонент превышает допустимый размер.");
                    hash.AppendData(buffer, 0, bytes);
                    await output.WriteAsync(buffer.AsMemory(0, bytes), token);
                }
            }
            if (received == 0 || length is not null && length != received) throw new IOException("Файл компонента получен не полностью.");
            var sha = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
            if (expectedHash is not null && expectedHash != sha) throw new IOException("Контрольная сумма компонента PNT не совпала.");
            File.Move(partial, Blob(sha), overwrite: true);
            return sha;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            File.Delete(partial);
        }
    }

    void StoreManifest(CachedComponent component)
    {
        var path = Manifest(component.Name);
        var partial = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            File.WriteAllBytes(partial, JsonSerializer.SerializeToUtf8Bytes(component, App.Json));
            File.Move(partial, path, overwrite: true);
        }
        finally { File.Delete(partial); }
    }

    internal async Task<CachedComponent> Publish(string name, string file, CancellationToken token, string? expectedHash = null)
    {
        await using var input = Open(file);
        return await Publish(name, input, token, expectedHash);
    }

    internal async Task<CachedComponent> Publish(string name, Stream input, CancellationToken token, string? expectedHash = null)
    {
        if (!NameIsValid(name)) throw new ArgumentException("Недопустимое имя компонента PNT.");
        if (!SizeIsValid(input.Length)) throw new IOException("Недопустимый размер компонента PNT.");
        if (UsesStorage)
        {
            var hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(input, token));
            if (expectedHash is not null && expectedHash != hash) throw new IOException("Контрольная сумма дистрибутива PNT не совпала.");
            var distribution = Sign(name, hash, input.Length);
            input.Position = 0;
            await CommitToStorage(distribution, input, token);
            return distribution;
        }
        var sha = await Save(input, expectedHash, input.Length, MaxSize, token);
        var manifest = Sign(name, sha, input.Length);
        await Commit(manifest, token);
        return manifest;
    }

    internal async Task<string> GetPinned(string sha, long limit,
        Func<CancellationToken, Task<Stream>> origin, CancellationToken token)
    {
        sha = sha.ToLowerInvariant();
        if (!HashIsValid(sha)) throw new ArgumentException("Недопустимая контрольная сумма компонента PNT.");
        if (UsesStorage)
        {
            if (await TryLoadDistribution(null, sha, limit, token) is not null) return Blob(sha);
            var legacySize = LegacySize(sha);
            if (legacySize is > 0 and <= MaxSize && legacySize <= limit &&
                await ImportLegacy(Sign("sha256-" + sha, sha, legacySize), token)) return Blob(sha);
        }
        if (await IsLocal(sha, null, token)) return Blob(sha);
        if (await Find(null, sha, limit, token) is not null) return Blob(sha);
        await using var stream = await origin(token);
        await Save(stream, sha, null, limit, token);
        if (UsesStorage) await Commit(Sign("sha256-" + sha, sha, Size(sha)), token);
        return Blob(sha);
    }

    internal async Task<string?> GetNamed(string name, CancellationToken token)
    {
        if (!NameIsValid(name)) throw new ArgumentException("Недопустимое имя компонента PNT.");
        if (UsesStorage)
        {
            if (await TryLoadDistribution(name, null, MaxSize, token) is { } stored) return Blob(stored.Sha256);
            if (ReadManifest(name, LegacyDirectory) is { } legacy && await ImportLegacy(legacy, token)) return Blob(legacy.Sha256);
        }
        if (ReadManifest(name) is { } local && await IsLocal(local.Sha256, local.Size, token)) return Blob(local.Sha256);
        return await Find(name, null, MaxSize, token) is { } remote ? Blob(remote) : null;
    }

    async Task<string?> Find(string? name, string? sha, long limit, CancellationToken token,
        Func<Stream, ComponentOffer, CancellationToken, Task>? receive = null)
    {
        if (db.Get("cluster") is null || db.Self()?.Removed != false || db.Get("left") == "1") return null;
        using var search = CancellationTokenSource.CreateLinkedTokenSource(token);
        search.CancelAfter(TimeSpan.FromSeconds(15));
        using var parallel = new SemaphoreSlim(8);
        var nodes = db.Nodes().Where(node => !node.Removed && node.Id != self).ToArray();
        async Task<(Node Node, ComponentOffer? Offer)> Locate(Node node)
        {
            try
            {
                await parallel.WaitAsync(search.Token);
                try
                {
                    using var peer = await routes.Connect(node.Id, cancellation: search.Token);
                    var request = await RouteTransport.SendTask(peer, new Message(Info, self, Name: name, Target: node.Id, Host: sha))
                        .WaitAsync(search.Token);
                    var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(3), search.Token);
                    return (node, reply.Type == "component-offer" ? reply.StoreData?.Deserialize<ComponentOffer>(App.Json) : null);
                }
                finally { parallel.Release(); }
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or TimeoutException or AuthenticationException or JsonException)
            { return (node, null); }
        }

        var pending = nodes.Select(Locate).ToList();
        try
        {
            while (pending.Count != 0)
            {
                var finished = await Task.WhenAny(pending);
                pending.Remove(finished);
                var (node, offer) = await finished;
                token.ThrowIfCancellationRequested();
                if (offer is null || !HashIsValid(offer.Sha256) || !SizeIsValid(offer.Size) || offer.Size > limit ||
                    sha is not null && offer.Sha256 != sha) continue;
                var manifest = offer.Component;
                if (name is not null && (!Valid(manifest) || manifest!.Name != name || manifest.Sha256 != offer.Sha256 || manifest.Size != offer.Size))
                    continue;
                try
                {
                    if (receive is not null || !await IsLocal(offer.Sha256, offer.Size, token))
                    {
                        using var transfer = CancellationTokenSource.CreateLinkedTokenSource(token);
                        transfer.CancelAfter(TimeSpan.FromMinutes(5));
                        using var peer = await routes.Connect(node.Id, cancellation: transfer.Token);
                        var request = await RouteTransport.SendTask(peer, new Message(Download, self, Target: node.Id, Host: offer.Sha256))
                            .WaitAsync(transfer.Token);
                        var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), transfer.Token);
                        if (reply.Type != "component-data") continue;
                        if (receive is not null)
                        {
                            await receive(peer.Stream, offer, transfer.Token);
                            return offer.Sha256;
                        }
                        await Save(peer.Stream, offer.Sha256, offer.Size, limit, transfer.Token);
                    }
                    if (manifest is not null && name is not null) await CommitDownloaded(manifest, token);
                    else if (UsesStorage) await CommitDownloaded(Sign("sha256-" + offer.Sha256, offer.Sha256, offer.Size), token);
                    return offer.Sha256;
                }
                catch (Exception e) when (!token.IsCancellationRequested &&
                    e is IOException or SocketException or OperationCanceledException or TimeoutException or AuthenticationException)
                { Console.Error.WriteLine($"pnt: cache: {node.Id}: {e.Message}"); }
            }
            return null;
        }
        finally
        {
            search.Cancel();
            await Task.WhenAll(pending);
        }
    }

    internal async Task Serve(Stream stream, Message request, CancellationToken token)
    {
        if (request.Type == DistributionHint)
        {
            AcceptDistributionHint(request);
            await Peer.Send(stream, new Message(DistributionHint, RequestId: request.RequestId), token);
            return;
        }
        if (request.Type == Catalog && UsesStorage && storage is { IsConfigured: true } core)
        {
            var catalog = core.UseFiles(files => files.DistributionCatalog(), token).Where(component => Valid(component)).ToArray();
            await Peer.Send(stream, new Message(Catalog, RequestId: request.RequestId,
                StoreData: JsonSerializer.SerializeToElement(catalog, App.Json)), token);
            return;
        }
        if (request.Type == Info)
        {
            var component = NameIsValid(request.Name) ? ServedDistribution(request.Name, null)?.Manifest ??
                ReadManifest(request.Name!, UsesStorage ? LegacyDirectory : null) : null;
            var sha = component?.Sha256 ?? request.Host;
            var size = HashIsValid(sha) ? StoredSize(sha!) : 0;
            if (size == 0 && HashIsValid(sha)) size = UsesStorage ? LegacySize(sha!) : Size(sha!);
            if (SizeIsValid(size) && (component is null || component.Size == size))
            {
                await Peer.Send(stream, new Message("component-offer", RequestId: request.RequestId,
                    StoreData: JsonSerializer.SerializeToElement(new ComponentOffer(sha!, size, component), App.Json)), token);
                return;
            }
        }
        else if (HashIsValid(request.Host) && await downloads.WaitAsync(0, token))
        {
            try
            {
                using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
                lifetime.CancelAfter(TimeSpan.FromMinutes(5));
                if (await SendStorageComponent(request.Host!, stream, request, lifetime.Token)) return;
                if (SizeIsValid(UsesStorage ? LegacySize(request.Host!) : Size(request.Host!)))
                {
                    await using var file = Open(UsesStorage ? LegacyBlob(request.Host!) : Blob(request.Host!));
                    await Peer.Send(stream, new Message("component-data", RequestId: request.RequestId), lifetime.Token);
                    await file.CopyToAsync(stream, lifetime.Token);
                    await stream.FlushAsync(lifetime.Token);
                    return;
                }
            }
            finally { downloads.Release(); }
        }
        await Peer.Send(stream, new Message("component-missing", RequestId: request.RequestId), token);
    }

    public void Dispose()
    {
        if (!UsesStorage || !workspace.IsValueCreated) return;
        try { workspace.Value.Delete(recursive: true); }
        catch (IOException error) { Console.Error.WriteLine("pnt: distribution cleanup: " + error.Message); }
        catch (UnauthorizedAccessException error) { Console.Error.WriteLine("pnt: distribution cleanup: " + error.Message); }
    }
}
