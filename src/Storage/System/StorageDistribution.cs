using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Transport;
using Pnt.Update;
using Pnt.Web;

namespace Pnt.Storage;

internal sealed record StorageDistributionEntry(string Path, CachedComponent Manifest);
internal sealed record StorageDistributionCall(string Operation, string? Name = null, string? Hash = null,
    CachedComponent? Manifest = null);

internal sealed partial class StorageMetadata
{
    internal void InitializeDistribution() => Execute("""
        CREATE TABLE IF NOT EXISTS vfs_distribution(
          name TEXT NOT NULL, hash TEXT NOT NULL, path TEXT NOT NULL, manifest TEXT NOT NULL,
          published INTEGER NOT NULL, PRIMARY KEY(name,hash));
        CREATE INDEX IF NOT EXISTS vfs_distribution_hash ON vfs_distribution(hash,published);
        """);

    internal void RecordDistribution(string path, CachedComponent component) => Execute("""
        INSERT OR IGNORE INTO vfs_distribution(name,hash,path,manifest,published) VALUES($name,$hash,$path,$manifest,$published)
        """, ("$name", component.Name), ("$hash", component.Sha256), ("$path", path),
        ("$manifest", JsonSerializer.Serialize(component, App.Json)), ("$published", App.Now));

    internal StorageDistributionEntry? Distribution(string? name, string? hash)
    {
        using var command = Query("""
            SELECT path,manifest FROM vfs_distribution WHERE ($name IS NULL OR name=$name) AND ($hash IS NULL OR hash=$hash)
            ORDER BY published DESC,name,hash LIMIT 1
            """, ("$name", (object?)name ?? DBNull.Value), ("$hash", (object?)hash ?? DBNull.Value));
        using var rows = command.ExecuteReader();
        return rows.Read() && JsonSerializer.Deserialize<CachedComponent>(rows.GetString(1), App.Json) is { } component
            ? new(rows.GetString(0), component) : null;
    }

    internal CachedComponent[] DistributionCatalog()
    {
        using var query = Query("SELECT manifest FROM vfs_distribution ORDER BY published DESC,name,hash LIMIT 24");
        using var rows = query.ExecuteReader();
        var result = new List<CachedComponent>();
        while (rows.Read())
            if (JsonSerializer.Deserialize<CachedComponent>(rows.GetString(0), App.Json) is { } manifest) result.Add(manifest);
        return result.ToArray();
    }
}

internal sealed partial class StorageFileSystem
{
    internal const string DistributionRoot = "/var/dist/";
    readonly SemaphoreSlim[] distributionWriters = Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1)).ToArray();

    internal StorageDistributionEntry? Distribution(string? name, string? hash) => ReadMetadata(meta => meta.Distribution(name, hash));
    internal CachedComponent[] DistributionCatalog() => ReadMetadata(meta => meta.DistributionCatalog());

    internal static string DistributionPath(CachedComponent component)
    {
        const string release = "pnt-release-";
        var name = component.Name;
        if (WebBundle.IsName(name)) return $"{WebBundle.StorageRoot}{name[8..]}/{component.Sha256}/{WebBundle.Archive}";
        var revisionEnd = release.Length + 40;
        var location = name.StartsWith(release, StringComparison.Ordinal) && name.Length > revisionEnd + 1 &&
            name[revisionEnd] == '-' && name.AsSpan(release.Length, 40).ToString().All(Uri.IsHexDigit)
            ? $"releases/{name[release.Length..revisionEnd]}/{name[(revisionEnd + 1)..]}"
            : $"dependencies/{name}";
        return DistributionRoot + location + "/" + component.Sha256;
    }

    static bool ValidBootstrapPath(string[] parts, CachedComponent component) =>
        string.Equals("/" + string.Join('/', parts), DistributionPath(component), StringComparison.Ordinal);

    internal async Task<bool> StoreDistribution(CachedComponent component, Stream input, CancellationToken token, StorageNetwork? network = null)
    {
        var writer = distributionWriters[(int)((uint)StringComparer.Ordinal.GetHashCode(component.Sha256) % distributionWriters.Length)];
        await writer.WaitAsync(token);
        try { return await StoreDistributionLocked(component, input, token, network); }
        finally { writer.Release(); }
    }

    async Task<bool> StoreDistributionLocked(CachedComponent component, Stream input, CancellationToken token, StorageNetwork? network)
    {
        var existing = Distribution(component.Name, component.Sha256);
        var entry = new StorageDistributionEntry(existing?.Path ?? DistributionPath(component), component);
        var heads = DistributionHeads(entry.Path);
        var reusable = existing is not null ? OpenDistributionVersion(entry, heads, token) : FindDistributionVersion(entry, heads, token);
        if (reusable is { } stored)
        {
            // Consume and verify the upload before confirming that the existing copy can be reused.
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var remaining = component.Size;
            var buffer = new byte[64 * 1024];
            while (remaining > 0)
            {
                var count = await input.ReadAsync(buffer.AsMemory(0, (int)Math.Min(remaining, buffer.Length)), token);
                if (count == 0) throw new IOException("Дистрибутив PNT получен не полностью.");
                digest.AppendData(buffer.AsSpan(0, count));
                remaining -= count;
            }
            if (await input.ReadAsync(buffer.AsMemory(0, 1), token) != 0) throw new IOException("Дистрибутив превышает подписанный размер.");
            if (Convert.ToHexStringLower(digest.GetHashAndReset()) != component.Sha256)
                throw new IOException("Дистрибутив PNT не совпадает с подписанным манифестом.");
            if (existing is null)
                Change(meta =>
                {
                    meta.RecordDistribution(entry.Path, component);
                    meta.MarkSystemPriority(meta.Entry(stored.Version.File));
                    return true;
                }, component.Publisher == node ? WriteAccess.System : WriteAccess.User);
            return existing is null;
        }
        if (heads.Length > 1) throw NoDistributionVersion();
        await StoreBootstrapComponent(DistributionPath(component), component, input, token, network);
        return existing is null;
    }

    internal async Task CopyDistribution(StorageDistributionEntry entry, Func<ReadOnlyMemory<byte>, CancellationToken, Task> write,
        CancellationToken token)
    {
        var read = OpenDistributionVersion(entry, DistributionHeads(entry.Path), token) ?? throw NoDistributionVersion();
        foreach (var bytes in Read(read, 0, null, token)) await write(bytes, token);
    }

    StorageRead? OpenDistributionVersion(StorageDistributionEntry entry, StorageVersion[] heads, CancellationToken token) =>
        heads is [var head] && head.Size == entry.Manifest.Size
            ? Open("system", entry.Path, head.Id, token: token)
            : FindDistributionVersion(entry, heads, token);

    StorageVersion[] DistributionHeads(string path)
    {
        try { return Versions("system", path, deleted: false).Where(version => version.Head).ToArray(); }
        catch (FileNotFoundException) { return []; }
    }

    StorageRead? FindDistributionVersion(StorageDistributionEntry entry, StorageVersion[] heads, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        // A Storage manifest hashes the version metadata too. Match the artifact by the SHA-256 of its bytes.
        foreach (var version in heads.Where(version => version.Size == entry.Manifest.Size))
        {
            try
            {
                var read = Open("system", entry.Path, version.Id, token: token);
                using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                foreach (var bytes in Read(read, 0, null, token)) digest.AppendData(bytes.Span);
                if (Convert.ToHexStringLower(digest.GetHashAndReset()) == entry.Manifest.Sha256) return read;
            }
            catch (Exception error) when (error is IOException or InvalidDataException)
            {
                // Another head may still have a complete local copy of the signed artifact.
            }
        }
        return null;
    }

    static IOException NoDistributionVersion() => new("Нет доступной версии дистрибутива PNT, совпадающей с подписанным манифестом.");
}

internal sealed partial class StorageControl
{
    internal const string DistributionRequest = "storage-distribution";
    internal Action<CachedComponent>? DistributionCommitted { get; set; }
    internal Func<bool>? CanPublishWebFiles { get; set; }

    internal async Task StoreDistribution(CachedComponent component, Stream input, CancellationToken token)
    {
        if (WebBundle.IsName(component.Name))
        {
            if (CanPublishWebFiles?.Invoke() != true || component.Publisher != node)
                throw new UnauthorizedAccessException("Публиковать файлы ACP может только главный координатор PNT.");
            if (component.Size is <= 0 or > WebBundle.Maximum)
                throw new InvalidDataException("Недопустимый размер комплекта веб-панели.");
            var data = new byte[checked((int)component.Size)];
            await input.ReadExactlyAsync(data, token);
            if (await input.ReadAsync(new byte[1], token) != 0 ||
                Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(data)) != component.Sha256)
                throw new InvalidDataException("Комплект веб-панели не совпадает с подписанным манифестом.");
            using var web = new MemoryStream(data, writable: false);
            await PublishWebFiles(component.Name[8..], WebBundle.PublicationFiles(web), token);
            return;
        }
        var added = await UseFilesAsync(files => files.StoreDistribution(component, input, token, clusterNetwork), token);
        if (added) DistributionCommitted?.Invoke(component);
    }

    internal async Task ServeDistribution(Stream stream, Message request, ComponentCache components, CancellationToken token)
    {
        StorageFrames? download = null;
        Message result;
        try
        {
            if (!Authorized(request.Secret)) throw new UnauthorizedAccessException("Управление дистрибутивами PNT требует администратора.");
            var call = request.StoreData?.Deserialize<StorageDistributionCall>(App.Json) ?? throw new ArgumentException("Не указана операция.");
            if (call.Operation == "probe") result = new Message(Result);
            else if (call is { Operation: "put", Manifest: { } component })
            {
                if (!components.Valid(component)) throw new InvalidDataException("Недействительная подпись дистрибутива PNT.");
                await Peer.Send(stream, new Message(Ready), token);
                using var upload = new StorageFrames(stream);
                await StoreDistribution(component, upload, token);
                result = new Message(Result);
            }
            else if (call.Operation == "get" && (call.Name is not null || call.Hash is not null))
            {
                var entry = UseFiles(files => files.Distribution(call.Name, call.Hash), token);
                if (entry is null) result = new Message(Result);
                else
                {
                    if (!components.Valid(entry.Manifest)) throw new InvalidDataException("Недействительная подпись дистрибутива PNT.");
                    await Peer.Send(stream, new Message(Ready, StoreData: JsonSerializer.SerializeToElement(entry.Manifest, App.Json)), token);
                    download = new StorageFrames(stream);
                    await UseFilesAsync(async files => { await files.CopyDistribution(entry, download.Send, token); return true; }, token);
                    result = new Message(Result);
                }
            }
            else throw new ArgumentException("Недопустимая операция с дистрибутивами PNT.");
        }
        catch (Exception error) when (error is not OperationCanceledException) { result = new Message(Result, Error: error.Message); }
        if (download is not null) await download.Finish(token);
        await Peer.Send(stream, result, token);
    }

    internal static async Task PutDistribution(string data, X509Certificate2 cert, CachedComponent manifest, Stream input,
        CancellationToken token, int port = 442)
    {
        using var peer = await DistributionPeer(data, cert, new("put", Manifest: manifest), token, port);
        var response = await Peer.Read(peer.Stream, token);
        if (response?.Type != Ready) CheckResult(response);
        else CheckResult(await Upload(peer.Stream, input, token));
    }

    internal static async Task<bool> DistributionAvailable(X509Certificate2 cert, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var peer = await DistributionPeer(App.Dir, cert, new("probe"), deadline.Token, 442);
            return await Peer.Read(peer.Stream, deadline.Token) is { Type: Result, Error: null };
        }
        catch (Exception error) when (!token.IsCancellationRequested && error is IOException or OperationCanceledException or
            System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException) { return false; }
    }

    internal static async Task<CachedComponent?> GetDistribution(string data, X509Certificate2 cert, string? name, string? hash,
        Func<CachedComponent, Stream, Task> consume, CancellationToken token, int port = 442)
    {
        using var peer = await DistributionPeer(data, cert, new("get", name, hash), token, port);
        var response = await Peer.Read(peer.Stream, token);
        if (response?.Type != Ready) { CheckResult(response); return null; }
        var manifest = response.StoreData?.Deserialize<CachedComponent>(App.Json) ?? throw new IOException("Не получен манифест дистрибутива PNT.");
        using var frames = new StorageFrames(peer.Stream);
        await consume(manifest, frames);
        if (await frames.ReadAsync(new byte[1], token) != 0) throw new IOException("Дистрибутив превышает подписанный размер.");
        CheckResult(await Peer.Read(peer.Stream, token));
        return manifest;
    }

    static async Task<Peer> DistributionPeer(string data, X509Certificate2 cert, StorageDistributionCall call,
        CancellationToken token, int port)
    {
        var key = Path.Combine(data, "storage", Authority);
        var secret = Convert.ToBase64String(ReadAuthority(key));
        var peer = await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(cert), cert, token, port);
        try
        {
            await Peer.Send(peer.Stream, new Message(DistributionRequest, Secret: secret,
                StoreData: JsonSerializer.SerializeToElement(call, App.Json)), token);
            return peer;
        }
        catch { peer.Dispose(); throw; }
    }
}
