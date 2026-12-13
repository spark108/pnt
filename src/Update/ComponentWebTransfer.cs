using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pnt.Cluster;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Web;

namespace Pnt.Update;

sealed partial class ComponentCache
{
    internal const string WebAssetRequest = "web-static-file";
    const string WebAssetData = "web-static-data";
    const string WebAssetMissing = "web-static-missing";

    static string WebAssetName(string revision, string path) => "pnt-web-file-" + revision + "-" +
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(path)));

    internal async Task MaintainWebPublication(CancellationToken token)
    {
        if (storage is not { } core) return;
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(45));
            do
            {
                if (!core.IsConfigured || core.AuditReadOnly) continue;
                try
                {
                    await MigrateLegacyWebArchives(token);
                    if (core.CanPublishWebFiles?.Invoke() == true && ComponentRelease.Installed is { } revision &&
                        !core.IsWebReleaseComplete(revision, token)) await RecoverWebPublication(revision, token);
                }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or PlatformNotSupportedException)
                { Console.Error.WriteLine("pnt: web files: " + error.Message); }
            }
            while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    async Task RecoverWebPublication(string revision, CancellationToken token)
    {
        using var transfer = CreateTransfer();
        using var legacy = await transfer.OpenLegacyWebBundle(WebBundle.Name(revision), token);
        if (legacy is not null)
        {
            await ComponentRelease.PublishWeb(transfer, revision, legacy, token);
            return;
        }
        var target = CoordinatorRelease.Target();
        if (await transfer.GetNamed(CoordinatorRelease.PackageName(revision, target), token) is not { } package) return;
        await CoordinatorRelease.Verify(package, revision, target, token);
        await CoordinatorRelease.PublishWebFromKit(transfer, package, revision, target, token);
    }

    internal async Task MigrateLegacyWebArchives(CancellationToken token)
    {
        if (storage is not { IsConfigured: true } core || ArchiveMigrationDeferred(core)) return;
        var installed = ComponentRelease.Installed is { } revision ? WebBundle.Name(revision) : null;
        foreach (var archive in core.LegacyWebArchives(token).OrderByDescending(archive => archive.Manifest.Name == installed))
        {
            token.ThrowIfCancellationRequested();
            if (ArchiveMigrationDeferred(core)) return;
            try
            {
                if (!Valid(archive.Manifest)) throw new InvalidDataException("Подпись прежнего архива ACP не подтверждена.");
                using var input = await ReadLegacyWebArchive(core, archive, token);
                await core.MigrateLegacyWebArchive(archive, WebBundle.PublicationFiles(input, includeLegacyAssets: true), token);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
            { Console.Error.WriteLine($"pnt: web migration {archive.Path}: {error.Message}"); }
        }
        if (!ArchiveMigrationDeferred(core)) core.ReclaimLegacyWebArchiveBlocks(token);
    }

    bool ArchiveMigrationDeferred(StorageControl core) => core.AuditReadOnly ||
        CoordinatorRolloutRuntime.LocalMode(db) == CoordinatorRolloutRuntime.AuditAdministrator;

    static async Task<MemoryStream> ReadLegacyWebArchive(StorageControl core, StorageDistributionEntry archive, CancellationToken token)
    {
        if (archive.Manifest.Size is <= 0 or > WebBundle.Maximum)
            throw new InvalidDataException("Недопустимый размер комплекта веб-панели.");
        var data = new MemoryStream(checked((int)archive.Manifest.Size));
        try
        {
            await core.UseFilesAsync(async files =>
            {
                await files.CopyDistribution(archive, (bytes, ct) => data.WriteAsync(bytes, ct).AsTask(), token);
                return true;
            }, token);
            if (data.Length != archive.Manifest.Size ||
                Convert.ToHexStringLower(SHA256.HashData(data.GetBuffer().AsSpan(0, checked((int)data.Length)))) != archive.Manifest.Sha256)
                throw new InvalidDataException("Контрольная сумма прежнего архива ACP не совпала.");
            data.Position = 0;
            return data;
        }
        catch { data.Dispose(); throw; }
    }

    internal async Task ServeWebAsset(Stream stream, Message request, CancellationToken token)
    {
        byte[]? data = null;
        var result = new Message("web-static-pending", RequestId: request.RequestId);
        if (storage is { } core && core.CanPublishWebFiles?.Invoke() == true &&
            request.Name is { } revision && UpdateRollout.Revision(revision) &&
            request.Host is { } path && WebBundle.ValidPublishedPath(path))
        {
            try
            {
                data = await core.ReadWebAsset(revision, path, token);
                if (data is { Length: > 0 and <= StorageFileSystem.MaximumWebAssetSize } && core.CanPublishWebFiles?.Invoke() == true)
                {
                    var manifest = Sign(WebAssetName(revision, path), Convert.ToHexStringLower(SHA256.HashData(data)), data.Length);
                    result = new(WebAssetData, RequestId: request.RequestId, StoreData: JsonSerializer.SerializeToElement(manifest, App.Json));
                }
            }
            catch (FileNotFoundException) { result = new(WebAssetMissing, RequestId: request.RequestId); }
            catch (IOException error) { Console.Error.WriteLine("pnt: web files: " + error.Message); }
        }
        await Peer.Send(stream, result, token);
        if (result.Type == WebAssetData)
        {
            await stream.WriteAsync(data!, token);
            await stream.FlushAsync(token);
        }
    }

    internal async Task<byte[]?> FetchWebAsset(string revision, string path, CancellationToken token)
    {
        if (!UpdateRollout.Revision(revision) || !WebBundle.ValidPublishedPath(path)) return null;
        if (storage is not { } core || CoordinatorState.Load(db)?.Configuration.Coordinator is not { } coordinator ||
            coordinator == self) return null;
        try
        {
            using var peer = await routes.Connect(coordinator, cancellation: token);
            var request = await RouteTransport.SendTask(peer, new Message(WebAssetRequest, self, Name: revision, Target: coordinator, Host: path))
                .WaitAsync(token);
            var response = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), token);
            if (response.Type == WebAssetMissing) throw new FileNotFoundException();
            if (response.Type != WebAssetData) return null;
            var manifest = response.StoreData?.Deserialize<CachedComponent>(App.Json);
            if (!Valid(manifest) || manifest!.Publisher != coordinator || manifest.Name != WebAssetName(revision, path) ||
                manifest.Size > StorageFileSystem.MaximumWebAssetSize)
                throw new InvalidDataException("Получен неподтверждённый файл веб-панели PNT.");
            var data = new byte[checked((int)manifest.Size)];
            await peer.Stream.ReadExactlyAsync(data, token);
            if (Convert.ToHexStringLower(SHA256.HashData(data)) != manifest.Sha256 ||
                CoordinatorState.Load(db)?.Configuration.Coordinator != coordinator)
                throw new InvalidDataException("Получен неподтверждённый файл веб-панели PNT.");
            try { await core.StoreWebReplica(revision, path, data, token); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            { Console.Error.WriteLine("pnt: web files: " + error.Message); }
            return data;
        }
        catch (Exception error) when (error is SocketException or AuthenticationException or TimeoutException or JsonException)
        { throw new IOException("Не удалось получить файл веб-панели у главного координатора.", error); }
    }
}
