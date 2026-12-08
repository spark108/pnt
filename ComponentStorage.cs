using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;

namespace Pnt;

sealed partial class ComponentCache
{
    readonly ConcurrentDictionary<string, (string Path, long Size)> storedComponents = new(StringComparer.Ordinal);
    StorageControl? storage;

    internal void BindStorage(StorageControl core) => storage = core;

    internal async Task MaintainStorage(CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(45));
            while (await timer.WaitForNextTickAsync(token))
            {
                try { await MirrorBootstrappingComponents(token); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
                { Console.Error.WriteLine("pnt: Storage components: " + error.Message); }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal async Task<int> MirrorBootstrappingComponents(CancellationToken token)
    {
        if (storage is not { IsConfigured: true } core || !Directory.Exists(DirectoryPath) || !BootstrapOnly()) return 0;
        if (!core.VolumeStatus(token).Volumes.Any(volume => volume.State == StorageVolumeMode.ReadWrite)) return 0;
        var count = 0;
        foreach (var path in Directory.EnumerateFiles(DirectoryPath, "*.json"))
        {
            token.ThrowIfCancellationRequested();
            if (new System.IO.FileInfo(path) is not { Length: > 0 and <= 16384, LinkTarget: null }) continue;
            CachedComponent? component;
            try { component = JsonSerializer.Deserialize<CachedComponent>(await File.ReadAllBytesAsync(path, token), App.Json); }
            catch (JsonException) { continue; }
            if (!Valid(component) || !string.Equals(path, Manifest(component!.Name), StringComparison.Ordinal)) continue;
            var destination = StoragePathFor(component);
            if (storedComponents.TryGetValue(component.Sha256, out var saved) && saved.Path == destination) continue;
            var exists = core.UseFiles(files =>
            {
                try { return files.Open("system", destination).Version.Size == component.Size; }
                catch (FileNotFoundException) { return false; }
            }, token);
            if (!exists)
            {
                if (Size(component.Sha256) != component.Size) continue;
                await using var source = Open(Blob(component.Sha256));
                await core.UseFilesAsync(files => files.StoreBootstrapComponent(destination, component, source, token), token);
                count++;
            }
            storedComponents[component.Sha256] = (destination, component.Size);
            if (count >= 2) break;
        }
        return count;
    }

    static string StoragePathFor(CachedComponent component)
    {
        const string prefix = "pnt-release-";
        if (component.Name.StartsWith(prefix, StringComparison.Ordinal) && component.Name.Length > prefix.Length + 41 &&
            component.Name[prefix.Length + 40] == '-' && component.Name.Substring(prefix.Length, 40).All(Uri.IsHexDigit))
            return $"/pnt/releases/{component.Name.Substring(prefix.Length, 40)}/{component.Name[(prefix.Length + 41)..]}";
        return $"/pnt/dependencies/{component.Name}/{component.Sha256}";
    }

    bool BootstrapOnly() => !db.Nodes().Any(node => node.Id != self && !node.Removed);

    long StoredSize(string sha) => storedComponents.TryGetValue(sha, out var mirror) && BootstrapOnly() ? mirror.Size : 0;

    async Task<bool> SendStorageComponent(string sha, Stream connection, Message request, CancellationToken token)
    {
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
