using System.IO.Compression;
using Microsoft.AspNetCore.Http;

namespace Pnt;

internal static class WebBundle
{
    internal const string Archive = "web.zip";
    internal const string StorageRoot = "/var/www/";
    internal const int Maximum = 24 * 1024 * 1024;
    static readonly string[] Names = ["index.html", "proxy/index.html", "proxy/proxy.css", "proxy/proxy.js", "geography.json", "cesium.zip"];

    internal static string Name(string revision) => "pnt-web-" + revision;
    internal static bool IsName(string name) => name.StartsWith("pnt-web-", StringComparison.Ordinal) &&
        name.Length == 48 && UpdateRollout.Revision(name[8..]);

    internal static MemoryStream? Pack(string directory)
    {
        if (!Directory.Exists(directory)) return null;
        var output = new MemoryStream();
        try
        {
            using (var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
                foreach (var name in Names)
                {
                    var path = Path.Combine(directory, name);
                    if (new FileInfo(path) is not { Exists: true, Length: > 0 and <= Maximum, LinkTarget: null })
                        throw new InvalidDataException("Отсутствует файл веб-панели: " + name);
                    var entry = zip.CreateEntry(name, CompressionLevel.Fastest);
                    entry.LastWriteTime = new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
                    using var source = File.OpenRead(path);
                    using var target = entry.Open();
                    source.CopyTo(target);
                }
            if (output.Length > Maximum) throw new InvalidDataException("Комплект веб-панели слишком большой.");
            output.Position = 0;
            return output;
        }
        catch { output.Dispose(); throw; }
    }

    internal static (Dictionary<string, byte[]> Files, Dictionary<string, byte[]> Cesium) Read(Stream input)
    {
        var files = ReadZip(input, name => Names.Contains(name, StringComparer.Ordinal), Maximum);
        if (files.Count != Names.Length) throw new InvalidDataException("Комплект веб-панели неполный.");
        using var cesium = new MemoryStream(files["cesium.zip"], writable: false);
        var globe = ReadZip(cesium, name => !name.Contains('\\') && name.Split('/').All(part => part is not ("" or "." or "..")),
            96 * 1024 * 1024);
        if (!globe.ContainsKey("Cesium.js")) throw new InvalidDataException("Комплект Cesium неполный.");
        files.Remove("cesium.zip");
        return (files, globe);
    }

    static Dictionary<string, byte[]> ReadZip(Stream input, Func<string, bool> allowed, int limit)
    {
        using var zip = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true);
        var result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var size = 0L;
        foreach (var entry in zip.Entries)
        {
            if (entry.FullName.EndsWith('/')) continue;
            size += entry.Length;
            if (size > limit || result.Count >= 4096 || !allowed(entry.FullName) || result.ContainsKey(entry.FullName))
                throw new InvalidDataException("Недопустимый файл веб-панели: " + entry.FullName);
            using var source = entry.Open();
            var bytes = new byte[(int)entry.Length];
            source.ReadExactly(bytes);
            if (source.ReadByte() != -1) throw new InvalidDataException("Длина файла веб-панели не совпадает с архивом.");
            result.Add(entry.FullName, bytes);
        }
        return result;
    }
}

internal sealed class WebAssets(ComponentCache components, string revision)
{
    readonly SemaphoreSlim gate = new(1, 1);
    AssetSnapshot? snapshot;
    long checkAfter;

    sealed record AssetSnapshot(string Hash, Dictionary<string, byte[]> Files, Dictionary<string, byte[]> Cesium);

    async Task<AssetSnapshot?> Load(CancellationToken token)
    {
        if (App.Now < Interlocked.Read(ref checkAfter)) return Volatile.Read(ref snapshot);
        await gate.WaitAsync(token);
        try
        {
            if (App.Now < checkAfter) return snapshot;
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(TimeSpan.FromSeconds(20));
            try
            {
                var loaded = await components.OpenWebBundle(WebBundle.Name(revision), snapshot?.Hash, limit.Token);
                if (loaded is { } bundle)
                {
                    using var input = bundle.Data;
                    var (files, cesium) = WebBundle.Read(input);
                    Volatile.Write(ref snapshot, new(bundle.Hash, files, cesium));
                }
            }
            catch (Exception error) when (!token.IsCancellationRequested && error is IOException or InvalidDataException or OperationCanceledException)
            { Console.Error.WriteLine("pnt: web assets: " + error.Message); }
            Interlocked.Exchange(ref checkAfter, App.Now + (snapshot is null ? 5_000 : 30_000));
            return snapshot;
        }
        finally { gate.Release(); }
    }

    internal async Task<IResult> Serve(string path, string contentType, HttpContext context, bool globe = false, bool cache = false)
    {
        var current = await Load(context.RequestAborted);
        if (current is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        if (!(globe ? current.Cesium : current.Files).TryGetValue(path, out var data)) return Results.NotFound();
        if (cache) context.Response.Headers.CacheControl = "private, max-age=86400";
        return Results.Bytes(data, contentType);
    }

    internal static string CesiumType(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".js" => "text/javascript; charset=utf-8", ".css" => "text/css; charset=utf-8", ".json" => "application/json",
        ".jpg" or ".jpeg" => "image/jpeg", ".png" => "image/png", ".svg" => "image/svg+xml", ".wasm" => "application/wasm",
        ".xml" => "application/xml", _ => "application/octet-stream"
    };
}
