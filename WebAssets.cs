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
        var globe = ReadZip(cesium, PortableAssetPath, 96 * 1024 * 1024);
        if (!globe.ContainsKey("Cesium.js")) throw new InvalidDataException("Комплект Cesium неполный.");
        files.Remove("cesium.zip");
        return (files, globe);
    }

    static bool PortableAssetPath(string name)
    {
        var path = StorageFileSystem.ActiveWebRoot + "/assets/cesium/" + name;
        try { return "/" + string.Join('/', StoragePath.Parse(path)) == path; }
        catch (ArgumentException) { return false; }
    }

    static Dictionary<string, byte[]> ReadZip(Stream input, Func<string, bool> allowed, int limit)
    {
        using var zip = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true);
        var result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var paths = new Dictionary<string, (string Name, bool Directory)>(StringComparer.OrdinalIgnoreCase);
        var size = 0L;
        foreach (var entry in zip.Entries)
        {
            if (entry.FullName.EndsWith('/')) continue;
            size += entry.Length;
            if (size > limit || result.Count >= 4096 || !allowed(entry.FullName) ||
                !paths.TryAdd(entry.FullName, (entry.FullName, false)))
                throw new InvalidDataException("Недопустимый файл веб-панели: " + entry.FullName);
            var directory = entry.FullName;
            while (directory.LastIndexOf('/') is var split && split >= 0)
            {
                directory = directory[..split];
                if (!paths.TryAdd(directory, (directory, true)) && paths[directory] != (directory, true))
                    throw new InvalidDataException("Конфликт путей в комплекте веб-панели: " + entry.FullName);
            }
            using var source = entry.Open();
            var bytes = new byte[(int)entry.Length];
            source.ReadExactly(bytes);
            if (source.ReadByte() != -1) throw new InvalidDataException("Длина файла веб-панели не совпадает с архивом.");
            result.Add(entry.FullName, bytes);
        }
        return result;
    }
}

internal sealed class WebAssets(StorageControl storage, ComponentCache components, string revision)
{
    readonly SemaphoreSlim gate = new(1, 1);
    StorageWebFiles? snapshot;
    long checkAfter;

    internal StorageWebFiles? Current(CancellationToken token) => Load(token).GetAwaiter().GetResult();

    async Task<StorageWebFiles?> Load(CancellationToken token)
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
                    var paths = new Dictionary<string, byte[]>(StringComparer.Ordinal)
                    {
                        ["index.html"] = files["index.html"],
                        ["proxy/index.html"] = files["proxy/index.html"],
                        ["assets/proxy.css"] = files["proxy/proxy.css"],
                        ["assets/proxy.js"] = files["proxy/proxy.js"],
                        ["assets/geography.json"] = files["geography.json"]
                    };
                    foreach (var (name, data) in cesium) paths.Add("assets/cesium/" + name, data);
                    Volatile.Write(ref snapshot, new(bundle.Hash, paths, App.Now));
                }
            }
            catch (Exception error) when (!token.IsCancellationRequested && error is IOException or InvalidDataException or OperationCanceledException)
            { Console.Error.WriteLine("pnt: web assets: " + error.Message); }
            Interlocked.Exchange(ref checkAfter, App.Now + (snapshot is null ? 5_000 : 30_000));
            return snapshot;
        }
        finally { gate.Release(); }
    }

    internal async Task<IResult> Serve(string path, string contentType, HttpContext context, bool cache = false)
    {
        var token = context.RequestAborted;
        var current = await Load(token);
        if (current is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        if (!current.Files.ContainsKey(path)) return Results.NotFound();
        try
        {
            var read = storage.UseFiles(files => files.Open("system", StorageFileSystem.ActiveWebRoot + '/' + path,
                includeLocal: false), token);
            if (read.Content is not { } data) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            if (cache) context.Response.Headers.CacheControl = "private, max-age=86400";
            return Results.Bytes(data, contentType);
        }
        catch (FileNotFoundException) { return Results.NotFound(); }
        catch (Exception error) when (error is IOException or InvalidDataException)
        {
            Console.Error.WriteLine("pnt: web assets: " + error.Message);
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    internal static string CesiumType(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".js" => "text/javascript; charset=utf-8", ".css" => "text/css; charset=utf-8", ".json" => "application/json",
        ".jpg" or ".jpeg" => "image/jpeg", ".png" => "image/png", ".svg" => "image/svg+xml", ".wasm" => "application/wasm",
        ".xml" => "application/xml", _ => "application/octet-stream"
    };
}
