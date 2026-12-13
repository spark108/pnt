using System.IO.Compression;
using System.Text;
using Microsoft.AspNetCore.Http;
using Pnt.Storage;
using Pnt.Update;

namespace Pnt.Web;

internal static class WebBundle
{
    internal const string Archive = "web.zip";
    internal const string StorageRoot = "/var/www/";
    internal const int Maximum = 24 * 1024 * 1024;
    static readonly string[] SharedNames = ["index.html", "geography.json", "cesium.zip"];
    static readonly string[] LegacyProxy = ["proxy/index.html", "proxy/proxy.css", "proxy/proxy.js"];
    static readonly string[] Acp = ["acp.css", "acp.js", "acp-globe.js", "tabler.min.css", "tabler.min.js"];
    static readonly string[] AcpTarget = ["acp-storage.css", "acp-storage.js", "tabler-vector-map.min.js", "tabler-vector-world.min.js"];
    internal static IReadOnlyList<string> AcpAssets { get; } = [.. Acp, .. AcpTarget];
    static readonly HashSet<string> AllowedNames = new([.. SharedNames, .. LegacyProxy, .. AcpAssets], StringComparer.Ordinal);

    internal static string Name(string revision) => "pnt-web-" + revision;
    internal static bool IsName(string name) => name.StartsWith("pnt-web-", StringComparison.Ordinal) &&
        name.Length == 48 && UpdateRollout.Revision(name[8..]);

    internal static MemoryStream? Pack(string directory)
    {
        if (!Directory.Exists(directory)) return null;
        var output = new MemoryStream();
        try
        {
            var index = Path.Combine(directory, "index.html");
            if (new FileInfo(index) is not { Exists: true, Length: > 0 and <= Maximum, LinkTarget: null })
                throw new InvalidDataException("Отсутствует файл веб-панели: index.html");
            var panel = AcpAssets.Any(name => File.Exists(Path.Combine(directory, name))) ?
                AcpTarget.Any(name => File.Exists(Path.Combine(directory, name))) || UsesTargetAssets(File.ReadAllText(index))
                    ? AcpAssets : Acp
                : LegacyProxy;
            string[] names = ["index.html", .. panel, "geography.json", "cesium.zip"];
            using (var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
                foreach (var name in names)
                {
                    var path = Path.Combine(directory, name);
                    if (new FileInfo(path) is not { Exists: true, Length: > 0 and <= Maximum, LinkTarget: null })
                        throw new InvalidDataException("Отсутствует файл веб-панели: " + name);
                    var entry = zip.CreateEntry(name, CompressionLevel.Fastest);
                    entry.LastWriteTime = new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
                    using var source = File.OpenRead(path);
                    if (name == "index.html" && panel == LegacyProxy)
                    {
                        var html = new byte[(int)source.Length];
                        source.ReadExactly(html);
                        EnsureLegacyIndex(html);
                        source.Position = 0;
                    }
                    using var target = entry.Open();
                    source.CopyTo(target);
                }
            if (output.Length > Maximum) throw new InvalidDataException("Комплект веб-панели слишком большой.");
            output.Position = 0;
            return output;
        }
        catch { output.Dispose(); throw; }
    }

    internal static (Dictionary<string, byte[]> Files, Dictionary<string, byte[]> Cesium) Read(Stream input, bool includeLegacyAssets = false)
    {
        var files = ReadZip(input, AllowedNames.Contains, Maximum);
        var acpCount = Acp.Count(files.ContainsKey);
        var targetCount = AcpTarget.Count(files.ContainsKey);
        var proxyCount = LegacyProxy.Count(files.ContainsKey);
        var completeAcp = acpCount == Acp.Length && (targetCount == 0 || targetCount == AcpTarget.Length) &&
            (proxyCount == 0 || proxyCount == LegacyProxy.Length);
        var completeLegacy = acpCount == 0 && targetCount == 0 && proxyCount == LegacyProxy.Length;
        if (SharedNames.Any(name => !files.ContainsKey(name)) || (!completeAcp && !completeLegacy) ||
            files.Values.Any(data => data.Length == 0))
            throw new InvalidDataException("Комплект веб-панели неполный.");
        if (completeAcp && targetCount == 0 && UsesTargetAssets(Encoding.UTF8.GetString(files["index.html"])))
            throw new InvalidDataException("Отсутствуют файлы управления узлами и хранилищем Tabler ACP.");
        if (completeLegacy) EnsureLegacyIndex(files["index.html"]);
        using var cesium = new MemoryStream(files["cesium.zip"], writable: false);
        var globe = ReadZip(cesium, PortableAssetPath, 96 * 1024 * 1024);
        if (!globe.ContainsKey("Cesium.js")) throw new InvalidDataException("Комплект Cesium неполный.");
        files.Remove("cesium.zip");
        if (completeAcp && !includeLegacyAssets)
            foreach (var name in LegacyProxy) files.Remove(name);
        return (files, globe);
    }

    internal static Dictionary<string, byte[]> PublicationFiles(Stream input, bool includeLegacyAssets = false)
    {
        var (files, cesium) = Read(input, includeLegacyAssets);
        var paths = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var (name, data) in files)
        {
            var path = name switch
            {
                "index.html" or "proxy/index.html" => name,
                "proxy/proxy.css" or "proxy/proxy.js" => "assets/" + name["proxy/".Length..],
                _ => "assets/" + name
            };
            paths.Add(path, data);
        }
        foreach (var (name, data) in cesium) paths.Add("assets/cesium/" + name, data);
        return paths;
    }

    internal static bool ValidPublishedPath(string path)
    {
        if (path is "index.html" or "proxy/index.html") return true;
        if (path.StartsWith("assets/cesium/", StringComparison.Ordinal))
            return path.Length > 14 && PortableAssetPath(path[14..]);
        if (!path.StartsWith("assets/", StringComparison.Ordinal)) return false;
        return path[7..] is "geography.json" or "proxy.css" or "proxy.js" || AcpAssets.Contains(path[7..]);
    }

    static bool UsesTargetAssets(string index) => AcpTarget.Any(name => index.Contains(name, StringComparison.Ordinal));

    static void EnsureLegacyIndex(byte[] index)
    {
        var html = Encoding.UTF8.GetString(index);
        if (Acp.Any(name => html.Contains("/assets/" + name, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("В комплекте веб-панели отсутствуют ресурсы Tabler ACP, указанные в index.html.");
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
    internal async Task<IResult> Serve(string path, string contentType, HttpContext context, bool cache = false, string? fallbackPath = null)
    {
        var token = context.RequestAborted;
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(TimeSpan.FromSeconds(20));
            byte[]? data;
            try { data = await Read(path, limit.Token); }
            catch (FileNotFoundException) when (fallbackPath is not null) { data = await Read(fallbackPath, limit.Token); }
            if (data is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            if (cache) context.Response.Headers.CacheControl = "private, max-age=86400";
            return Results.Bytes(data, contentType);
        }
        catch (FileNotFoundException) { return Results.NotFound(); }
        catch (Exception error) when (!token.IsCancellationRequested && error is IOException or InvalidDataException or OperationCanceledException)
        {
            Console.Error.WriteLine("pnt: web assets: " + error.Message);
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    async Task<byte[]?> Read(string path, CancellationToken token)
    {
        if (!WebBundle.ValidPublishedPath(path)) throw new FileNotFoundException();
        return await storage.ReadWebAsset(revision, path, token) ?? await components.FetchWebAsset(revision, path, token);
    }

    internal static string CesiumType(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".js" => "text/javascript; charset=utf-8", ".css" => "text/css; charset=utf-8", ".json" => "application/json",
        ".jpg" or ".jpeg" => "image/jpeg", ".png" => "image/png", ".svg" => "image/svg+xml", ".wasm" => "application/wasm",
        ".xml" => "application/xml", _ => "application/octet-stream"
    };
}
