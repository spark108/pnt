using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Pnt.Web;

namespace Pnt.Update;

static class ReleaseKit
{
    internal static readonly string[] LinuxTargets =
        ["linux-x64-debian12", "linux-arm64-debian12", "linux-x64-debian13", "linux-arm64-debian13"];
    const string GitHub = "https://github.com/spark108/pnt/releases/download/";
    static readonly string[] Required = ["pnt", "pnt.sh", "deploy/pnt.service", "deploy/operation-ui.sh", "revision"];

    // Source checkouts and installed kits use different paths for the same scripts.
    internal static string SourceFile(string source, string kitPath)
    {
        var checkoutPath = kitPath switch
        {
            "deploy/pnt.ps1" => "pnt.ps1",
            "deploy/pnt.service" => "pnt.service",
            "pnt.sh" or "pnt.bat" => kitPath,
            _ => Path.Combine("scripts", kitPath)
        };
        var candidate = Path.Combine(source, checkoutPath);
        return File.Exists(candidate) ? candidate : Path.Combine(source, kitPath);
    }

    // Older kits do not carry a target. Cache entries still bind them to a platform by name.
    internal static (string Revision, bool Complete) InspectLinux(string path, string? expectedTarget = null,
        string? expectedRevision = null, bool requireTarget = false)
    {
        using var archive = File.OpenRead(path);
        if (archive.Length is <= 0 or > ComponentCache.MaxSize) throw new InvalidDataException("Недопустимый размер комплекта PNT.");
        using var gzip = new GZipStream(archive, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        var entries = new HashSet<string>(StringComparer.Ordinal);
        string? revision = null, target = null, architecture = null;
        var expanded = 0L;
        Span<byte> elf = stackalloc byte[20];
        while (tar.GetNextEntry() is { } entry)
        {
            var name = entry.Name;
            var package = name.StartsWith("apt/", StringComparison.Ordinal) && name.EndsWith(".deb", StringComparison.Ordinal) &&
                name.AsSpan(4).IndexOfAny('/', '\\') < 0;
            if (!entries.Add(name) || entries.Count > 2048 ||
                entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) ||
                (!Required.Contains(name) && name is not ("target" or "apt/complete" or WebBundle.Archive) && !package) ||
                (name == WebBundle.Archive && entry.Length > WebBundle.Maximum) ||
                entry.Length > 2 * ComponentCache.MaxSize - expanded ||
                (entry.Length == 0 && name != "apt/complete"))
                throw new InvalidDataException("Недопустимый файл в комплекте PNT: " + name);
            expanded += entry.Length;
            if (name is "revision" or "target")
            {
                if (entry.Length > 80) throw new InvalidDataException("Недопустимые метаданные комплекта PNT.");
                using var text = new StreamReader(entry.DataStream!, Encoding.ASCII, leaveOpen: true);
                if (name == "revision") revision = text.ReadToEnd().Trim().ToLowerInvariant();
                else target = text.ReadToEnd().Trim();
            }
            if (name == "pnt")
            {
                entry.DataStream!.ReadExactly(elf);
                if (elf[..6].SequenceEqual("\u007fELF\u0002\u0001"u8))
                    architecture = (elf[18], elf[19]) switch { (62, 0) => "x64", (183, 0) => "arm64", _ => null };
            }
            if (name == WebBundle.Archive) VerifyWeb(entry.DataStream!, entry.Length);
        }
        if (!Required.All(entries.Contains) || architecture is null || revision is not { Length: 40 } ||
            !revision.All(Uri.IsHexDigit) || expectedRevision is not null && revision != expectedRevision)
            throw new InvalidDataException("Комплект PNT неполный или не соответствует запрошенной версии.");
        if ((target is not null && !LinuxTargets.Contains(target)) || (requireTarget && target is null) ||
            (expectedTarget is not null && target is not null && target != expectedTarget) ||
            ((target ?? expectedTarget) is { } platform && !platform.StartsWith("linux-" + architecture + "-", StringComparison.Ordinal)))
            throw new InvalidDataException("Комплект PNT не соответствует платформе целевого сервера.");
        return (revision, entries.Contains("apt/complete") && entries.Any(name => name.EndsWith(".deb", StringComparison.Ordinal)));
    }

    internal static void VerifyWeb(Stream input, long length)
    {
        if (length is <= 0 or > WebBundle.Maximum)
            throw new InvalidDataException("Недопустимый размер комплекта веб-панели PNT.");
        try
        {
            var bytes = new byte[(int)length];
            input.ReadExactly(bytes);
            if (input.ReadByte() != -1)
                throw new InvalidDataException("Длина архива не совпала.");
            using var web = new MemoryStream(bytes, writable: false);
            WebBundle.Read(web);
        }
        catch (Exception error) when (error is IOException or InvalidDataException)
        { throw new InvalidDataException("Некорректный комплект веб-панели PNT. " + error.Message, error); }
    }

    internal static async Task DownloadLinux(HttpClient http, string revision, string target, string destination,
        CancellationToken token, string? configuredSource = null)
    {
        var origins = new List<Uri>();
        if (!string.IsNullOrWhiteSpace(configuredSource))
        {
            if (!Uri.TryCreate(configuredSource.Trim().TrimEnd('/') + "/", UriKind.Absolute, out var mirror) ||
                mirror.Scheme != Uri.UriSchemeHttps || mirror.UserInfo.Length != 0 || mirror.Query.Length != 0 || mirror.Fragment.Length != 0 ||
                !mirror.AbsolutePath.EndsWith('/'))
                throw new IOException("В release-source укажите базовый HTTPS-адрес зеркала комплектов PNT.");
            origins.Add(mirror);
        }
        origins.Add(new Uri(GitHub));
        var errors = new List<string>();
        foreach (var origin in origins.Distinct())
        {
            var asset = new Uri(origin, $"pnt-kit-{revision}/pnt-{target}.tar.gz");
            try
            {
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
                attempt.CancelAfter(TimeSpan.FromMinutes(5));
                var budget = attempt.Token;
                await using var checksum = await http.GetStreamAsync(new Uri(asset.AbsoluteUri + ".sha256"), budget);
                var bytes = new byte[256];
                var length = await checksum.ReadAtLeastAsync(bytes, bytes.Length, false, budget);
                var hex = Encoding.ASCII.GetString(bytes, 0, length).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                if (length == bytes.Length || hex is not { Length: 64 } || !hex.All(Uri.IsHexDigit))
                    throw new InvalidDataException("Некорректная контрольная сумма релиза.");
                using var response = await http.GetAsync(asset, HttpCompletionOption.ResponseHeadersRead, budget);
                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength > ComponentCache.MaxSize)
                    throw new InvalidDataException("Комплект PNT превышает допустимый размер.");
                await using (var input = await response.Content.ReadAsStreamAsync(budget))
                await using (var output = File.Open(destination, FileMode.CreateNew))
                {
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    var buffer = new byte[128 * 1024];
                    var total = 0L;
                    int count;
                    while ((count = await input.ReadAsync(buffer, budget)) > 0)
                    {
                        total += count;
                        if (total > ComponentCache.MaxSize) throw new InvalidDataException("Комплект PNT превышает допустимый размер.");
                        hash.AppendData(buffer, 0, count);
                        await output.WriteAsync(buffer.AsMemory(0, count), budget);
                    }
                    if (!Convert.ToHexString(hash.GetHashAndReset()).Equals(hex, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Контрольная сумма комплекта PNT не совпала.");
                }
                if (!InspectLinux(destination, target, revision, requireTarget: true).Complete)
                    throw new InvalidDataException("Релиз не содержит полного комплекта зависимостей Debian.");
                return;
            }
            catch (Exception e) when (e is IOException or HttpRequestException or InvalidDataException ||
                e is OperationCanceledException && !token.IsCancellationRequested)
            {
                File.Delete(destination);
                errors.Add(origin.Host + " — " + e.Message);
            }
        }
        throw new IOException($"Комплект PNT для {target}, SHA {revision}, недоступен. {string.Join(" | ", errors)}");
    }
}
