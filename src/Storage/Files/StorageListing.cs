using System.Globalization;
using System.Text.Json;
using Spectre.Console;
using Pnt.Cli;

namespace Pnt.Storage;

internal static class StorageListing
{
    static readonly string[] SizeUnits = ["B", "K", "M", "G", "T", "P", "E"];

    internal static bool HasDrive(string path) => path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':';
    internal static bool IsRelative(string path) => !HasDrive(path) && !path.StartsWith('/') && !path.StartsWith('\\');

    internal static (string Area, string Path) Resolve(string path, string? area, StorageMountStatus[] mounts, string? workingDirectory = null)
    {
        if (path.Length > 4096) throw new ArgumentException("Слишком длинный путь PNT Storage.");
        var normalized = path.Replace('\\', '/');
        if (normalized.StartsWith("//", StringComparison.Ordinal))
            throw new ArgumentException("Укажите путь в области PNT Storage или букву её диска.");
        if (HasDrive(normalized))
        {
            var drive = normalized[..2];
            if (normalized.Length > 2 && normalized[2] != '/')
                throw new ArgumentException($"Укажите абсолютный путь вида {drive}\\папка.");
            var mount = mounts.FirstOrDefault(item => item.Mounted && item.Path is { } mountedPath &&
                string.Equals(mountedPath.TrimEnd('\\', '/'), drive, StringComparison.OrdinalIgnoreCase));
            if (mount is null) throw new IOException($"Диск {drive} не смонтирован как область PNT Storage.");
            if (area is not null && !string.Equals(StoragePath.Name(area), mount.Name, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"Диск {drive} относится к области «{mount.Name}».");
            area = mount.Name;
            normalized = normalized[2..];
        }
        else if (area is null && workingDirectory is not null && IsRelative(path))
        {
            var cwd = workingDirectory.Replace('\\', '/').TrimEnd('/');
            var comparison = HasDrive(cwd) ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            foreach (var mount in mounts)
            {
                if (!mount.Mounted || mount.Path is not { } mountedPath) continue;
                var root = mountedPath.Replace('\\', '/').TrimEnd('/');
                if (!string.Equals(cwd, root, comparison) && !cwd.StartsWith(root + '/', comparison)) continue;
                area = mount.Name;
                normalized = cwd[root.Length..] + '/' + normalized;
                break;
            }
        }

        var segments = new List<string>();
        foreach (var part in normalized.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".") continue;
            if (part == "..")
            {
                if (segments.Count > 0) segments.RemoveAt(segments.Count - 1);
                continue;
            }
            segments.Add(StoragePath.Name(part));
        }
        return (area ?? "general", "/" + string.Join('/', segments));
    }

    internal static void Print(StorageFileInfo[] entries, string[] options)
    {
        var sorted = options.Contains("--size") ? entries.OrderByDescending(Size) :
            options.Contains("--time") ? entries.OrderByDescending(Modified) : null;
        var names = sorted is null ? entries.OrderBy(entry => entry.Entry.Name, StringComparer.CurrentCultureIgnoreCase) :
            sorted.ThenBy(entry => entry.Entry.Name, StringComparer.CurrentCultureIgnoreCase);
        var ordered = (options.Contains("--reverse") ? names.Reverse() : names).ToArray();
        if (options.Contains("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(ordered, new JsonSerializerOptions(App.Json) { WriteIndented = true }));
            return;
        }
        if (ordered.Length == 0) return;

        var interactive = !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("TERM") != "dumb";
        var colorIndex = Array.IndexOf(options, "--color");
        var mode = colorIndex < 0 ? "auto" : options.ElementAtOrDefault(colorIndex + 1);
        var color = mode switch
        {
            "auto" => interactive && Environment.GetEnvironmentVariable("NO_COLOR") is null,
            "always" => true,
            "never" => false,
            _ => throw new ArgumentException("Цвет принимает значения auto, always или never.")
        };
        CliOutput.Initialize();

        if (options.Contains("--long"))
        {
            var human = options.Contains("--human-readable");
            var sizes = ordered.Select(entry => FormatSize(Size(entry), human)).ToArray();
            var sizeWidth = sizes.Max(size => size.Length);
            for (var i = 0; i < ordered.Length; i++)
            {
                var entry = ordered[i];
                var type = entry.Entry.Directory ? 'd' : '-';
                Console.WriteLine($"{type} {sizes[i].PadLeft(sizeWidth)} {FormatDate(Modified(entry)),16} {FormatName(entry, color)}");
            }
        }
        else if (interactive && !options.Contains("--one-per-line"))
        {
            var console = AnsiConsole.Create(new AnsiConsoleSettings
            {
                Out = new AnsiConsoleOutput(Console.Out),
                Ansi = color ? AnsiSupport.Yes : AnsiSupport.No,
                ColorSystem = color ? ColorSystemSupport.Detect : ColorSystemSupport.NoColors,
                Interactive = InteractionSupport.No
            });
            console.Write(new Columns(ordered.Select(entry => new Text(CliOutput.Clean(entry.Entry.Name),
                new Style(color && entry.Entry.Directory ? Color.Blue : null)))) { Padding = new Padding(0, 0, 2, 0) });
        }
        else
        {
            foreach (var entry in ordered) Console.WriteLine(FormatName(entry, color));
        }
    }

    static long? Size(StorageFileInfo entry) => entry is { Entry.Directory: false, Heads: [var version] } ? version.Size : null;

    static long Modified(StorageFileInfo entry) => entry.Heads.Length == 0 ? entry.Created : entry.Heads.Max(version => version.Created);

    static string FormatDate(long timestamp) => timestamp is > 0 and <= 253402300799999
        ? DateTimeOffset.FromUnixTimeMilliseconds(timestamp).ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "—";

    static string FormatSize(long? bytes, bool human)
    {
        if (bytes is null) return "—";
        if (!human || bytes < 1024) return bytes.Value.ToString(CultureInfo.InvariantCulture);
        var value = (decimal)bytes.Value;
        var unit = 0;
        while (value >= 1024 && unit < SizeUnits.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        return value.ToString("0.#", CultureInfo.InvariantCulture) + SizeUnits[unit];
    }

    static string FormatName(StorageFileInfo entry, bool color)
    {
        var name = CliOutput.Clean(entry.Entry.Name);
        return color && entry.Entry.Directory ? $"\u001b[34m{name}\u001b[0m" : name;
    }
}
