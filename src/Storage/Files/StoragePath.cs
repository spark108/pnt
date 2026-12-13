using System.Buffers;
using System.Text;

namespace Pnt.Storage;

internal static class StoragePath
{
    static readonly SearchValues<char> Invalid = SearchValues.Create("<>:\"\\|?*");

    internal static string Name(string input)
    {
        var name = input.Normalize(NormalizationForm.FormC);
        if (name is "" or "." or ".." || name.Length > 255 || Encoding.UTF8.GetByteCount(name) > 255 ||
            name.EndsWith('.') || name.EndsWith(' ') || name.Contains('/') ||
            name.AsSpan().ContainsAny(Invalid) || name.Any(char.IsControl))
            throw new ArgumentException("Недопустимое имя в PNT Storage.");
        var device = name.Split('.', 2)[0].TrimEnd(' ').ToUpperInvariant();
        if (device is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
            device.Length == 4 && (device.StartsWith("COM", StringComparison.Ordinal) ||
                device.StartsWith("LPT", StringComparison.Ordinal)) && "123456789¹²³".Contains(device[3]))
            throw new ArgumentException("Имя зарезервировано в Windows.");
        return name;
    }

    internal static string Key(string name) => name.ToUpperInvariant();
    internal static bool IsHiddenName(string name) => name.StartsWith('.');

    internal static string[] Parse(string input)
    {
        if (input.Length > 4096) throw new ArgumentException("Слишком длинный путь PNT Storage.");
        // Treat the argument as a logical path, independently of the caller's operating system.
        return input.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Name).ToArray();
    }
}
