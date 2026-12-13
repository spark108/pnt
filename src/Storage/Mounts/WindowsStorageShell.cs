using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace Pnt.Storage;

[SupportedOSPlatform("windows")]
internal static class WindowsStorageShell
{
    const string ClassId = "{1D965CB0-6934-42EB-95C7-9CDFCE2CE268}";
    const string Title = "PNT Storage Properties";

    internal static void Install()
    {
        using var resource = typeof(WindowsStorageShell).Assembly.GetManifestResourceStream("pnt.storage.windows-properties") ??
            throw new IOException("В сборке PNT отсутствует расширение свойств Проводника.");
        using var image = new MemoryStream();
        resource.CopyTo(image);
        var bytes = image.ToArray();
        var digest = SHA256.HashData(bytes);
        // Explorer may keep an older DLL mapped until the next session. Use a separate path for each build.
        var root = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var product = Path.Combine(root, "PNT");
        Directory.CreateDirectory(product);
        StorageDisk.CheckPath(product);
        var directory = Path.Combine(product, "StorageShell");
        Directory.CreateDirectory(directory);
        StorageDisk.CheckPath(directory);
        var library = Path.Combine(directory, "pnt-properties-" + Convert.ToHexStringLower(digest) + ".dll");
        if (!File.Exists(library))
        {
            var staged = library + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    file.Write(bytes);
                    file.Flush(true);
                }
                StorageDisk.Publish(staged, library);
            }
            finally { File.Delete(staged); }
        }
        if ((File.GetAttributes(library) & FileAttributes.ReparsePoint) != 0 ||
            !SHA256.HashData(File.ReadAllBytes(library)).AsSpan().SequenceEqual(digest))
            throw new IOException("Контрольная сумма расширения Проводника PNT не совпадает.");

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var server = machine.CreateSubKey($@"SOFTWARE\Classes\CLSID\{ClassId}\InprocServer32");
        server.SetValue(null, library);
        server.SetValue("ThreadingModel", "Apartment");
        using var approved = machine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved");
        approved.SetValue(ClassId, Title);
        using var handler = machine.CreateSubKey(@"SOFTWARE\Classes\*\shellex\PropertySheetHandlers\PNTStorage");
        handler.SetValue(null, ClassId);
        using var folders = machine.CreateSubKey(@"SOFTWARE\Classes\Directory\shellex\PropertySheetHandlers\PNTStorage");
        folders.SetValue(null, ClassId);
        SHChangeNotify(0x08000000, 0, IntPtr.Zero, IntPtr.Zero); // SHCNE_ASSOCCHANGED
    }

    [DllImport("shell32.dll")]
    static extern void SHChangeNotify(uint eventId, uint flags, IntPtr first, IntPtr second);
}
