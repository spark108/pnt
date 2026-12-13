using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Transport;

namespace Pnt.Storage;

internal sealed partial class StorageControl
{
    sealed record ImportDestination(bool Exists, bool Directory);
    sealed record ImportItem(string Source, string Target, bool Directory, long Size);

    internal static async Task<int> Import(X509Certificate2 cert, int port, string secret, string source, string destination,
        string[] options, CancellationToken token)
    {
        source = Path.GetFullPath(source);
        StorageDisk.CheckPath(source);
        var dryRun = options.Contains("--dry-run", StringComparer.Ordinal);
        var area = Area(options.Where(option => option != "--dry-run").ToArray());
        var target = "/" + string.Join('/', StoragePath.Parse(destination));
        var items = new List<ImportItem>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        Collect(source, target);
        if (target != "/")
        {
            var parent = target[..target.LastIndexOf('/')];
            var info = await Probe(parent.Length == 0 ? "/" : parent);
            if (!info.Exists || !info.Directory) throw new DirectoryNotFoundException("Родительский каталог назначения не найден.");
        }
        var directories = new HashSet<string>(StringComparer.Ordinal);
        var conflicts = new List<string>();
        foreach (var item in items)
        {
            var parent = item.Target[..(item.Target.LastIndexOf('/') + 1)].TrimEnd('/');
            var known = item.Target != "/" && directories.Contains(parent.Length == 0 ? "/" : parent)
                ? new ImportDestination(false, false) : await Probe(item.Target);
            if (known.Exists && (!known.Directory || !item.Directory)) conflicts.Add(item.Target);
            else if (!known.Exists && item.Directory) directories.Add(item.Target);
        }
        Console.WriteLine(JsonSerializer.Serialize(new { Area = area, Path = target, Files = items.Count(item => !item.Directory),
            Directories = directories.Count, Bytes = items.Sum(item => item.Size), Conflicts = conflicts, DryRun = dryRun }, App.Json));
        if (conflicts.Count != 0) return 1;
        if (dryRun) return 0;
        foreach (var item in items)
        {
            token.ThrowIfCancellationRequested();
            if (item.Directory)
            {
                if (!directories.Contains(item.Target)) continue;
                using var peer = await Send(["mkdir", item.Target, "--area", area]);
                CheckResult(await Peer.Read(peer.Stream, token));
                continue;
            }
            StorageDisk.CheckPath(Path.GetDirectoryName(item.Source)!);
            if ((File.GetAttributes(item.Source) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Файл подменён ссылкой во время импорта.");
            using var input = new FileStream(item.Source, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, useAsync: true);
            if (input.Length != item.Size) throw new IOException("Размер исходного файла изменился во время импорта.");
            using var connection = await Send(["write", "-", item.Target, "--area", area, "--new"]);
            var ready = await Peer.Read(connection.Stream, token);
            if (ready?.Type != Ready) CheckResult(ready);
            CheckResult(await Upload(connection.Stream, input, token));
        }
        return 0;

        void Collect(string path, string location)
        {
            token.ThrowIfCancellationRequested();
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Импорт каталога со ссылками запрещён: " + path);
            if (!names.Add(StoragePath.Key(location))) throw new IOException("Имена совпадают без учёта регистра: " + location);
            var directory = (attributes & FileAttributes.Directory) != 0;
            items.Add(new(path, location, directory, directory ? 0 : new FileInfo(path).Length));
            if (directory)
                foreach (var entry in Directory.EnumerateFileSystemEntries(path).Order(StringComparer.Ordinal))
                    Collect(entry, location.TrimEnd('/') + "/" + StoragePath.Name(Path.GetFileName(entry)));
        }

        async Task<ImportDestination> Probe(string path)
        {
            using var peer = await Send(["import-probe", path, "--area", area]);
            var response = await Peer.Read(peer.Stream, token);
            CheckResult(response);
            return response!.StoreData?.Deserialize<ImportDestination>(App.Json) ?? throw new IOException("Ответ ядра Storage неполон.");
        }

        async Task<Peer> Send(string[] arguments)
        {
            var peer = await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(cert), cert, token, port);
            try
            {
                await Peer.Send(peer.Stream, new Message(Request, Secret: secret, StoreData: JsonSerializer.SerializeToElement(arguments, App.Json)), token);
                return peer;
            }
            catch { peer.Dispose(); throw; }
        }
    }
}
