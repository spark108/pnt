using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed class StorageControl : IDisposable
{
    internal const string Request = "storage-local";
    const string Result = "storage-local-result";
    const string Authority = "authority.key";
    readonly string directory;
    readonly string node;
    readonly string mountRoot;
    readonly object gate = new();
    readonly byte[]? authority;
    readonly string? initializationError;
    StorageBlockStore? store;
    bool stopped;

    internal StorageControl(string data, string node)
    {
        directory = Path.Combine(data, "storage");
        this.node = node;
        mountRoot = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PNT", "mount", "storage")
            : "/opt/pnt/storage";
        try
        {
            StorageDisk.CheckPath(data);
            Directory.CreateDirectory(directory);
            StorageDisk.ProtectDirectory(directory);
            var key = Path.Combine(directory, Authority);
            if (!File.Exists(key)) CreateAuthority(key);
            authority = ReadAuthority(key);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            initializationError = e.Message;
            Console.Error.WriteLine("pnt: Storage: " + initializationError);
        }
    }

    static void CreateAuthority(string path)
    {
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(RandomNumberGenerator.GetBytes(32));
                file.Flush(flushToDisk: true);
            }
            StorageDisk.Publish(temp, path);
            StorageDisk.SyncDirectory(Path.GetDirectoryName(path)!);
        }
        finally { File.Delete(temp); }
    }

    static byte[] ReadAuthority(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Недопустимая ссылка на ключ управления PNT Storage.");
        using var file = File.OpenRead(path);
        if (file.Length != 32) throw new IOException("Повреждён ключ управления PNT Storage.");
        var bytes = new byte[32];
        file.ReadExactly(bytes);
        return bytes;
    }

    internal async Task Serve(Stream stream, Message request, CancellationToken token)
    {
        Message result;
        try
        {
            if (authority is null) throw new IOException(initializationError);
            if (!Authorized(request.Secret)) throw new UnauthorizedAccessException("Управление Storage требует root или администратора.");
            var args = request.StoreData?.Deserialize<string[]>(App.Json);
            if (args is not { Length: > 0 and <= 12 } || args.Any(arg => arg is null || arg.Length > 4096))
                throw new ArgumentException("Недопустимая команда Storage.");
            lock (gate)
            {
                token.ThrowIfCancellationRequested();
                if (stopped) throw new IOException("Служба PNT Storage останавливается.");
                store ??= new StorageBlockStore(Path.Combine(directory, "metadata"), mountRoot, node, cancellation: token);
                result = new Message(Result, StoreData: JsonSerializer.SerializeToElement(Execute(store, args, token), App.Json));
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            result = new Message(Result, Error: e.Message);
        }
        await Peer.Send(stream, result, token);
    }

    bool Authorized(string? encoded)
    {
        Span<byte> buffer = stackalloc byte[32];
        return encoded is { Length: 44 } && Convert.TryFromBase64String(encoded, buffer, out var count) &&
            count == buffer.Length && CryptographicOperations.FixedTimeEquals(buffer, authority);
    }

    static object Execute(StorageBlockStore store, string[] args, CancellationToken token)
    {
        if (args is ["status"] or ["volume", "list"]) return store.Status();
        if (args is ["volume", "status", var which])
            return store.Status().Volumes.SingleOrDefault(item => item.Id == Id(which)) ??
                throw new ArgumentException("Область Storage не найдена.");
        if (args is ["volume", "add", var path, .. var options])
            return store.Add(path, OptionSize(options, "--limit") ?? long.MaxValue, OptionSize(options, "--reserve") ?? 0,
                OptionInteger(options, "--priority") ?? 0);
        if (args is ["volume", "limit", var quotaId, var limit, .. var quotaOptions])
            return store.Configure(Id(quotaId), Size(limit), OptionSize(quotaOptions, "--reserve"));
        if (args is ["volume", "mode", var modeId, var mode])
            return store.Configure(Id(modeId), mode: mode switch
            {
                "read-write" => StorageVolumeMode.ReadWrite,
                "read-only" => StorageVolumeMode.ReadOnly,
                "offline" => StorageVolumeMode.Offline,
                _ => throw new ArgumentException("Укажите read-write, read-only или offline.")
            });
        if (args is ["volume", "remove", var removeId, "--confirm"])
        {
            store.Remove(Id(removeId));
            return "Пустая область исключена из конфигурации Storage.";
        }
        if (args is ["scrub"]) return store.Scrub(cancellation: token);
        if (args is ["scrub", "--volume", var scrubId]) return store.Scrub(Id(scrubId), token);
        throw new ArgumentException("Неизвестная или неподтверждённая команда Storage.");
    }

    static Guid Id(string value) => Guid.TryParse(value, out var id) && id != Guid.Empty
        ? id : throw new ArgumentException("Укажите корректный идентификатор области Storage.");

    static string? Option(string[] options, string name)
    {
        for (var i = 0; i < options.Length - 1; i += 2)
            if (options[i] == name) return options[i + 1];
        return null;
    }

    static long? OptionSize(string[] options, string name) => Option(options, name) is { } value ? Size(value) : null;

    static int? OptionInteger(string[] options, string name) => Option(options, name) is not { } value ? null :
        int.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var result) ? result :
        throw new ArgumentException("Приоритет должен быть целым числом.");

    static long Size(string value)
    {
        long unit = 1;
        var suffix = value.Length >= 3 ? value[^3..].ToLowerInvariant() : "";
        if (suffix is "kib" or "mib" or "gib")
        {
            value = value[..^3];
            unit = suffix switch { "kib" => 1024L, "mib" => 1024L * 1024, _ => 1024L * 1024 * 1024 };
        }
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var result) || result > long.MaxValue / unit)
            throw new ArgumentException("Укажите неотрицательный размер в байтах, KiB, MiB или GiB.");
        return result * unit;
    }

    internal static async Task<int> Command(string data, X509Certificate2 cert, string[] args,
        int port = 442, CancellationToken cancellation = default)
    {
        LocalAccess.DemandAdministrator();
        if (args is ["volume", "remove", var id] && !Console.IsInputRedirected)
        {
            Console.Error.Write($"Исключить пустую область {id}? [y/N] ");
            if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase)) return 1;
            args = [.. args, "--confirm"];
        }
        if (args is ["volume", "remove", _])
            throw new ArgumentException("Для исключения области требуется --confirm или интерактивное подтверждение.");
        if (args is ["volume", "add", var path, .. _]) args[2] = Path.GetFullPath(path);
        var authorityPath = Path.Combine(data, "storage", Authority);
        if (!File.Exists(authorityPath))
            throw new IOException("Ключ управления Storage недоступен. Проверьте запуск обновлённой службы PNT и права администратора.");
        var secret = Convert.ToBase64String(ReadAuthority(authorityPath));
        using var peer = await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(cert), cert, cancellation, port);
        await Peer.Send(peer.Stream, new Message(Request, Secret: secret,
            StoreData: JsonSerializer.SerializeToElement(args, App.Json)), cancellation);
        var response = await Peer.Read(peer.Stream, cancellation);
        if (response?.Type != Result) throw new IOException(response?.Error ?? "Ядро PNT не поддерживает локальное хранилище.");
        if (response.Error is { } error) throw new IOException(error);
        var payload = response.StoreData ?? throw new IOException("Ядро PNT не вернуло данные Storage.");
        if (args is ["status"] or ["volume", "list"])
        {
            var status = payload.Deserialize<StorageStatus>(App.Json)!;
            CliOutput.Table(["ID", "Каталог", "Состояние", "Занято", "Резерв", "Доступно для записи", "Ошибка"],
                status.Volumes.Select(volume => new CliCell[] { volume.Id.ToString("N"), volume.Path, volume.State.ToString(),
                    volume.Used.ToString(), volume.Reserve.ToString(), volume.Writable.ToString(), volume.Error ?? "" }));
            Console.WriteLine($"Физические тома: доступно {status.Free} / {status.Capacity} байт. Резерв метаданных: {status.MetadataReserve} байт.");
        }
        else Console.WriteLine(JsonSerializer.Serialize(payload, new JsonSerializerOptions(App.Json) { WriteIndented = true }));
        return 0;
    }

    public void Dispose()
    {
        lock (gate)
        {
            stopped = true;
            store?.Dispose();
            if (authority is not null) CryptographicOperations.ZeroMemory(authority);
        }
    }
}
