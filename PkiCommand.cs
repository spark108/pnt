using System.Security.Cryptography.X509Certificates;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Pnt;

internal static class PkiCommand
{
    internal const string Request = "local-pki";
    const int MaximumCrlBytes = 1024 * 1024;
    static readonly JsonSerializerOptions DisplayJson = new(App.Json)
        { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    internal static async Task<int> Run(X509Certificate2 identity, string[] args, CancellationToken token = default)
    {
        var request = await MakeRequest(args, token);
        var reply = await CoordinatorMigration.Request(identity,
            request with { Secret = StorageControl.ReadLocalAuthority(App.Dir) }, TimeSpan.FromMinutes(2), token);
        if (request.Name == "status")
        {
            if (reply.StoreData is not { ValueKind: JsonValueKind.Object } data)
                throw new IOException("Локальная служба не вернула состояние ЦС PNT.");
            if (args is ["status", "--json"]) Console.WriteLine(JsonSerializer.Serialize(data, DisplayJson));
            else PrintStatus(data);
        }
        else if (reply.StoreData is { ValueKind: JsonValueKind.Object } result && Value(result, "message") is { } message)
            Console.WriteLine(message);
        else Console.WriteLine(request.Name switch
        {
            "revoke" => "Запрос отзыва принят главным координатором.",
            "import-crl" => "Список отзыва принят главным координатором.",
            _ => "Запрос замены корня принят главным координатором. Проверьте состояние командой pnt pki status."
        });
        return 0;
    }

    internal static async Task<Message> MakeRequest(string[] args, CancellationToken token)
    {
        switch (args)
        {
            case ["status"] or ["status", "--json"]:
                return new(Request, Name: "status");
            case ["revoke", var node, var profile]:
                if (node.Length != 16 || !node.All(Uri.IsHexDigit))
                    throw new ArgumentException("Укажите 16-значный ID узла.");
                if (profile is not ("acp" or "ftps")) throw new ArgumentException("Укажите профиль acp или ftps.");
                return new(Request, Name: "revoke", Target: node.ToLowerInvariant(), Host: profile);
            case ["import-crl", var path]:
                await using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                    bufferSize: 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    var length = file.Length;
                    if (length is < 1 or > MaximumCrlBytes)
                        throw new IOException("Размер списка отзыва должен быть от 1 байта до 1 МиБ.");
                    var bytes = new byte[(int)length];
                    await file.ReadExactlyAsync(bytes, token);
                    if (await file.ReadAsync(new byte[1], token) != 0)
                        throw new IOException("Файл списка отзыва изменился во время чтения.");
                    return new(Request, Name: "import-crl", StoreData: JsonSerializer.SerializeToElement(bytes, App.Json));
                }
            case ["rotate-root", "planned" or "compromised"]:
                return new(Request, Name: "rotate-root", Command: args[1]);
            case ["rotate-root", _]:
                throw new ArgumentException("Укажите режим planned или compromised.");
            default:
                throw new ArgumentException("Укажите подкоманду pki status, revoke, import-crl или rotate-root.");
        }
    }

    static void PrintStatus(JsonElement data)
    {
        Console.WriteLine($"Главный координатор — {Value(data, "coordinator") ?? "не назначен"}.");
        if (Value(data, "rootFingerprint") is { } root) Console.WriteLine($"Отпечаток корня — {root}.");
        if (Value(data, "backupPath") is { } path) Console.WriteLine($"Локальный ключ для резервного копирования — {path}");
        if (data.TryGetProperty("rotation", out var rotation) && rotation.ValueKind == JsonValueKind.Object)
            Console.WriteLine($"Замена корня — {Value(rotation, "mode") ?? "—"} · {Value(rotation, "phase") ?? "—"}.");
        if (Value(data, "error") is { } error) Console.WriteLine($"Состояние ЦС — {error}");
        if (!data.TryGetProperty("certificates", out var entries) || entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() == 0)
        {
            Console.WriteLine("Выпущенных сертификатов пока нет.");
            return;
        }
        CliOutput.Table(["Узел", "Служба", "Серийный номер", "Действует до", "Состояние", "Применён"],
            entries.EnumerateArray().Select(entry => new CliCell[]
            {
                Value(entry, "node") ?? "—", Value(entry, "profile") ?? "—", Value(entry, "serial") ?? "—",
                Value(entry, "notAfter") ?? "—", CertificateStatus(Value(entry, "status")),
                entry.TryGetProperty("applied", out var applied) && applied.ValueKind == JsonValueKind.True ? "да" : "нет"
            }));
    }

    static string? Value(JsonElement entry, string property) => entry.TryGetProperty(property, out var value) &&
        value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text ? CliOutput.Clean(text) : null;

    static string CertificateStatus(string? value) => value switch
    {
        "valid" => "действует",
        "expiring" => "скоро истекает",
        "expired" => "истёк",
        "revoked" => "отозван",
        _ => value ?? "—"
    };
}
