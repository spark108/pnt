using System.Security.Cryptography.X509Certificates;
using Pnt.Update;

namespace Pnt.Cli;

internal static class UpdateCommand
{
    internal static async Task<int> Run(X509Certificate2 identity, string action)
    {
        // The existing read-only status request also works with coordinators that predate the logs command.
        Print(await CoordinatorUpdateControl.Request(identity, action == "logs" ? "status" : action), action);
        return 0;
    }

    internal static void Print(CoordinatorUpdateView view, string action)
    {
        var writer = Console.Out;
        if (action == "logs")
        {
            if (view.Errors is not { Length: > 0 } errors)
            {
                writer.WriteLine("Журнал ошибок обновления пуст.");
                return;
            }
            writer.WriteLine("Ошибки координатора");
            foreach (var error in errors) writer.WriteLine($"{Stamp(error.At)} · {error.Operation:N} · {Value(error.Detail)}");
            return;
        }

        if (action == "check")
        {
            writer.WriteLine($"Текущая версия — {Value(view.CurrentVersion)}");
            writer.WriteLine($"Доступная версия — {Value(view.AvailableVersion)}");
            if (view.Detail is { Length: > 0 } checkDetail) writer.WriteLine(Value(checkDetail));
            return;
        }

        writer.WriteLine($"Режим кластера — {Value(view.Mode)}. Координатор — {Value(view.Coordinator)}.");
        writer.WriteLine($"Текущая версия — {Value(view.CurrentVersion)}");
        if (view.AvailableVersion is not null) writer.WriteLine($"Доступная версия — {Value(view.AvailableVersion)}");
        if (view.Operation is { } operation)
        {
            var kind = operation.PrepareOnly ? "Подготовка комплектов" : "Обновление";
            writer.WriteLine($"{kind} по заявке {operation.Id:N} от узла {Value(operation.RequestedBy)}. Состояние — {Phase(operation.Phase)}.");
            if (view.Release is not null) writer.WriteLine($"Целевая ревизия — {Value(view.Release)}");
        }
        else if (view.Detail is null) writer.WriteLine("Заявок на обновление пока нет.");
        if (view.Detail is { Length: > 0 } detail) writer.WriteLine(Value(detail));
        if (view.LastPrepare is { } preparation)
            writer.WriteLine($"Последняя успешная подготовка — {Stamp(preparation.At)}, {Value(preparation.Release)}");
        if (view.LastUpdate is { } update)
            writer.WriteLine($"Последнее успешное обновление — {Stamp(update.At)}, {Value(update.Release)}");
        if (view.Packages.Length > 0)
        {
            writer.WriteLine("Комплекты обновления");
            CliOutput.Table(["Платформа", "Состояние в PNT Storage", "SHA-256"], view.Packages.Select(package =>
                new CliCell[] { Value(package.Platform), Phase(package.State), Value(package.Sha256) }));
            foreach (var package in view.Packages.Where(package => !string.IsNullOrWhiteSpace(package.Error)))
                writer.WriteLine($"Комплект {Value(package.Platform)} — {Value(package.Error)}");
        }
        if (view.Nodes.Length > 0)
        {
            writer.WriteLine(view.Operation is null ? "Узлы кластера" : "Участники обновления");
            CliOutput.Table(["ID", "Имя", "Платформа", "Установлено", "Аудит", "Локальный комплект", "Состояние", "Сбои"],
                view.Nodes.Select(node => new CliCell[] { Value(node.Id), Value(node.Name), Value(node.Platform),
                    Value(node.Installed), node.Audit ? "да" : "—", node.Staged ? "готов" : node.Audit ? "подготовка" : "—", Phase(node.State),
                    node.Failures.ToString() }));
            foreach (var node in view.Nodes.Where(node => !string.IsNullOrWhiteSpace(node.Error)))
                writer.WriteLine($"Узел {Value(node.Id)} — {Value(node.Error)}");
        }
    }

    static string Value(string? value) => string.IsNullOrEmpty(value) ? "—" : CliOutput.Clean(value);
    static string Stamp(long at) => DateTimeOffset.FromUnixTimeMilliseconds(at).ToString("u");

    static string Phase(string value) => value switch
    {
        "requested" => "заявка принята",
        "preparing" => "подготовка",
        "prepared" => "подготовлено",
        "fetching" => "поиск и загрузка комплекта",
        "building" => "сборка",
        "publishing" => "загрузка в PNT Storage",
        "stored" => "доступен в PNT Storage",
        "available" => "доступен",
        "installing" or "running" => "идёт установка",
        "completing" => "ожидание подтверждений",
        "ready" => "готово",
        "up-to-date" => "последняя версия уже установлена",
        "pending" => "ожидает",
        "updated" => "обновлён",
        "skipped" => "пропущен",
        "failed" or "error" => "ошибка",
        "aborting" => "отмена",
        "aborted" => "отменено",
        "unknown" => "нет данных",
        "audit-administrator" => "требуется решение администратора",
        _ => Value(value)
    };
}
