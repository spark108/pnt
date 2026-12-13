using System.Globalization;
using Pnt.Storage;

namespace Pnt.Cli;

internal static class WindowsStorageProperties
{
    // WinFsp accepts vendor device controls with METHOD_BUFFERED. The I/O manager enforces the access bits.
    internal const uint QueryCode = 0x8a976000;
    internal const uint RestoreCode = 0x8a97a004;
    internal const uint PriorityCode = 0x8a97a008;
    internal const int BufferSize = 4096;
    const int VersionsPerPage = 16;
    static readonly CultureInfo DisplayCulture = CultureInfo.GetCultureInfo("ru-RU");

    internal static string Execute(StorageControl core, StorageNetwork network, StorageArea area, StorageFileInfo opened,
        string command, bool write, CancellationToken token)
    {
        try
        {
            var file = opened.Entry.Id;
            var virtualFile = opened.Heads.Any(version => version.Profile is "pnt-system-view" or StorageSystemLocalFiles.Profile);
            if (write)
            {
                if (virtualFile || opened.Entry.Directory || !Guid.TryParse(command, out var revision))
                    throw new ArgumentException("Укажите версию этого файла PNT.");
                core.UseFilesAsync(files => files.RestoreInspected(area.Name, file, revision, network, token), token).GetAwaiter().GetResult();
                return Reply();
            }
            if (command == "priority") return PriorityInfo(core, area, opened, virtualFile, token);
            if (command == "info")
            {
                if (opened.Entry.Directory)
                    return Reply(rows:
                    [
                        Row("Папка", opened.Entry.Name), Row("Область", area.Name), Row("ID папки", file.ToString("D")),
                        Row("Создана", Date(opened.Created)), Row("Запись", AccessLabel(area))
                    ]);
                var current = virtualFile ? opened : core.UseFiles(files => files.InspectFile(file), token);
                var head = current.Heads.FirstOrDefault();
                var coverage = !virtualFile && current.Heads is [var version]
                    ? core.UseFiles(files => files.InspectCoverage(file, version.Id), token) : null;
                return Reply(rows:
                [
                    Row("Файл", current.Entry.Name), Row("Область", area.Name), Row("ID файла", file.ToString("D")),
                    Row("Размер", head is null ? "—" : Number(head.Size) + " байт"),
                    Row("На этом узле", coverage is null ? "—" : Percent(coverage.LocalBytes, head!.Size)),
                    Row("Отказоустойчивость", coverage?.Resilience is { } resilience ? FormatResilience(resilience) : "—"),
                    Row("Создан", Date(current.Created)), Row("Изменён", head is null ? "—" : Date(head.Created)),
                    Row("Текущая версия", current.Heads.Length == 1 ? head!.Id.ToString("D") : current.Heads.Length > 1 ? "Конфликт версий" : "—"),
                    Row("Запись", AccessLabel(area))
                ]);
            }
            if (command.Split('\t') is not [var view, var cursor] ||
                !long.TryParse(cursor, NumberStyles.None, CultureInfo.InvariantCulture, out var offset))
                throw new ArgumentException("Неизвестный запрос свойств PNT.");
            if (virtualFile || opened.Entry.Directory) return Reply();
            if (view == "versions" && offset <= int.MaxValue - VersionsPerPage)
            {
                var versions = core.UseFiles(files => files.InspectVersions(file, (int)offset, VersionsPerPage + 1), token);
                return Reply(versions.Length > VersionsPerPage ? offset + VersionsPerPage : -1, versions.Take(VersionsPerPage)
                    .Select(v => Row(v.Id.ToString("D"), Date(v.Created), Number(v.Size), v.Author, v.Head ? "Текущая" : "")));
            }
            if (view == "blocks")
            {
                var info = core.UseFiles(files => files.InspectFile(file), token);
                if (info.Heads.Length != 1) throw new IOException("Для просмотра блоков нужна одна текущая версия.");
                var head = info.Heads[0];
                var blocks = core.UseFiles(files => files.InspectBlocks(file, head.Id, offset), token);
                var rows = new List<string>();
                var capacity = BufferSize / sizeof(char) - 32;
                var next = offset;
                foreach (var block in blocks)
                {
                    var extent = block.Extent;
                    var local = block.LocalVolumes.Length == 0 ? "—" : string.Join(", ", block.LocalVolumes.Take(8).Select(id => id.ToString("N")[..8]));
                    var remote = string.Join(", ", block.RemoteNodes.Take(16));
                    if (block.RemoteNodes.Length > 16) remote += " и ещё " + Number(block.RemoteNodes.Length - 16);
                    var row = Row(Number(extent.Offset), Number(extent.Length), extent.Hash, local, remote.Length == 0 ? "—" : remote,
                        Number(block.RemoteNodes.Length));
                    if (row.Length > capacity) break;
                    rows.Add(row);
                    capacity -= row.Length;
                    next = extent.Offset + extent.Length;
                }
                return Reply(rows.Count != 0 && next < head.Size ? next : -1, rows);
            }
            throw new ArgumentException("Неизвестный запрос свойств PNT.");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or InvalidDataException)
        {
            return "error\t" + Clean(error.Message);
        }
    }

    internal static string WritePriority(StorageControl core, StorageArea area, StorageFileInfo opened, string command, CancellationToken token)
    {
        try
        {
            if (area.Id == StorageMetadata.SystemArea)
                throw new UnauthorizedAccessException("Системную область изменяет служба PNT.");
            if (command.Split('\t') is not ["priority", var value, var scope] || scope is not ("0" or "1"))
                throw new ArgumentException("Укажите приоритет и область его применения.");
            var priority = value switch
            {
                "high" => StoragePriority.High,
                "medium" => StoragePriority.Medium,
                "low" => StoragePriority.Low,
                _ => throw new ArgumentException("Укажите приоритет High, Medium или Low.")
            };
            var recursive = scope == "1";
            if (recursive && !opened.Entry.Directory)
                throw new ArgumentException("Вложенные объекты можно изменить только для папки.");
            core.UseFiles(files => files.SetPriority(area.Id, opened.Entry.Id, priority, recursive), token);
            return Reply();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or InvalidDataException)
        {
            return "error\t" + Clean(error.Message);
        }
    }

    static string PriorityInfo(StorageControl core, StorageArea area, StorageFileInfo opened, bool virtualFile, CancellationToken token)
    {
        const string notApplicable = "Репликация к этому объекту не применяется.";
        if (virtualFile) return Reply(rows: [Row("—", "0"), Row(notApplicable)]);
        StoragePriority priority;
        try { priority = core.UseFiles(files => files.Priority(opened.Entry.Area, opened.Entry.Id), token); }
        catch (FileNotFoundException) when (area.Id == StorageMetadata.SystemArea && opened.Entry.Directory)
        { return Reply(rows: [Row("—", "0"), Row(notApplicable)]); }

        var editable = priority != StoragePriority.System && area.Id != StorageMetadata.SystemArea;
        var rows = new List<string> { Row(priority.ToString(), editable ? "1" : "0") };
        if (!opened.Entry.Directory)
        {
            var current = core.UseFiles(files => files.InspectFile(opened.Entry.Id), token);
            if (current.Heads is [var head] && head.Size != 0)
            {
                var coverage = core.UseFiles(files => files.InspectCoverage(opened.Entry.Id, head.Id), token);
                rows.Add(Row(coverage.ToleratedNodeFailures is { } failures
                    ? $"Минимум независимых копий блока по данным ядра: {Number(failures + 1)}."
                    : "Ядро пока не подтвердило копии всех блоков."));
            }
        }
        return Reply(rows: rows);
    }

    static string AccessLabel(StorageArea area) => area.Id == StorageMetadata.SystemArea ? "Только чтение" : "Доступна";

    static string Reply(long next = -1, IEnumerable<string>? rows = null) => "PNT1\t" + Number(next) + "\n" + string.Concat(rows ?? []);
    static string Row(params string[] values) => string.Join('\t', values.Select(Clean)) + "\n";
    static string Clean(string value) => new(value.Take(1024).Select(character => char.IsControl(character) ? ' ' : character).ToArray());
    static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
    static string FormatResilience(decimal value)
    {
        var whole = decimal.Truncate(value);
        var digits = 2;
        var displayed = decimal.Round(value, digits, MidpointRounding.ToZero);
        while (displayed == whole && displayed != value)
            displayed = decimal.Round(value, ++digits, MidpointRounding.ToZero);
        return displayed.ToString($"F{digits}", DisplayCulture);
    }

    static string Percent(long localBytes, long size)
    {
        if (size == 0 || localBytes == size) return "100 %";
        var percent = 100m * localBytes / size;
        if (percent is > 0 and < 0.1m) return "< 0,1 %";
        if (percent > 99.9m) return "> 99,9 %";
        return percent.ToString("0.#", DisplayCulture) + " %";
    }
    static string Date(long value) => value is > 0 and <= 253402300799999
        ? DateTimeOffset.FromUnixTimeMilliseconds(value).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture) : "—";
}
