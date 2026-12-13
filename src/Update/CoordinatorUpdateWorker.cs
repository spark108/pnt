using System.ComponentModel;
using System.Diagnostics;
using System.Formats.Tar;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Pnt.Platform;
using Pnt.Storage;

namespace Pnt.Update;

internal sealed record CoordinatorUpdatePackageSpec(Guid Operation, Guid Revision, string Release, string Target, string Sha256);
internal sealed record CoordinatorUpdateWorkerStatus(Guid Attempt, string Phase, string? Error = null);
internal sealed record CoordinatorUpdateReclamation(StorageControl Storage, SignedCoordinatorRolloutCommand Proof);
internal sealed class CoordinatorUpdateSpaceException(string directory, long required, long available) : IOException(
    $"Недостаточно места для автономной установки PNT на томе {directory}. Требуется {required} байт, доступно {available} байт.");

// Receives already authenticated coordinator commands. No command arguments specify an arbitrary executable or path.
internal sealed class CoordinatorUpdateWorker(string dataDirectory, ComponentCache cache)
{
    internal const string NotStarted = "not-started", Running = "running", Succeeded = "succeeded",
        Failed = "failed", Unknown = "unknown";
    const string Mode = "PNT_COORDINATED_UPDATE";
    const string PreparedReceipt = "prepared.json";
    static readonly string[] LinuxScripts = ["pnt.sh", "deploy/pnt.service", "deploy/operation-ui.sh"];
    static readonly string[] WindowsScripts = ["pnt.bat", "deploy/pnt.ps1", "deploy/access.ps1", "deploy/operation-ui.ps1"];
    static readonly SemaphoreSlim Gate = new(1, 1);
    readonly string root = Path.Combine(Path.GetFullPath(dataDirectory), "storage", "coordinator-update");

    sealed record Preparation(CoordinatorUpdatePackageSpec Package, string InstalledBefore);
    sealed record AttemptRecord(Guid Attempt, int Number, string InstalledBefore);
    sealed record CommandResult(int ExitCode, string Output, string Error);

    internal async Task Prepare(CoordinatorUpdatePackageSpec spec, long packageBytes, CoordinatorUpdateReclamation? reclaim,
        CancellationToken token)
    {
        LocalAccess.DemandAdministrator();
        Validate(spec);
        if (packageBytes is < 0 or > ComponentCache.MaxSize) throw new InvalidDataException("Недопустимый размер комплекта PNT.");
        await Gate.WaitAsync(token);
        try
        {
            var directory = PlanDirectory(spec);
            UpdateTempFiles.Clean(token, directory);
            await CleanPreviousPackages(spec.Operation, token);
            var checkpoint = Path.Combine(directory, PreparedReceipt);
            var prepared = Read<Preparation>(checkpoint);
            if (prepared is not null && prepared.Package != spec) throw WrongPlan();
            var archive = ArchivePath(directory);
            if (prepared is not null && (File.Exists(archive) || Attempts(directory).Any())) return;

            await VerifyPrerequisites(directory, token);
            var installed = InstalledForRollback();
            if (prepared is not null && prepared.InstalledBefore != installed)
                throw new IOException("Установленная версия PNT изменилась после подготовки.");
            var temporary = Path.Combine(directory, "package-" + Guid.NewGuid().ToString("N") + ".part");
            try
            {
                // The package and its transient download can coexist on the staging volume.
                if (packageBytes > 0) await EnsureSpace(directory, 2 * packageBytes, reclaim, token);
                using (var transfer = cache.CreateTransfer(directory))
                {
                    var source = await transfer.GetPinned(spec.Sha256, ComponentCache.MaxSize,
                        _ => throw new FileNotFoundException("Комплект с контрольной суммой из плана отсутствует в PNT Storage."), token);
                    var length = new FileInfo(source).Length;
                    if (packageBytes > 0 && packageBytes != length)
                        throw new InvalidDataException("Размер комплекта PNT отличается от плана обновления.");
                    await EnsureSpace(directory, length, reclaim, token);
                    await CopyPackage(source, temporary, token);
                }
                if (await CoordinatorRelease.Verify(temporary, spec.Release, spec.Target, token) != spec.Sha256)
                    throw new InvalidDataException("Контрольная сумма комплекта PNT не совпадает с планом.");
                await CheckInstallSpace(directory, ReadStagedScripts(temporary, directory, verifyOnly: false, token), reclaim, token);
                File.Move(temporary, archive, overwrite: true);
                StorageDisk.SyncDirectory(directory);
                if (prepared is null) WriteNew(checkpoint, new Preparation(spec, installed));
            }
            finally { File.Delete(temporary); }
        }
        finally { Gate.Release(); }
    }

    internal async Task<CoordinatorUpdateWorkerStatus> Start(CoordinatorUpdatePackageSpec spec, Guid attempt, int attemptNumber,
        CoordinatorUpdateReclamation? reclaim, CancellationToken token)
    {
        LocalAccess.DemandAdministrator();
        Validate(spec, attempt, attemptNumber);
        await Gate.WaitAsync(token);
        try
        {
            var directory = PlanDirectory(spec);
            var preparation = Read<Preparation>(Path.Combine(directory, PreparedReceipt));
            if (preparation?.Package != spec) throw WrongPlan();
            var ticket = AttemptPath(directory, attempt);
            if (File.Exists(ticket)) return await InspectCore(directory, spec, attempt, attemptNumber, token);
            var last = LastAttempt(directory);
            if (!NextAttemptNumber(last?.Number ?? 0, attemptNumber))
                throw new InvalidDataException("Порядковый номер попытки не соответствует ожидаемому.");
            if (last is { } previous)
            {
                var state = await InspectCore(directory, spec, previous.Attempt, previous.Number, token);
                if (state.Phase != Failed) throw new IOException("Предыдущая попытка обновления PNT ещё не завершена подтверждённым откатом.");
            }
            await VerifyStagedFiles(directory, spec, token, reclaim);
            var installed = InstalledForRollback();
            if (installed != preparation.InstalledBefore) throw new IOException("Запущенная версия PNT изменилась после подготовки.");
            var record = new AttemptRecord(attempt, attemptNumber, installed);
            // The ticket is committed before submission. An uncertain submission can never be replayed
            // as a fresh installation, even after the coordinator or the local service restarts.
            WriteNew(ticket, record);
            try
            {
                var launched = OperatingSystem.IsWindows()
                    ? await StartWindows(directory, spec, attempt, token)
                    : await StartLinux(directory, spec.Operation, attempt, token);
                if (launched.ExitCode == 0) return new(attempt, Running);
                return new(attempt, Unknown, CommandError(launched));
            }
            catch (Win32Exception error)
            {
                WriteNew(FailedBeforeLaunch(directory, attempt), error.Message);
                return new(attempt, Failed, error.Message);
            }
        }
        finally { Gate.Release(); }
    }

    internal async Task RemovePreparation(CoordinatorUpdatePackageSpec spec, CancellationToken token)
    {
        LocalAccess.DemandAdministrator();
        Validate(spec);
        await Gate.WaitAsync(token);
        try
        {
            var directory = Path.Combine(root, spec.Operation.ToString("N"));
            if (!Directory.Exists(directory)) return;
            StorageDisk.CheckPath(directory);
            var receipt = Path.Combine(directory, PreparedReceipt);
            if (Read<Preparation>(receipt) is { } prepared && prepared.Package != spec) throw WrongPlan();
            if (Attempts(directory).Any()) throw new IOException("Установка PNT уже началась. Отмена обновления недоступна.");
            var deploy = Path.Combine(directory, "deploy");
            var hasDeploy = Directory.Exists(deploy);
            if (hasDeploy) StorageDisk.CheckPath(deploy);
            File.Delete(ArchivePath(directory));
            foreach (var name in OperatingSystem.IsWindows() ? WindowsScripts : LinuxScripts)
                if (hasDeploy || !name.StartsWith("deploy/", StringComparison.Ordinal)) File.Delete(Path.Combine(directory, name));
            File.Delete(receipt);
            foreach (var partial in Directory.EnumerateFiles(directory, "*.part"))
            {
                var name = Path.GetFileNameWithoutExtension(partial);
                var separator = name.IndexOf('-');
                if (separator > 0 && name[..separator] is "package" or "state" &&
                    Guid.TryParseExact(name[(separator + 1)..], "N", out _)) File.Delete(partial);
            }
            if (hasDeploy && !Directory.EnumerateFileSystemEntries(deploy).Any()) Directory.Delete(deploy);
            if (!Directory.EnumerateFileSystemEntries(directory).Any()) Directory.Delete(directory);
        }
        finally { Gate.Release(); }
    }

    internal async Task VerifyHandoffFiles(CoordinatorUpdatePackageSpec spec, string status, Guid? grant, int failedAttempts,
        string previous, CancellationToken token)
    {
        LocalAccess.DemandAdministrator();
        Validate(spec);
        var expectedAttempts = HandoffAttemptCount(status, grant, failedAttempts);
        await Gate.WaitAsync(token);
        try
        {
            var directory = Path.Combine(root, spec.Operation.ToString("N"));
            VerifyPrivateDirectory(directory);
            VerifyPrivateDirectory(root);
            var preparation = Read<Preparation>(Path.Combine(directory, PreparedReceipt));
            if (preparation?.Package != spec || preparation.InstalledBefore != previous) throw WrongPlan();

            var installed = InstalledForRollback();
            var expectedRelease = status == CoordinatorRolloutState.Updated ? spec.Release : previous;
            if (installed != expectedRelease)
                throw new IOException("Установленный SHA PNT не соответствует состоянию узла в передаваемом плане.");

            var last = LastAttempt(directory);
            if ((last?.Number ?? 0) != expectedAttempts || last is not null &&
                (last.InstalledBefore != previous || grant is { } expectedGrant && last.Attempt != expectedGrant))
                throw new InvalidDataException("Квитанции попыток обновления не соответствуют передаваемому плану PNT.");
            if (last is not null)
            {
                var expectedPhase = status == CoordinatorRolloutState.Updated ? Succeeded : Failed;
                var observed = await InspectCore(directory, spec, last.Attempt, last.Number, token, cleanup: false);
                if (observed.Phase != expectedPhase)
                    throw new IOException("Узел не подтвердил завершение попытки обновления PNT. " + observed.Error);
            }
            if (status == CoordinatorRolloutState.Pending) await VerifyStagedFiles(directory, spec, token);
        }
        finally { Gate.Release(); }
    }

    static int HandoffAttemptCount(string status, Guid? grant, int failedAttempts) => status switch
    {
        CoordinatorRolloutState.Pending when grant is null && failedAttempts is >= 0 and < CoordinatorRolloutState.MaxAttempts => failedAttempts,
        CoordinatorRolloutState.Updated when grant is { } id && id != Guid.Empty &&
            failedAttempts is >= 0 and < CoordinatorRolloutState.MaxAttempts => failedAttempts + 1,
        CoordinatorRolloutState.Skipped when grant is { } id && id != Guid.Empty &&
            failedAttempts == CoordinatorRolloutState.MaxAttempts => failedAttempts,
        _ => throw new InvalidDataException("Недопустимое состояние попыток в передаваемом плане обновления PNT.")
    };

    internal async Task<CoordinatorUpdateWorkerStatus> Inspect(CoordinatorUpdatePackageSpec spec, Guid attempt, int attemptNumber, CancellationToken token)
    {
        LocalAccess.DemandAdministrator();
        Validate(spec, attempt, attemptNumber);
        await Gate.WaitAsync(token);
        try
        {
            var directory = Path.Combine(root, spec.Operation.ToString("N"));
            if (!Directory.Exists(directory)) return new(attempt, NotStarted);
            StorageDisk.CheckPath(directory);
            var prepared = Read<Preparation>(Path.Combine(directory, PreparedReceipt));
            if (prepared is null) return new(attempt, NotStarted);
            if (prepared.Package != spec) throw WrongPlan();
            return await InspectCore(directory, spec, attempt, attemptNumber, token);
        }
        finally { Gate.Release(); }
    }

    async Task<CoordinatorUpdateWorkerStatus> InspectCore(string directory, CoordinatorUpdatePackageSpec spec, Guid attempt,
        int attemptNumber, CancellationToken token, bool cleanup = true)
    {
        var record = Read<AttemptRecord>(AttemptPath(directory, attempt));
        if (record is null) return new(attempt, NotStarted);
        if (record.Attempt != attempt || record.Number != attemptNumber || !UpdateRollout.Revision(record.InstalledBefore))
            throw new InvalidDataException("Повреждена квитанция локального обновления PNT.");
        if (Read<string>(FailedBeforeLaunch(directory, attempt)) is { } failure)
        {
            if (cleanup && attemptNumber >= CoordinatorRolloutState.MaxAttempts) CleanupPackage(directory);
            return new(attempt, Failed, failure);
        }

        var workerName = TaskName(spec.Operation, attempt);
        var activity = OperatingSystem.IsWindows() ? await WindowsActivity(workerName, token) : await LinuxActivity(workerName, token);
        if (activity == Running) return new(attempt, Running);
        if (activity != "stopped") return new(attempt, Unknown, "Исполнитель не подтвердил завершение работы.");
        var result = new FileInfo(ResultPath(directory, attempt));
        if (!result.Exists) return new(attempt, Unknown, "Исполнитель завершился без квитанции установки.");
        if (result.Length is <= 0 or > 16 || result.LinkTarget is not null || (result.Attributes & FileAttributes.ReparsePoint) != 0)
            return new(attempt, Unknown, "Повреждена квитанция установки.");
        var output = await File.ReadAllTextAsync(result.FullName, token);
        if (!int.TryParse(output.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var code))
            return new(attempt, Unknown, "Повреждена квитанция установки.");
        var status = ConfirmResult(attempt, spec.Release, record.InstalledBefore, ComponentRelease.Installed, code);
        if (cleanup && status.Phase is Succeeded or Failed)
        {
            UpdateTempFiles.Clean(token, directory);
            // Confirmed rollbacks that can still be retried keep their verified staged package.
            if (status.Phase == Succeeded || attemptNumber >= CoordinatorRolloutState.MaxAttempts) CleanupPackage(directory);
            if (OperatingSystem.IsWindows()) await ForgetWindowsTask(workerName, token);
        }
        return status;
    }

    internal static CoordinatorUpdateWorkerStatus ConfirmResult(Guid attempt, string expected, string previous, string? installed, int code) =>
        code == 0 && installed == expected ? new(attempt, Succeeded) :
        code != 0 && installed == previous ? new(attempt, Failed, $"Установщик завершился с кодом {code}. Служба работает на прежнем SHA.") :
        new(attempt, Unknown, "Запущенная версия PNT не подтверждает установку или откат.");

    internal static bool NextAttemptNumber(int previous, int next) => previous >= 0 && (long)previous + 1 == next;

    async Task CleanPreviousPackages(Guid operation, CancellationToken token)
    {
        foreach (var directory in Directory.EnumerateDirectories(root))
        {
            token.ThrowIfCancellationRequested();
            if (!Guid.TryParseExact(Path.GetFileName(directory), "N", out var prior) || prior == operation) continue;
            try
            {
                VerifyPrivateDirectory(directory);
                UpdateTempFiles.CleanWorkspaceParent(directory, token);
                if (!File.Exists(ArchivePath(directory)) ||
                    Read<Preparation>(Path.Combine(directory, PreparedReceipt)) is not { } saved || saved.Package.Operation != prior ||
                    saved.Package.Target != CoordinatorRelease.Target() || LastAttempt(directory) is not { } attempt) continue;
                var receipt = new FileInfo(ResultPath(directory, attempt.Attempt));
                if (receipt is not { Exists: true, Length: > 0 and <= 16, LinkTarget: null } ||
                    (receipt.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                var worker = TaskName(prior, attempt.Attempt);
                var activity = OperatingSystem.IsWindows() ? await WindowsActivity(worker, token) : await LinuxActivity(worker, token);
                if (activity != "stopped" ||
                    !int.TryParse((await File.ReadAllTextAsync(receipt.FullName, token)).Trim(), NumberStyles.None,
                        CultureInfo.InvariantCulture, out _)) continue;
                CleanupPackage(directory);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception or JsonException)
            { Console.Error.WriteLine("pnt: update cleanup: " + error.Message); }
        }
    }

    string PlanDirectory(CoordinatorUpdatePackageSpec spec)
    {
        var storage = Path.GetDirectoryName(root)!;
        StorageDisk.CheckPath(storage);
        if (!Directory.Exists(root)) Directory.CreateDirectory(root);
        StorageDisk.ProtectDirectory(root);
        var directory = Path.Combine(root, spec.Operation.ToString("N"));
        if (!Directory.Exists(directory)) Directory.CreateDirectory(directory);
        StorageDisk.ProtectDirectory(directory);
        return directory;
    }

    static void Validate(CoordinatorUpdatePackageSpec spec, Guid? attempt = null, int? attemptNumber = null)
    {
        if (spec.Operation == Guid.Empty || spec.Revision == Guid.Empty || attempt == Guid.Empty || attemptNumber is <= 0 ||
            !LowerHex(spec.Release, 40) || !LowerHex(spec.Sha256, 64))
            throw new ArgumentException("Некорректное назначение локального обновления PNT.");
        if (spec.Target != CoordinatorRelease.Target()) throw new InvalidDataException("Комплект обновления не соответствует платформе этого узла.");
    }

    static bool LowerHex(string? value, int length) => value is not null && value.Length == length && value.All(char.IsAsciiHexDigitLower);
    static InvalidDataException WrongPlan() => new("Узел не подготовил комплект для указанной ревизии плана.");

    static string InstalledForRollback()
    {
        var installed = ComponentRelease.Installed;
        var binary = OperatingSystem.IsWindows() ? Path.Combine(App.InstallationDirectory, "app", "pnt.exe") :
            Path.Combine(App.InstallationDirectory, "pnt");
        if (!UpdateRollout.Revision(installed) || !File.Exists(binary) ||
            OperatingSystem.IsWindows() && FileVersionInfo.GetVersionInfo(binary).ProductVersion?.EndsWith("+" + installed, StringComparison.Ordinal) != true ||
            OperatingSystem.IsLinux() && File.ResolveLinkTarget("/proc/self/exe", returnFinalTarget: true)?.FullName != binary)
            throw new IOException("Не удалось подтвердить доступность установленной сборки PNT для отката.");
        return installed!;
    }

    static string ArchivePath(string directory) => Path.Combine(directory, OperatingSystem.IsWindows() ? "release.zip" : "release.tar.gz");
    static string AttemptPath(string directory, Guid attempt) => Path.Combine(directory, $"attempt-{attempt:N}.json");
    static string FailedBeforeLaunch(string directory, Guid attempt) => Path.Combine(directory, $"failed-{attempt:N}.json");
    static string TaskName(Guid operation, Guid attempt) => $"pnt-coordinator-update-{operation:N}-{attempt:N}";
    static string ResultPath(string directory, Guid attempt) => Path.Combine(directory, $"result-{attempt:N}.txt");

    static IEnumerable<Guid> Attempts(string directory) => Directory.EnumerateFiles(directory, "attempt-*.json")
        .Select(path => Path.GetFileNameWithoutExtension(path)[8..]).Select(value =>
            Guid.TryParseExact(value, "N", out var parsed) && parsed != Guid.Empty ? parsed :
                throw new InvalidDataException("Недопустимый идентификатор записи обновления PNT."));

    static AttemptRecord? LastAttempt(string directory)
    {
        var records = Attempts(directory).Select(id =>
            Read<AttemptRecord>(AttemptPath(directory, id)) is { } record && record.Attempt == id &&
            UpdateRollout.Revision(record.InstalledBefore) ? record :
                throw new InvalidDataException("Повреждена история попыток локального обновления PNT."))
            .OrderBy(record => record.Number).ToArray();
        for (var index = 0; index < records.Length; index++)
            if (!NextAttemptNumber(index, records[index].Number))
                throw new InvalidDataException("Нарушен порядок записей локального обновления PNT.");
        return records.LastOrDefault();
    }

    static T? Read<T>(string path) where T : class
    {
        if (!File.Exists(path)) return null;
        StorageDisk.CheckPath(Path.GetDirectoryName(path)!);
        var metadata = new FileInfo(path);
        if (metadata.LinkTarget is not null || (metadata.Attributes & FileAttributes.ReparsePoint) != 0 || metadata.Length is <= 0 or > 8192)
            throw new InvalidDataException("Недопустимая локальная запись обновления PNT.");
        using var stream = metadata.OpenRead();
        return JsonSerializer.Deserialize<T>(stream, App.Json) ?? throw new InvalidDataException("Пустая локальная запись обновления PNT.");
    }

    static void WriteNew<T>(string path, T state)
    {
        var directory = Path.GetDirectoryName(path)!;
        var temporary = Path.Combine(directory, "state-" + Guid.NewGuid().ToString("N") + ".part");
        try
        {
            using (var file = File.Open(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(file, state, App.Json);
                file.Flush(flushToDisk: true);
            }
            StorageDisk.Publish(temporary, path);
            StorageDisk.SyncDirectory(directory);
        }
        finally { File.Delete(temporary); }
    }

    static async Task<bool> MatchesDigest(string path, string expected, CancellationToken token)
    {
        var file = new FileInfo(path);
        if (!file.Exists || file.Length is <= 0 or > ComponentCache.MaxSize || file.LinkTarget is not null ||
            (file.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        await using var stream = file.OpenRead();
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, token)) == expected;
    }

    static async Task CopyPackage(string source, string destination, CancellationToken token)
    {
        var file = new FileInfo(source);
        if (!file.Exists || file.LinkTarget is not null || file.Length is <= 0 or > ComponentCache.MaxSize)
            throw new InvalidDataException("Недопустимый файл из кэша обновления PNT.");
        await using (var input = file.OpenRead())
        await using (var output = File.Open(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            await input.CopyToAsync(output, token);
            output.Flush(flushToDisk: true);
        }
    }

    static async Task EnsureSpace(string directory, long required, CoordinatorUpdateReclamation? reclaim, CancellationToken token)
    {
        using var disk = StorageDisk.Open(directory);
        var available = disk.Space().Free;
        if (available >= required) return;
        if (reclaim is not null && CoordinatorRolloutRuntime.HasSpaceAuthorization(reclaim.Proof.Command))
        {
            await reclaim.Storage.ReclaimUpdateSpace(directory, required, token, reclaim.Proof);
            available = disk.Space().Free;
        }
        if (available < required) throw new CoordinatorUpdateSpaceException(directory, required, available);
    }

    static async Task CheckInstallSpace(string directory, (long Workspace, long Installation) sizes,
        CoordinatorUpdateReclamation? reclaim, CancellationToken token)
    {
        if (sizes.Workspace == 0)
        {
            await EnsureSpace(App.InstallationDirectory, sizes.Installation, reclaim, token);
            return;
        }
        using var workspace = StorageDisk.Open(directory);
        using var install = StorageDisk.Open(App.InstallationDirectory);
        if (workspace.Identity == install.Identity)
            await EnsureSpace(directory, checked(sizes.Workspace + sizes.Installation), reclaim, token);
        else
        {
            await EnsureSpace(directory, sizes.Workspace, reclaim, token);
            await EnsureSpace(App.InstallationDirectory, sizes.Installation, reclaim, token);
        }
    }

    static async Task VerifyStagedFiles(string directory, CoordinatorUpdatePackageSpec spec, CancellationToken token,
        CoordinatorUpdateReclamation? reclaim = null)
    {
        VerifyPrivateDirectory(directory);
        var package = ArchivePath(directory);
        if (!await MatchesDigest(package, spec.Sha256, token))
            throw new InvalidDataException("Локальный комплект обновления отсутствует или повреждён.");
        if (OperatingSystem.IsWindows()) VerifyWindowsAccess(new FileInfo(package).GetAccessControl());
        await CheckInstallSpace(directory, ReadStagedScripts(package, directory, verifyOnly: true, token), reclaim, token);
        await VerifyPrerequisites(directory, token);
    }

    static (long Workspace, long Installation) ReadStagedScripts(string package, string directory, bool verifyOnly, CancellationToken token)
    {
        var deploy = Path.Combine(directory, "deploy");
        if (verifyOnly) VerifyPrivateDirectory(deploy);
        else
        {
            Directory.CreateDirectory(deploy);
            StorageDisk.ProtectDirectory(deploy);
        }
        return OperatingSystem.IsWindows() ? (0, ReadWindowsScripts(package, directory, verifyOnly, token)) :
            ReadLinuxScripts(package, directory, verifyOnly, token);
    }

    static (long Workspace, long Installation) ReadLinuxScripts(string package, string directory, bool verifyOnly, CancellationToken token)
    {
        using var archive = File.OpenRead(package);
        using var gzip = new GZipStream(archive, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        var requiredScripts = LinuxScripts.ToHashSet(StringComparer.Ordinal);
        long expanded = 0, binary = 0;
        while (tar.GetNextEntry() is { } entry)
        {
            token.ThrowIfCancellationRequested();
            expanded += entry.Length;
            if (entry.Name == "pnt") binary = entry.Length;
            if (requiredScripts.Remove(entry.Name))
                ReadScript(entry.DataStream!, Path.Combine(directory, entry.Name), entry.Length, verifyOnly);
        }
        if (requiredScripts.Count != 0) throw new InvalidDataException("В комплекте отсутствуют скрипты установки PNT.");
        return (checked(expanded + binary), checked(2 * binary));
    }

    static long ReadWindowsScripts(string package, string directory, bool verifyOnly, CancellationToken token)
    {
        using var zip = ZipFile.OpenRead(package);
        foreach (var script in WindowsScripts)
        {
            token.ThrowIfCancellationRequested();
            var entry = zip.GetEntry(script) ?? throw new InvalidDataException("В комплекте отсутствует скрипт установки PNT: " + script);
            using var stream = entry.Open();
            ReadScript(stream, Path.Combine(directory, script), entry.Length, verifyOnly);
        }
        return checked(zip.Entries.Sum(entry => entry.Length) + zip.GetEntry("pnt.exe")!.Length);
    }

    static void ReadScript(Stream source, string path, long size, bool verifyOnly)
    {
        if (size is <= 0 or > 1024 * 1024) throw new InvalidDataException("Недопустимый размер скрипта установки PNT.");
        if (verifyOnly)
        {
            var script = new FileInfo(path);
            if (!script.Exists || script.Length != size || script.LinkTarget is not null ||
                (script.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Локальный скрипт установки PNT отсутствует или повреждён: " + script.Name);
            if (OperatingSystem.IsWindows()) VerifyWindowsAccess(script.GetAccessControl());
            using var input = script.OpenRead();
            if (!SHA256.HashData(source).AsSpan().SequenceEqual(SHA256.HashData(input)))
                throw new InvalidDataException("Локальный скрипт установки PNT отличается от комплекта: " + script.Name);
            return;
        }
        using var output = File.Open(path, FileMode.Create, FileAccess.Write, FileShare.None);
        source.CopyTo(output);
        if (output.Length != size) throw new InvalidDataException("Скрипт установки PNT повреждён.");
        output.Flush(flushToDisk: true);
    }

    static void VerifyPrivateDirectory(string path)
    {
        if (OperatingSystem.IsLinux()) StorageDisk.VerifyPrivateLinuxDirectory(path);
        else if (OperatingSystem.IsWindows())
        {
            StorageDisk.CheckPath(path);
            var acl = new DirectoryInfo(path).GetAccessControl();
            if (!acl.AreAccessRulesProtected) throw new UnauthorizedAccessException("Изменены права каталога обновления PNT: " + path);
            VerifyWindowsAccess(acl);
        }
        else throw new PlatformNotSupportedException();
    }

    [SupportedOSPlatform("windows")]
    static void VerifyWindowsAccess(FileSystemSecurity acl)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecurityIdentifier?[] permitted = [system, admins, identity.User];
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().ToArray();
        if (!permitted.Contains(acl.GetOwner(typeof(SecurityIdentifier))) ||
            rules.Any(rule => rule.AccessControlType != AccessControlType.Allow || !permitted.Contains(rule.IdentityReference)) ||
            !rules.Any(rule => rule.IdentityReference == system && rule.PropagationFlags != PropagationFlags.InheritOnly &&
                (rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl))
            throw new UnauthorizedAccessException("Изменены права файлов локальной подготовки обновления PNT.");
    }

    static async Task VerifyPrerequisites(string directory, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (OperatingSystem.IsWindows())
        {
            await WindowsRuntime.Prepare(directory, offline: true);
            if (!File.Exists(PowerShellPath())) throw new FileNotFoundException("Не найден Windows PowerShell для установки PNT.");
        }
        else if (!File.Exists("/usr/bin/systemd-run") || !File.Exists("/usr/bin/systemctl") || !File.Exists("/bin/sh"))
            throw new FileNotFoundException("На узле нет локального исполнителя systemd для обновления PNT.");
    }

    static Task<CommandResult> StartLinux(string directory, Guid operation, Guid attempt, CancellationToken token)
    {
        const string worker = """
            umask 077
            status=0
            /bin/sh "$1" _worker update "$2" --package "$3" --local-only || status=$?
            printf '%s\n' "$status" > "$4.part" &&
                sync -f "$4.part" &&
                mv -f -- "$4.part" "$4" &&
                sync -f "${4%/*}" || exit 125
            exit "$status"
            """;
        return Run("/usr/bin/systemd-run", ["--unit=" + TaskName(operation, attempt), "--collect", "--property=Type=exec",
            "--setenv=" + Mode + "=1", "--setenv=TMPDIR=" + directory, "--", "/bin/sh", "-c", worker, "pnt-update",
            Path.Combine(directory, LinuxScripts[0]), attempt.ToString("N"), ArchivePath(directory), ResultPath(directory, attempt)], token);
    }

    static async Task<string> LinuxActivity(string workerName, CancellationToken token)
    {
        var state = await Run("/usr/bin/systemctl", ["show", "--property=ActiveState", "--value", "--", workerName], token);
        return state.ExitCode != 0 ? Unknown : state.Output.Trim() switch
        {
            "active" or "activating" or "deactivating" or "reloading" => Running,
            "inactive" or "failed" => "stopped",
            _ => Unknown
        };
    }

    static Task<CommandResult> StartWindows(string directory, CoordinatorUpdatePackageSpec spec, Guid attempt, CancellationToken token)
    {
        var worker = $$"""
            $ErrorActionPreference='Stop'
            $env:{{Mode}}='1'
            try {
                $ErrorActionPreference='Continue'
                & {{Literal(PowerShellPath())}} -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {{Literal(Path.Combine(directory, WindowsScripts[1]))}} -Action update -Worker -Operation {{attempt:N}} -LocalOnly -ComponentPackage {{Literal(ArchivePath(directory))}} -ComponentSha256 {{spec.Sha256}}
                $status=$LASTEXITCODE
            } finally { $ErrorActionPreference='Stop' }
            $destination={{Literal(ResultPath(directory, attempt))}}
            $stream=[IO.File]::Open($destination+'.part',[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try {
                $bytes=[Text.Encoding]::ASCII.GetBytes([string]$status)
                $stream.Write($bytes,0,$bytes.Length)
                $stream.Flush($true)
            } finally { $stream.Dispose() }
            [IO.File]::Move($destination+'.part',$destination)
            exit $status
            """;
        var action = "-NoProfile -NonInteractive -EncodedCommand " + Encode(worker);
        var name = Literal(TaskName(spec.Operation, attempt));
        return PowerShell($"""
            $ErrorActionPreference='Stop'
            $action=New-ScheduledTaskAction -Execute {Literal(PowerShellPath())} -Argument {Literal(action)}
            $principal=New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
            $settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            Register-ScheduledTask -TaskName {name} -Action $action -Principal $principal -Settings $settings | Out-Null
            Start-ScheduledTask -TaskName {name}
            """, token);
    }

    static async Task<string> WindowsActivity(string workerName, CancellationToken token)
    {
        var state = await PowerShell($$"""
            $task=Get-ScheduledTask -TaskName {{Literal(workerName)}} -ErrorAction SilentlyContinue
            if ($null -ne $task) { $task.State.ToString() } else { 'Missing' }
            """, token);
        return state.ExitCode != 0 ? Unknown : state.Output.Trim() switch
        {
            "Queued" or "Running" => Running,
            "Ready" or "Disabled" or "Missing" => "stopped",
            _ => Unknown
        };
    }

    static async Task ForgetWindowsTask(string workerName, CancellationToken token)
    {
        try
        {
            await PowerShell($"Unregister-ScheduledTask -TaskName {Literal(workerName)} -Confirm:$false -ErrorAction SilentlyContinue", token);
        }
        catch (Exception error) when (error is IOException or Win32Exception ||
            error is OperationCanceledException && !token.IsCancellationRequested)
        { Console.Error.WriteLine("pnt: update: " + error.Message); }
    }

    static Task<CommandResult> PowerShell(string script, CancellationToken token) =>
        Run(PowerShellPath(), ["-NoProfile", "-NonInteractive", "-EncodedCommand", Encode(script)], token);

    static string PowerShellPath() => Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
    static string Encode(string command) => Convert.ToBase64String(Encoding.Unicode.GetBytes(command));
    static string Literal(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    static async Task<CommandResult> Run(string executable, IEnumerable<string> arguments, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(25));
        var info = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        using var process = Process.Start(info) ?? throw new IOException("Не удалось вызвать локальный исполнитель обновления PNT.");
        var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
        var error = process.StandardError.ReadToEndAsync(deadline.Token);
        try
        {
            await process.WaitForExitAsync(deadline.Token);
            return new(process.ExitCode, await output, await error);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
            catch (Win32Exception) { }
            throw;
        }
    }

    static string CommandError(CommandResult result)
    {
        var error = result.Error.Trim();
        return error.Length == 0 ? $"Исполнитель вернул код {result.ExitCode}." : error[..Math.Min(error.Length, 512)];
    }

    static void CleanupPackage(string directory)
    {
        try
        {
            var deploy = Path.Combine(directory, "deploy");
            if (Directory.Exists(deploy)) StorageDisk.CheckPath(deploy);
            File.Delete(ArchivePath(directory));
            foreach (var name in OperatingSystem.IsWindows() ? WindowsScripts : LinuxScripts)
                File.Delete(Path.Combine(directory, name));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { Console.Error.WriteLine("pnt: update: " + error.Message); }
    }
}
