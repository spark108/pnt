using System.Text;
using System.Text.Json;
using Pnt.Core;
using Pnt.Update;

namespace Pnt.Storage;

internal sealed class StorageServiceDiagnostics : IDisposable
{
    const int LogLimit = 1024 * 1024;
    const int MessageLimit = 8192;
    readonly ServiceLog? log;
    readonly TextWriter? previousError;

    internal const string DirectoryName = "diagnostics";
    internal static string StartupPath(string data) => Path.Combine(data, DirectoryName, "startup.log");

    StorageServiceDiagnostics(ServiceLog? log, bool mirrorError)
    {
        this.log = log;
        if (mirrorError && log is not null)
        {
            previousError = Console.Error;
            Console.SetError(new LogMirror(previousError, log));
        }
    }

    internal static StorageServiceDiagnostics Open(string data, bool mirrorError)
    {
        var path = StartupPath(data);
        ServiceLog? log = null;
        try
        {
            Directory.CreateDirectory(data);
            StorageDisk.CheckPath(data);
            var directory = Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            StorageDisk.ProtectDirectory(directory.FullName);
            RejectLink(path);
            RejectLink(path + ".previous");
            log = new ServiceLog(path, OpenLog, limit: LogLimit);
            log.WriteLine("pnt: запуск службы");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        return new(log, mirrorError);
    }

    static Stream OpenLog(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write, Share = FileShare.ReadWrite | FileShare.Delete };
        if (OperatingSystem.IsLinux()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }

    static void RejectLink(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new IOException("Журнал запуска PNT должен быть обычным файлом.");
        }
        catch (FileNotFoundException) { }
    }

    internal void RecordFailure(Exception error) => log?.WriteLine(Limit("pnt: ошибка службы: " + error.GetBaseException()));

    internal static async Task PublishStart(StorageControl storage, string node, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var data = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new
            {
                Event = "service-started",
                Node = node,
                Platform = App.Platform,
                Revision = ComponentRelease.Installed,
                Time = DateTimeOffset.UtcNow
            }, App.Json), writable: false);
            await storage.PublishSystem(StorageSystemWriter.Logs, $"/var/logs/{node}/service/latest.json", data, budget.Token);
        }
        catch (OperationCanceledException) when (budget.IsCancellationRequested) { }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        { Console.Error.WriteLine("pnt: журнал подсистемы Storage: " + error.Message); }
    }

    public void Dispose()
    {
        if (previousError is not null) Console.SetError(previousError);
        log?.Dispose();
    }

    static string Limit(string value) => value.Length <= MessageLimit ? value : value[..MessageLimit];

    sealed class LogMirror(TextWriter primary, ServiceLog local) : TextWriter
    {
        public override Encoding Encoding => primary.Encoding;
        public override void Flush() => primary.Flush();
        public override void Write(char value) { primary.Write(value); local.Write(value); }
        public override void Write(string? value)
        {
            primary.Write(value);
            if (value is not null) local.Write(Limit(value));
        }
        public override void WriteLine(string? value)
        {
            primary.WriteLine(value);
            local.WriteLine(value is null ? null : Limit(value));
        }
    }
}
