using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;

namespace Pnt;

[SupportedOSPlatform("windows")]
sealed class WindowsServiceHost(Store db,X509Certificate2 cert,StorageControl storage,StorageServiceDiagnostics diagnostics) : ServiceBase
{
    readonly Service service = new(db,cert){Storage=storage};
    Task? running;
    ServiceLog? log;
    public static void Run(Store db,X509Certificate2 cert,StorageControl storage,StorageServiceDiagnostics diagnostics)
        => ServiceBase.Run(new WindowsServiceHost(db,cert,storage,diagnostics){ServiceName="PNT",AutoLog=true,CanShutdown=true});
    protected override void OnStart(string[] args)
    {
        try
        {
            Directory.CreateDirectory(App.Dir);
            var logPath=Path.Combine(App.Dir,"service.log");
            log=new ServiceLog(logPath, OpenLog);
            var writer=TextWriter.Synchronized(log);Console.SetOut(writer);Console.SetError(writer);
            running=Task.Run(service.Run);
            _=running.ContinueWith(task=>
            {
                if(task.Exception is not { } error)return;
                diagnostics.RecordFailure(error);
                Console.Error.WriteLine(error.GetBaseException());
                Environment.Exit(1);
            },TaskScheduler.Default);
        }
        catch (Exception error)
        {
            diagnostics.RecordFailure(error);
            throw;
        }
    }
    static Stream OpenLog(string path)
    {
        var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        try { LocalAccess.AllowGroupRead(path); return stream; }
        catch { stream.Dispose(); throw; }
    }
    protected override void OnStop()
    {
        service.Stop();
        try{running?.Wait(TimeSpan.FromSeconds(15));}catch{}
        log?.Dispose();
    }
    protected override void OnShutdown()=>OnStop();
}
