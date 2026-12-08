using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;

namespace Pnt;

[SupportedOSPlatform("windows")]
sealed class WindowsServiceHost(Store db,X509Certificate2 cert,StorageControl storage) : ServiceBase
{
    readonly Service service = new(db,cert){Storage=storage};
    Task? running;
    ServiceLog? log;
    public static void Run(Store db,X509Certificate2 cert,StorageControl storage) => ServiceBase.Run(new WindowsServiceHost(db,cert,storage){ServiceName="PNT",AutoLog=true,CanShutdown=true});
    protected override void OnStart(string[] args)
    {
        Directory.CreateDirectory(App.Dir);
        var logPath=Path.Combine(App.Dir,"service.log");
        log=new ServiceLog(logPath, OpenLog);
        var writer=TextWriter.Synchronized(log);Console.SetOut(writer);Console.SetError(writer);
        running=Task.Run(service.Run);
        _=running.ContinueWith(t=>{if(t.IsFaulted){Console.Error.WriteLine(t.Exception?.GetBaseException());Environment.Exit(1);}},TaskScheduler.Default);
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
