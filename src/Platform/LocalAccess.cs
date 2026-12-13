using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Diagnostics;
using Pnt.Storage;

namespace Pnt.Platform;

static class LocalAccess
{
    public static void Demand()
    {
        if(OperatingSystem.IsLinux())
        {
            if(geteuid()!=0)
            {
                var entry=getgrnam("pnt");
                if(entry==IntPtr.Zero)throw Denied();
                var gid=Marshal.PtrToStructure<Group>(entry).Gid;
                var count=getgroups(0,null);
                if(count<0 || count>65536)throw Denied();
                var groups=new uint[count];
                if(getegid()!=gid && (getgroups(count,groups)<0 || !groups.Contains(gid)))throw Denied();
            }
            umask(7);
            return;
        }
        if(OperatingSystem.IsWindows()) {DemandWindows();return;}
        throw new UnauthorizedAccessException("PNT поддерживает локальную авторизацию на Linux и Windows.");
    }

    static UnauthorizedAccessException Denied()=>new("Доступ запрещён: нужен root или членство в группе pnt.");
    public static void DemandAdministrator()
    {
        if(OperatingSystem.IsLinux() && geteuid()==0)return;
        if(OperatingSystem.IsWindows() && WindowsAdministrator())return;
        throw new UnauthorizedAccessException("Установка и управление системной службой требуют root или запуска от имени администратора.");
    }
    [SupportedOSPlatform("windows")]
    static bool WindowsAdministrator()
    {
        using var identity=WindowsIdentity.GetCurrent();
        return identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static void Prepare()
    {
        if(OperatingSystem.IsLinux())
        {
            if(geteuid()!=0)throw new UnauthorizedAccessException("Изменение системных прав требует root.");
            if(getgrnam("pnt")==IntPtr.Zero)Run("/usr/sbin/groupadd","--system","pnt");
            Directory.CreateDirectory(App.Dir);
            Run("chown","root:pnt",App.Dir);
            var storage = Path.Combine(App.Dir, "storage");
            var diagnostics = Path.Combine(App.Dir, StorageServiceDiagnostics.DirectoryName);
            Run("find", App.Dir, "-xdev", "(", "-path", storage, "-o", "-path", diagnostics, ")", "-prune", "-o",
                "-type", "d", "-exec", "chgrp", "pnt", "{}", "+", "-exec", "chmod", "2770", "{}", "+");
            Run("find", App.Dir, "-xdev", "(", "-path", storage, "-o", "-path", diagnostics, ")", "-prune", "-o", "-type", "f",
                "!", "-path", Path.Combine(App.Dir, "pnt.db"),
                "!", "-path", Path.Combine(App.Dir, "pnt.db-*"),
                "!", "-path", Path.Combine(App.Dir, "core.lock"),
                "-exec", "chgrp", "pnt", "{}", "+", "-exec", "chmod", "g+rwX,o-rwx", "{}", "+");
            Run("chmod", "3770", App.Dir);
            RestrictDatabaseFiles(Path.Combine(App.Dir, "pnt.db"));
            if(Directory.Exists(App.ConfigDir))
            {
                Run("chown","root:pnt",App.ConfigDir);Run("chmod","2750",App.ConfigDir);
                foreach(var file in new[]{"source-dir","invoker"})
                {
                    var path=Path.Combine(App.ConfigDir,file);
                    if(File.Exists(path)){Run("chown","root:pnt",path);Run("chmod","640",path);}
                }
            }
        }
        else if(OperatingSystem.IsWindows())PrepareWindows();
    }

    internal static void ProtectDatabase(string path)
    {
        if (!OperatingSystem.IsLinux()) return;
        if (!File.Exists(path))
        {
            using var database = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
            });
        }
        RestrictDatabaseFiles(path);
    }

    [SupportedOSPlatform("linux")]
    static void RestrictDatabaseFiles(string path)
    {
        foreach (var file in new[] { path, path + "-wal", path + "-shm", path + "-journal", Path.Combine(App.Dir, "core.lock") })
        {
            if (!File.Exists(file)) continue;
            Run("chown", "root:pnt", file);
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    internal static void AllowGroupRead(string path)
    {
        if (!OperatingSystem.IsWindows()) return;
        var group = (SecurityIdentifier)new NTAccount(Environment.MachineName, "PNTAdmin").Translate(typeof(SecurityIdentifier));
        var file = new FileInfo(path);
        var acl = file.GetAccessControl(AccessControlSections.Access);
        acl.SetAccessRule(new FileSystemAccessRule(group, FileSystemRights.Read, AccessControlType.Allow));
        file.SetAccessControl(acl);
    }

    [SupportedOSPlatform("windows")]
    static void PrepareWindows()
    {
        using var identity=WindowsIdentity.GetCurrent();
        if(!identity.IsSystem&&!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Для настройки прав требуется запуск от имени администратора.");
        Directory.CreateDirectory(App.Dir);
        var assembly=typeof(LocalAccess).Assembly;
        var resource=assembly.GetManifestResourceNames().Single(n=>n.EndsWith(".deploy.access.ps1",StringComparison.OrdinalIgnoreCase));
        using var reader=new StreamReader(assembly.GetManifestResourceStream(resource)!);
        var script="$ErrorActionPreference='Stop';\n"+reader.ReadToEnd()+"\nRepair-PntAccess -DataPath '"+App.Dir.Replace("'","''")+"'";
        Run("powershell.exe","-NoProfile","-NonInteractive","-EncodedCommand",Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script)));
    }

    static void Run(string executable,params string[] arguments)
    {
        using var process=new Process{StartInfo=new ProcessStartInfo(executable){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true}};
        foreach(var argument in arguments)process.StartInfo.ArgumentList.Add(argument);
        process.Start();var output=process.StandardOutput.ReadToEndAsync();var error=process.StandardError.ReadToEndAsync();
        if(!process.WaitForExit(30000)){process.Kill(true);throw new IOException("Таймаут настройки прав PNT.");}
        if(process.ExitCode!=0)throw new IOException("Не удалось настроить права PNT: "+error.GetAwaiter().GetResult()+output.GetAwaiter().GetResult());
    }

    [SupportedOSPlatform("windows")]
    static void DemandWindows()
    {
        using var identity=WindowsIdentity.GetCurrent();
        var principal=new WindowsPrincipal(identity);
        if(identity.IsSystem || principal.IsInRole(WindowsBuiltInRole.Administrator))return;
        try
        {
            var group=(SecurityIdentifier)new NTAccount(Environment.MachineName,"PNTAdmin").Translate(typeof(SecurityIdentifier));
            if(principal.IsInRole(group))return;
        }
        catch(IdentityNotMappedException){}
        throw new UnauthorizedAccessException("Доступ запрещён: запустите PNT от имени администратора или добавьте пользователя в локальную группу PNTAdmin.");
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Group {public IntPtr Name,Password;public uint Gid;public IntPtr Members;}
    [DllImport("libc")]static extern uint geteuid();
    [DllImport("libc")]static extern uint getegid();
    [DllImport("libc")]static extern int getgroups(int size,[Out]uint[]? groups);
    [DllImport("libc",CharSet=CharSet.Ansi)]static extern IntPtr getgrnam(string name);
    [DllImport("libc")]static extern uint umask(uint mask);
}
