using System.Diagnostics;
using System.Text;
using System.Runtime.InteropServices;

namespace Pnt.Shell;

static class ShellProcess
{
    internal static ProcessStartInfo Create(string command,bool interactive,string directory,int width=80,int height=24)
    {
        var windows=OperatingSystem.IsWindows();
        var info=new ProcessStartInfo(windows?"cmd.exe":interactive?"/usr/bin/script":"/bin/sh")
        {
            UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,
            RedirectStandardInput=interactive,WorkingDirectory=directory
        };
        if(windows)
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            var codePage=(int)GetOEMCP();
            var encoding=Encoding.GetEncoding(codePage);
            info.StandardOutputEncoding=encoding;
            info.StandardErrorEncoding=encoding;
            if(interactive)info.StandardInputEncoding=encoding;
            info.WindowStyle=ProcessWindowStyle.Hidden;
            info.Arguments=$"/d /s /c \"chcp {codePage}>nul & "+command+"\"";
        }
        else
        {
            if(interactive)info.ArgumentList.Add("-qef");
            info.ArgumentList.Add("-c");
            info.ArgumentList.Add(interactive?$"stty cols {Math.Clamp(width,20,500)} rows {Math.Clamp(height,5,200)}; "+command:command);
            if(interactive)
            {
                info.Environment["TERM"]="xterm-256color";info.Environment["COLORTERM"]="truecolor";
                ConfigureBashHistory(info, command);
                info.Environment["COLUMNS"]=Math.Clamp(width,20,500).ToString();info.Environment["LINES"]=Math.Clamp(height,5,200).ToString();
            }
            if(interactive)info.ArgumentList.Add("/dev/null");
        }
        return info;
    }

    internal static void ConfigureBashHistory(ProcessStartInfo info, string command)
    {
        var executable = command.TrimStart().Split((char[]?)null, 2)[0];
        if (executable is not ("bash" or "/bin/bash" or "/usr/bin/bash")) return;

        var environment = info.Environment;
        if (!environment.ContainsKey("HISTFILE"))
        {
            environment.TryGetValue("HOME", out var home);
            environment["HISTFILE"] = PrivateHome(home) ? Path.Combine(home!, ".pnt_bash_history") : "";
        }

        environment.TryGetValue("BASHOPTS", out var shellOptions);
        if (shellOptions?.Split(':').Contains("histappend") != true)
            environment["BASHOPTS"] = string.IsNullOrEmpty(shellOptions) ? "histappend" : shellOptions + ":histappend";

        // PNT may kill the process on a lost connection. Flush completed commands before displaying the prompt.
        environment.TryGetValue("PROMPT_COMMAND", out var promptCommand);
        const string saveHistory = "builtin history -a";
        environment["PROMPT_COMMAND"] = string.IsNullOrEmpty(promptCommand) ? saveHistory : promptCommand + "\n" + saveHistory;
    }

    static bool PrivateHome(string? home)
    {
        if (string.IsNullOrEmpty(home) || !Path.IsPathFullyQualified(home) || !Directory.Exists(home)) return false;
        if (!OperatingSystem.IsLinux()) return true;
        try { return (File.GetUnixFileMode(home) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0; }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    [DllImport("kernel32.dll")]
    static extern uint GetOEMCP();
}
