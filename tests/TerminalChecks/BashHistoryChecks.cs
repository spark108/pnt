using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Pnt;

static class BashHistoryChecks
{
    const string Command = "bash --noprofile --norc -i";
    const string FirstCommand = "printf '%s\\n' PNT_HISTORY_FIRST";
    const string SecondCommand = "printf '%s\\n' PNT_HISTORY_SECOND";

    internal static async Task Run()
    {
        var home = Directory.CreateTempSubdirectory("pnt-history-home-");
        var work = Directory.CreateTempSubdirectory("pnt-history-work-");
        var history = Path.Combine(home.FullName, ".pnt_bash_history");
        try
        {
            var defaults = new ProcessStartInfo();
            defaults.Environment["HOME"] = home.FullName;
            defaults.Environment.Remove("HISTFILE");
            ShellProcess.ConfigureBashHistory(defaults, "sh -i");
            Assert(!defaults.Environment.ContainsKey("HISTFILE"), "PNT configured Bash history for sh.");
            ShellProcess.ConfigureBashHistory(defaults, "/bin/" + Command);
            Assert(defaults.Environment["HISTFILE"] == history, "History path did not use the service user's home.");
            defaults.Environment["HISTFILE"] = "/dev/null";
            ShellProcess.ConfigureBashHistory(defaults, "/usr/bin/" + Command);
            Assert(defaults.Environment["HISTFILE"] == "/dev/null", "Explicit history policy was ignored.");

            var gitBash = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Git", "usr", "bin", "bash.exe");
            if (!OperatingSystem.IsLinux() && (!OperatingSystem.IsWindows() || !File.Exists(gitBash))) return;

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            Process Start(bool disabled = false)
            {
                var info = OperatingSystem.IsLinux() ? ShellProcess.Create(Command, true, work.FullName) : new ProcessStartInfo(gitBash)
                {
                    Arguments = "--noprofile --norc -i", WorkingDirectory = work.FullName,
                    UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
                };
                foreach (var name in new[] { "HISTFILE", "HISTIGNORE", "HISTCONTROL", "HISTSIZE", "HISTFILESIZE", "BASHOPTS", "SHELLOPTS", "BASH_ENV", "ENV" })
                    info.Environment.Remove(name);
                info.Environment["HOME"] = home.FullName;
                info.Environment["PROMPT_COMMAND"] = "printf 'PNT_HOOK_%s\\n' \"$?\"";
                info.Environment["PS1"] = "pnt-check> ";
                if (disabled) info.Environment["HISTFILE"] = "/dev/null";
                ShellProcess.ConfigureBashHistory(info, Command);
                return Process.Start(info) ?? throw new Exception("Could not start Bash.");
            }

            using var first = Start();
            using var second = Start();
            try
            {
                await Send(second, ": PNT_SECOND_SHELL_READY");
                while (!HistoryHas(": PNT_SECOND_SHELL_READY")) await Task.Delay(25, timeout.Token);
                await Send(first, FirstCommand);
                while (!HistoryHas(FirstCommand)) await Task.Delay(25, timeout.Token);
                if (OperatingSystem.IsLinux())
                    Assert(File.GetUnixFileMode(history) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "The new history file is accessible to other users.");
                Assert(!File.Exists(Path.Combine(work.FullName, ".pnt_bash_history")), "History was written to the shared service directory.");
                first.Kill(entireProcessTree: true);
                await first.WaitForExitAsync(timeout.Token);

                var secondOutput = Collect(second, timeout.Token);
                await Send(second, SecondCommand, "false", "printf 'PNT_STATUS_%s\\n' \"$?\"", "exit 0");
                await second.WaitForExitAsync(timeout.Token);
                var output = await secondOutput;
                Assert(output.Contains("\nPNT_HOOK_1", StringComparison.Ordinal) && output.Contains("\nPNT_STATUS_1", StringComparison.Ordinal),
                    "The prompt hook or command status was changed by history saving.");
                Assert(HistoryHas(FirstCommand) && HistoryHas(SecondCommand), "Concurrent Bash sessions did not append both commands.");

                var recalled = await Execute(Start(), "builtin history", "set +o history", "echo PNT_DISABLED_HISTORY", "exit 0");
                Assert(Regex.IsMatch(recalled, @"(?m)^\s*\d+\s+.*PNT_HISTORY_FIRST\r?$") &&
                    Regex.IsMatch(recalled, @"(?m)^\s*\d+\s+.*PNT_HISTORY_SECOND\r?$"), "Reconnecting Bash did not load both previous commands.");
                Assert(!HistoryHas("echo PNT_DISABLED_HISTORY"), "The user could not disable Bash history.");
                await Execute(Start(disabled: true), "echo PNT_DISABLED_HISTFILE", "exit 0");
                Assert(!HistoryHas("echo PNT_DISABLED_HISTFILE"), "The explicit HISTFILE policy was ignored.");
            }
            finally
            {
                if (!first.HasExited) first.Kill(entireProcessTree: true);
                if (!second.HasExited) second.Kill(entireProcessTree: true);
            }

            bool HistoryHas(string line)
            {
                if (!File.Exists(history)) return false;
                using var file = new FileStream(history, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(file);
                while (reader.ReadLine() is { } saved)
                    if (saved == line) return true;
                return false;
            }
            async Task<string> Execute(Process process, params string[] commands)
            {
                using (process)
                {
                    try
                    {
                        var result = Collect(process, timeout.Token);
                        await Send(process, commands);
                        await process.WaitForExitAsync(timeout.Token);
                        return await result;
                    }
                    finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                }
            }
            Console.WriteLine("PASS: Bash history persistence after forced disconnect, concurrent sessions, prompt status and explicit history preferences.");
        }
        finally
        {
            File.Delete(history);
            home.Delete();
            work.Delete();
        }
    }

    static async Task Send(Process process, params string[] commands)
    {
        foreach (var command in commands) await process.StandardInput.WriteAsync(command + "\n");
        await process.StandardInput.FlushAsync();
    }

    static async Task<string> Collect(Process process, CancellationToken cancellation)
    {
        var output = process.StandardOutput.ReadToEndAsync(cancellation);
        var error = process.StandardError.ReadToEndAsync(cancellation);
        return await output + "\n" + await error;
    }

    static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
