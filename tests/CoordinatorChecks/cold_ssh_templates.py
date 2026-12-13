import base64
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import textwrap
import unittest


SOURCE = Path(__file__).resolve().parents[2] / "src" / "Cluster" / "CoordinatorColdSsh.cs"
SHELL = os.environ.get("PNT_TEST_SHELL", "/bin/sh")


def templates():
    return {name: textwrap.dedent(body) for name, body in re.findall(
        r'(?ms)^\s*const string ((?:Linux|Windows)\w+) = """\n(.*?)^\s*""";',
        SOURCE.read_text(encoding="utf-8"),
    )}


class ColdSshTemplates(unittest.TestCase):
    def test_remote_templates_and_windows_default_shell_command_budget(self):
        scripts = templates()
        self.assertEqual(len(scripts), 17)
        powershell = shutil.which("powershell") or shutil.which("pwsh")
        for name, content in scripts.items():
            if name.endswith(("Common", "Launcher")):
                continue
            with self.subTest(template=name):
                platform = "Windows" if name.startswith("Windows") else "Linux"
                script = scripts[platform + "Common"] + "\n" + content
                if platform == "Linux":
                    result = subprocess.run([SHELL, "-n"], input=script, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    continue
                if powershell:
                    command = """
                        $tokens=$null;$errors=$null
                        $source=[Console]::In.ReadToEnd()
                        [void][Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
                        if($errors){$errors | Out-String | Write-Error;exit 1}
                        """
                    result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", command],
                                            input=script, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        encoded = base64.b64encode(scripts["WindowsLauncher"].encode("utf-16-le")).decode()
        self.assertLess(len(encoded) + 75, 7900, "Encoded command exceeds the default Windows shell budget.")
        if powershell:
            script = b"$m=[IO.MemoryStream]::new();$PntColdInput.CopyTo($m);[BitConverter]::ToString($m.ToArray())"
            frame = struct.pack("<i", len(script)) + script + b"\0\xff\r\n"
            command = [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
            result = subprocess.run(command, input=frame, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), b"00-FF-0D-0A")

    def test_linux_phases_warn_on_failure_and_do_not_start_a_second_worker(self):
        scripts = templates()
        with tempfile.TemporaryDirectory(prefix="pnt-cold-ssh-") as directory:
            root = Path(directory)
            fixture = str(root)
            if os.name == "nt":
                fixture = subprocess.check_output(
                    [SHELL, "-c", 'PATH=/usr/bin:$PATH; cygpath -u "$1"', "sh", fixture], text=True
                ).strip()
            for name in ("bin", "ops", "stage"):
                (root / name).mkdir()

            def executable(name, body):
                file = root / "bin" / name
                file.write_text("#!/bin/sh\n" + textwrap.dedent(body), newline="\n")
                file.chmod(0o700)

            executable("id", "echo 0\n")
            executable("stat", "echo 0:700\n")
            executable("flock", "exit 0\n")
            executable("sleep", "exit 0\n")
            executable("pnt", """
                case "$*" in
                    identity) echo aaaaaaaaaaaaaaaa ;;
                    'identity --fingerprint') echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ;;
                    'node status --require-cluster') echo 'Cluster: cccccccccccccccccccccccccccccccc' ;;
                    --version) echo '1.1.0+bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' ;;
                    '_coordinator-bootstrap verify bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') [ -f "$FIXTURE/bootstrap-ok" ] ;;
                    *) exit 1 ;;
                esac
                """)
            executable("systemctl", """
                case "$1:$2" in
                    show:-p)
                        case "$3" in ActiveState) cat "$FIXTURE/state" ;; UnitFileState) cat "$FIXTURE/mode" ;; *) exit 1 ;; esac ;;
                    --runtime:disable) echo disable-runtime >> "$FIXTURE/events" ;;
                    disable:--now) echo disabled > "$FIXTURE/mode"; echo inactive > "$FIXTURE/state"; echo disable >> "$FIXTURE/events" ;;
                    disable:pnt.service) echo disabled > "$FIXTURE/mode" ;;
                    enable:pnt.service) echo enabled > "$FIXTURE/mode"; echo enable >> "$FIXTURE/events" ;;
                    --runtime:enable) echo enabled-runtime > "$FIXTURE/mode" ;;
                    start:pnt.service) echo active > "$FIXTURE/state"; echo start-service >> "$FIXTURE/events" ;;
                    is-active:--quiet) [ -f "$FIXTURE/working" ] ;;
                    *) exit 1 ;;
                esac
                """)
            executable("systemd-run", 'echo start >> "$FIXTURE/events"; touch "$FIXTURE/working"\n')
            if os.name == "nt":
                executable("install", 'shift 3; mkdir -p "$@"\n')
            stage = root / "stage"
            (stage / "descriptor").write_text("prepared-stage\n", newline="\n")
            (stage / "assignment.json").write_bytes(b"mock assignment")
            with tarfile.open(stage / "release.tar.gz", "w:gz") as tar:
                for name in ("pnt.sh", "deploy/operation-ui.sh"):
                    entry = tarfile.TarInfo(name)
                    entry.size = 7
                    tar.addfile(entry, io.BytesIO(b"fixture"))
            hashes = {name: hashlib.sha256((stage / file).read_bytes()).hexdigest() for name, file in
                      (("archive_hash", "release.tar.gz"), ("assignment_hash", "assignment.json"))}
            descriptor = dict(id="a" * 32, node="a" * 16, fingerprint="A" * 64, cluster="c" * 32,
                              revision="b" * 40, marker="prepared-stage", **hashes)
            common = scripts["LinuxCommon"].replace("/var/tmp/pnt-cold-$id", fixture + "/stage") \
                .replace("/var/lib/pnt/operations", fixture + "/ops").replace("/usr/local/bin/pnt", fixture + "/bin/pnt")
            environment = dict(os.environ, FIXTURE=fixture)
            shell = 'PATH="$FIXTURE/bin:/usr/bin:$PATH"; export PATH\n' + \
                "\n".join(f"{key}='{value}'" for key, value in descriptor.items()) + "\n" + common + "\n"

            def run(phase, success=True):
                result = subprocess.run([SHELL, "-c", shell + scripts["Linux" + phase]], env=environment,
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                return result.stdout.strip()

            (root / "state").write_text("active")
            (root / "mode").write_text("enabled")
            run("Prepare")
            run("Install", success=False)
            self.assertFalse((root / "events").exists())
            run("Freeze")
            run("Freeze")
            self.assertEqual((root / "mode").read_text().strip(), "disabled")
            self.assertEqual((stage / "start-mode").read_text().strip(), "enabled")
            self.assertEqual(run("Install"), "PNT-COLD:operating")
            self.assertEqual(run("Install"), "PNT-COLD:operating")
            self.assertEqual((root / "events").read_text().splitlines(), ["disable-runtime", "disable", "start"])
            (root / "working").unlink()
            result_file = root / "ops" / ("a" * 32 + ".result")
            self.assertTrue(run("Inspect").startswith("PNT-COLD:failed-stopped "))
            (root / "mode").write_text("enabled")
            (root / "state").write_text("active")
            result_file.write_text("42")
            self.assertTrue(run("Inspect").startswith("PNT-COLD:failed-stopped "))
            self.assertEqual((root / "state").read_text().strip(), "inactive")
            self.assertEqual((root / "mode").read_text().strip(), "disabled")
            run("Cleanup", success=False)
            self.assertTrue((stage / "release.tar.gz").exists())
            result_file.write_text("0")
            self.assertTrue(run("Inspect").startswith("PNT-COLD:failed-stopped "))
            self.assertEqual((root / "mode").read_text().strip(), "disabled")
            (root / "bootstrap-ok").touch()
            self.assertEqual(run("Inspect"), "PNT-COLD:success")
            self.assertEqual((root / "state").read_text().strip(), "active")
            self.assertEqual((root / "mode").read_text().strip(), "enabled")
            run("Cleanup")
            run("Cleanup")
            self.assertEqual((root / "events").read_text().splitlines().count("enable"), 1)
            self.assertFalse((stage / "release.tar.gz").exists())
            self.assertTrue((stage / "started").exists())

    def test_windows_cold_report_restores_delayed_autostart_only_after_verification(self):
        powershell = shutil.which("powershell") or shutil.which("pwsh")
        if not powershell:
            self.skipTest("PowerShell is unavailable")
        common = templates()["WindowsCommon"]
        functions = common[common.index("function Assert-Directory"):]
        mock = r"""
            $ErrorActionPreference='Stop'
            $root=$env:PNT_COLD_FIXTURE
            $operations=Join-Path $root 'operations'
            $stage=Join-Path $operations 'cold-test'
            New-Item -ItemType Directory -Path $stage -Force | Out-Null
            $id='test'
            $task='PNT-Cold-test'
            $marker='fixture'
            $node='a'*16
            $cluster='c'*32
            $fingerprint='B'*64
            $revision='d'*40
            $exe='Mock-Pnt'
            $script:mode='Automatic'
            $script:delay=1
            $script:serviceStatus='Running'
            $script:taskStatus='Ready'
            $script:verified=$false
            $script:restores=0
            function Get-Service { [pscustomobject]@{StartType=$script:mode;Status=$script:serviceStatus} }
            function Get-ItemPropertyValue { return $script:delay }
            function Get-ScheduledTask { [pscustomobject]@{State=$script:taskStatus} }
            function Set-Service { param($Name,$StartupType) $script:mode=$StartupType }
            function Stop-Service { $script:serviceStatus='Stopped' }
            function Start-Sleep { }
            function Start-Service {
                if($script:mode -eq 'Disabled'){throw 'Test service is still disabled.'}
                $script:serviceStatus='Running'
            }
            function sc.exe {
                if(($args -join ' ') -ne 'config PNT start= delayed-auto'){throw 'An unexpected SCM command was issued.'}
                if(!$script:verified){throw 'Automatic startup restored before verification.'}
                $script:mode='Automatic';$script:delay=1;$script:restores++;$global:LASTEXITCODE=0
            }
            function Mock-Pnt {
                $global:LASTEXITCODE=0
                switch($args[0]){
                    '--version' { '1.1.0+'+$revision }
                    'identity' { if($args -contains '--fingerprint'){$fingerprint}else{$node} }
                    'node' { "Cluster: $cluster" }
                    '_coordinator-bootstrap' { if(!$script:verified){$global:LASTEXITCODE=1} }
                    default {throw 'An unexpected PNT command was issued.'}
                }
            }
            function Check($condition,$message){if(!$condition){throw $message}}
        """
        checks = r"""
            Save-StartupMode
            Check ((Saved-StartupMode) -eq 'delayed-auto') 'Delayed startup mode was not saved.'
            Fence-Service
            Check ((Service-Mode) -eq 'disabled' -and (Service-State) -eq 'Stopped') 'The old service was not durably stopped.'
            $result=Join-Path $operations ($id+'.result')
            $script:mode='Manual';$script:serviceStatus='Running';$script:taskStatus='Running'
            [IO.File]::WriteAllText($result,'1')
            Check ((Report) -eq 'PNT-COLD:operating' -and (Service-Mode) -eq 'demand') 'The running detached worker was interrupted.'
            $script:taskStatus='Ready'
            Check ((Report).StartsWith('PNT-COLD:failed-stopped ') -and (Service-Mode) -eq 'disabled') 'The failed worker reopened the old service.'
            [IO.File]::WriteAllText($result,'0')
            Check ((Report).StartsWith('PNT-COLD:failed-stopped ') -and (Service-Mode) -eq 'disabled') 'Unverified readiness restored autostart.'
            $script:verified=$true
            Check ((Report) -eq 'PNT-COLD:success' -and (Service-Mode) -eq 'delayed-auto') 'Verified startup did not restore the original mode.'
            Check ((Report) -eq 'PNT-COLD:success' -and $script:restores -eq 1) 'Repeating successful readiness changed startup again.'
        """
        with tempfile.TemporaryDirectory(prefix="pnt-cold-scm-") as directory:
            fixture = Path(directory) / "fixture.ps1"
            fixture.write_text(textwrap.dedent(mock) + "\n" + functions + "\n" + textwrap.dedent(checks), encoding="utf-8-sig")
            test = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(fixture)],
                                  env=dict(os.environ, PNT_COLD_FIXTURE=directory), capture_output=True, text=True, timeout=25)
            self.assertEqual(test.returncode, 0, test.stdout + test.stderr)


if __name__ == "__main__":
    unittest.main()
