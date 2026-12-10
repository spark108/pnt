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


SOURCE = Path(__file__).resolve().parents[2] / "CoordinatorColdSsh.cs"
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
            executable("pnt", """
                case "$*" in
                    identity) echo aaaaaaaaaaaaaaaa ;;
                    'identity --fingerprint') echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ;;
                    'node status --require-cluster') echo 'Cluster: cccccccccccccccccccccccccccccccc' ;;
                    --version) echo '1.1.0+bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' ;;
                    *) exit 1 ;;
                esac
                """)
            executable("systemctl", """
                case "$1" in
                    show) cat "$FIXTURE/state" ;;
                    stop) echo inactive > "$FIXTURE/state"; echo stop >> "$FIXTURE/events" ;;
                    is-active) [ -f "$FIXTURE/working" ] ;;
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
            run("Prepare")
            run("Install", success=False)
            self.assertFalse((root / "events").exists())
            run("Freeze")
            run("Freeze")
            self.assertEqual(run("Install"), "PNT-COLD:operating")
            self.assertEqual(run("Install"), "PNT-COLD:operating")
            self.assertEqual((root / "events").read_text().splitlines(), ["stop", "start"])
            (root / "working").unlink()
            result_file = root / "ops" / ("a" * 32 + ".result")
            result_file.write_text("42")
            self.assertTrue(run("Inspect").startswith("PNT-COLD:failed-stopped "))
            run("Cleanup", success=False)
            self.assertTrue((stage / "release.tar.gz").exists())
            (root / "state").write_text("active")
            result_file.write_text("0")
            self.assertEqual(run("Inspect"), "PNT-COLD:success")
            run("Cleanup")
            run("Cleanup")
            self.assertFalse((stage / "release.tar.gz").exists())
            self.assertTrue((stage / "started").exists())


if __name__ == "__main__":
    unittest.main()
