import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[3] / "pnt.sh"
SHELL = os.environ.get("PNT_TEST_SHELL", "/bin/sh")


def shell_path(path):
    if os.name != "nt":
        return str(path)
    return subprocess.check_output(
        [SHELL, "-c", 'PATH=/usr/bin:$PATH; cygpath -u "$1"', "sh", str(path)], text=True
    ).strip()


def function(script, name, body):
    updated, count = re.subn(r"(?ms)^" + name + r"\(\) \{.*?^\}", lambda _: name + "() {\n" + body + "\n}", script)
    if count != 1:
        raise AssertionError(name)
    return updated


class WorkerChecks(unittest.TestCase):
    def scenario(self, fail_pull=False, fail_dependencies=False, fail_start=False, legacy_layout=False):
        with tempfile.TemporaryDirectory(prefix="pnt-worker-check-") as directory:
            root = Path(directory)
            fixture = shell_path(root)
            source, commands = root / "source", root / "commands"
            source.mkdir()
            commands.mkdir()
            script = SOURCE.read_text(encoding="utf-8")
            script, count = re.subn(r"(?m)^require_(access|root)\(\) \{[^\n]+\}$", r"require_\1() { :; }", script)
            self.assertEqual(count, 2)
            for old, new in (("/opt/pnt", "app"), ("/usr/local/bin/pnt", "pnt-link"),
                             ("/etc/systemd/system/pnt.service", "pnt.service"),
                             ("/var/lib/pnt/operations", "operations"),
                             ("/run/pnt-maintenance.lock", "maintenance.lock")):
                script = script.replace(old, f"{fixture}/{new}")
            for name in ("configure_access", "save_source_dir", "prepare_kernel_devices", "publish_release"):
                script = function(script, name, "    :")
            script = function(script, "debian_target", "    echo linux-x64-debian13")
            fresh = function(script, "install_dependencies", '    echo new-dependencies >> "$TRACE"\n    [ "${FAIL_DEPS:-0}" = 0 ]')
            old = function(script, "install_dependencies", '    echo old-dependencies >> "$TRACE"\n    return 77')
            (source / ".git").mkdir()
            project = "pnt.csproj" if legacy_layout else "src/pnt.csproj"
            (source / project).parent.mkdir(exist_ok=True)
            (source / project).touch()
            (source / "pnt.sh").write_text(old, encoding="utf-8", newline="\n")
            incoming = root / "incoming.sh"
            incoming.write_text(fresh, encoding="utf-8", newline="\n")
            unit = source / ("deploy/pnt.service" if legacy_layout else "pnt.service")
            unit.parent.mkdir(exist_ok=True)
            unit.write_text("updated-unit")
            (root / "pnt.service").write_text("old-unit")
            app = root / "app"
            app.mkdir()
            binary = ('#!/bin/sh\necho "pnt $*" >> "$TRACE"\n'
                      'case "$1:$2" in cache:release-get|node:status) exit 1 ;; esac\n')
            (app / "pnt").write_text(binary, newline="\n")
            (app / "pnt").chmod(0o755)
            stubs = {
                "git": '#!/bin/sh\ncase "$3" in\n rev-parse) printf "%s\\n" "$2" ;;\n symbolic-ref) echo master ;;\n pull) echo pull >> "$TRACE"; [ "$FAIL_PULL" = 0 ] || exit 42; cp "$INCOMING" "$2/pnt.sh" ;;\nesac\n',
                "systemctl": '#!/bin/sh\necho "systemctl $*" >> "$TRACE"\nif [ "$FAIL_START" = 1 ] && [ "$1" = start ] && grep -q "# rebuilt" "$OLD_BIN"; then exit 50; fi\n',
                "sleep": '#!/bin/sh\nexit 0\n',
                "flock": '#!/bin/sh\nexit 0\n',
                "cc": '#!/bin/sh\nexit 0\n',
                "dotnet": ('#!/bin/sh\n[ "$1" = publish ] && [ "$2" = "$FIXTURE/source/$TEST_PROJECT" ] || exit 1\n'
                           'echo build >> "$TRACE"\nwhile [ "$#" -gt 0 ]; do\n if [ "$1" = -o ]; then shift; mkdir -p "$1"; cp "$OLD_BIN" "$1/pnt"; echo "# rebuilt" >> "$1/pnt"; exit 0; fi\n shift\ndone\nexit 1\n')
            }
            if os.name == "nt":
                stubs["install"] = ('#!/bin/sh\nif [ "$1" = -d ]; then shift 3; mkdir -p "$@"; '
                                    'else shift 2; cp "$1" "$2"; fi\n')
            for name, content in stubs.items():
                path = commands / name
                path.write_text(content, newline="\n")
                path.chmod(0o755)
            trace = root / "trace"
            env = dict(os.environ, FIXTURE=fixture, TRACE=f"{fixture}/trace", INCOMING=f"{fixture}/incoming.sh",
                       OLD_BIN=f"{fixture}/app/pnt", TEST_PROJECT=project, PNT_INVOKER="root",
                       FAIL_PULL=str(int(fail_pull)),
                       FAIL_DEPS=str(int(fail_dependencies)), FAIL_START=str(int(fail_start)))
            result = subprocess.run(
                [SHELL, "-c", 'PATH="$FIXTURE/commands:/usr/bin:$PATH"; export PATH; exec /bin/sh "$@"',
                 "sh", f"{fixture}/source/pnt.sh", "_worker", "update", "test-event"], env=env, timeout=30,
            )
            log = (root / "operations/test-event.log").read_text(encoding="utf-8")
            events = trace.read_text().splitlines()
            code = (root / "operations/test-event.result").read_text().strip()
            self.assertEqual(str(result.returncode), code)
            self.assertEqual(events.count("pull"), 1, log)
            self.assertNotIn("old-dependencies", events)
            if fail_pull:
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("systemctl stop pnt.service", events)
                self.assertEqual((app / "pnt").read_text(), binary)
            elif fail_dependencies:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("new-dependencies", events)
                self.assertNotIn("build", events)
                self.assertNotIn("systemctl stop pnt.service", events)
                self.assertEqual((app / "pnt").read_text(), binary)
            elif fail_start:
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((app / "pnt").read_text(), binary)
                self.assertEqual((root / "pnt.service").read_text(), "old-unit")
                self.assertEqual(events.count("systemctl start pnt.service"), 2)
                self.assertLess(max(index for index, event in enumerate(events) if event == "systemctl start pnt.service"),
                                events.index("pnt _cleanup-update-temp"))
            else:
                self.assertEqual(result.returncode, 0, log)
                self.assertLess(events.index("pull"), events.index("systemctl stop pnt.service"))
                self.assertLess(events.index("new-dependencies"), events.index("build"))
                self.assertFalse(any(re.search(r"\bupdate (applied|announce)\b", event) for event in events))
                self.assertLess(events.index("systemctl start pnt.service"), events.index("pnt _cleanup-update-temp"))
                self.assertIn("# rebuilt", (app / "pnt").read_text())
                self.assertEqual((root / "pnt.service").read_text(), "updated-unit")

    def test_updated_worker_installs_dependencies_without_legacy_notifications(self):
        self.scenario()

    def test_failed_pull_does_not_stop_service(self):
        self.scenario(fail_pull=True)

    def test_failed_dependency_setup_restores_service(self):
        self.scenario(fail_dependencies=True)

    def test_failed_start_restores_binary_unit_and_service(self):
        self.scenario(fail_start=True, legacy_layout=True)


if __name__ == "__main__":
    unittest.main()
