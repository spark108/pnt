import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest

from worker_checks import SOURCE, function


REVISION = "b" * 40
LEGACY_WAVE = "a" * 40
SHELL = os.environ.get("PNT_TEST_SHELL", "/bin/sh")


def shell_path(path):
    if os.name != "nt":
        return str(path)
    return subprocess.check_output(
        [SHELL, "-c", 'PATH=/usr/bin:$PATH; cygpath -u "$1"', "sh", str(path)], text=True
    ).strip()


class ColdWorkerChecks(unittest.TestCase):
    def run_worker(self, *, active=False, follower=False, package=False, bootstrap="prepared", failure="", inventory=False,
                   retire_wave=None, rejected=None):
        with tempfile.TemporaryDirectory(prefix="pnt-cold-worker-") as directory:
            root = Path(directory)
            fixture = shell_path(root)
            for relative in ("commands", "source", "source-tree/deploy", "app"):
                (root / relative).mkdir(parents=True)
            script = SOURCE.read_text(encoding="utf-8")
            for old, new in {
                "/opt/pnt": f"{fixture}/app",
                "/etc/systemd/system/pnt.service": f"{fixture}/unit",
                "/var/lib/pnt/operations": f"{fixture}/operations",
                "/run/pnt-maintenance.lock": f"{fixture}/maintenance.lock",
            }.items():
                script = script.replace(old, new)
            for name in ("require_access", "require_root"):
                script, count = re.subn(rf"(?m)^{name}\(\) \{{[^\n]*\}}$", f"{name}() {{ :; }}", script)
                self.assertEqual(count, 1)
            for name in ("install_dependencies", "prepare_kernel_devices", "configure_access", "save_source_dir"):
                script = function(script, name, "    :")
            for name in ("runtime_packages", "runtime_installed"):
                script = function(script, name, "    :")
            script = function(script, "debian_target", "    echo linux-x64-debian13")
            script = function(script, "launch_operation", '    action=$1; shift\n    /bin/sh "$SCRIPT_DIR/pnt.sh" _worker "$action" cold-test "$@"')
            script = function(script, "publish_source", """
    [ "$1" = "$REVISION" ] && [ -f "$SCRIPT_DIR/deploy/pnt.service" ] || return 1
    mkdir -p "$TEMP_DIR/build"
    cp -p "$FIXTURE/candidate" "$TEMP_DIR/build/pnt"
    echo publish >> "$TRACE" """)
            (root / "source/pnt.sh").write_text(script, encoding="utf-8", newline="\n")
            (root / "source-tree/deploy/pnt.service").write_text("new unit")
            (root / "unit").write_text("old unit")
            (root / "configuration").write_text("signed configuration")
            (root / "inventory").write_text("fixture inventory")
            (root / "active").write_text("active" if active else "inactive")

            def executable(relative, body):
                path = root / relative
                path.write_text("#!/bin/sh\nset -e\n" + body, encoding="utf-8", newline="\n")
                path.chmod(0o755)

            executable("commands/git", r"""
if [ "$1" = init ]; then
    while [ "$#" -gt 1 ]; do shift; done
    mkdir -p "$1"
    exit 0
fi
if [ "$1" = --no-replace-objects ]; then shift; fi
directory=$2
shift 2
while [ "$1" = -c ]; do shift 2; done
case "$1" in
    status) ;;
    rev-parse)
        if [ "$2" = --show-toplevel ]; then printf '%s\n' "$directory"; else echo "$REVISION"; fi ;;
    fetch)
        [ "$5" = "$FIXTURE/source" ] && [ "$6" = "$REVISION:refs/heads/pnt-cold" ]
        [ -d "$directory" ]
        echo local-cold-fetch >> "$TRACE" ;;
    archive)
        [ "${3#--output=}" != "$3" ] && [ "$4" = "$REVISION" ]
        case "$directory" in */cold-source.git) echo retained-archive >> "$TRACE" ;; esac
        tar -cf "${3#--output=}" -C "$FIXTURE/source-tree" . ;;
    *) echo "unexpected git $*" >> "$TRACE"; exit 45 ;;
esac
""")
            executable("commands/systemctl", """
echo "systemctl $*" >> "$TRACE"
case "$1:$3" in
    show:LoadState) echo loaded ;;
    show:ActiveState) cat "$FIXTURE/active" ;;
    show:MainPID) echo 0 ;;
    is-active:*) [ "$(cat "$FIXTURE/active")" = active ] ;;
    start:*) echo active > "$FIXTURE/active"; [ "$FAILURE" != start ] ;;
    stop:*) echo inactive > "$FIXTURE/active" ;;
    daemon-reload:*)
        if [ "$FAILURE" = reload ] && [ ! -e "$FIXTURE/failed" ]; then
            touch "$FIXTURE/failed"; exit 46
        fi ;;
    *) exit 47 ;;
esac
""")
            executable("commands/sleep", "exit 0\n")
            executable("commands/flock", "exit 0\n")
            if os.name == "nt":
                executable("commands/install", """
if [ "$1" = -d ]; then shift 3; mkdir -p "$@"; else shift 2; cp "$1" "$2"; fi
""")
                executable("commands/mkdir", """
if [ "$1" = -m ]; then shift 2; fi
exec /usr/bin/mkdir "$@"
""")
            executable("app/pnt", """
if [ "$1:$2" = _release-kit:verify-complete ]; then
    [ -f "$3" ] && [ "$4" = linux-x64-debian13 ] && [ "$5" = "$REVISION" ]
    echo verify-complete >> "$TRACE"
    exit 0
fi
echo "unexpected old $*" >> "$TRACE"; exit 48
""")
            executable("candidate", """
if [ "$1" = --version ]; then echo "1.1.0+$REVISION"; exit 0; fi
echo "candidate $*" >> "$TRACE"
if [ "$1:$2:$3" = node:coordinator:migrate ]; then
    [ "$4" = "$FIXTURE/inventory" ] || exit 96
    exit 63
fi
[ "$1" = _coordinator-bootstrap ] || exit 49
case "$2" in
    verify) [ "$3" = "$REVISION" ] && [ "$FAILURE" != verify ] ;;
    rollback) [ "$3" = "$REVISION" ] ;;
    import)
        [ "$3" = "$REVISION" ] && [ "$4" = "$FIXTURE/configuration" ] && [ -f "$4" ]
        [ "$FAILURE" != bootstrap ]
        echo "$BOOTSTRAP" ;;
    *)
        [ "$2" = "$REVISION" ]
        [ "$3" = --source ] && [ -d "$4" ] && [ "${4##*/}" = cold-source.git ]
        if [ -n "$RETIRE_WAVE" ]; then
            [ "$#" -eq 6 ] && [ "$5" = --retire-wave ] && [ "$6" = "$RETIRE_WAVE" ] || exit 95
        else
            [ "$#" -eq 4 ]
        fi
        [ "$FAILURE" != bootstrap ]
        echo "$BOOTSTRAP" ;;
esac
""")

            original = (root / "app/pnt").read_bytes()
            staged = (root / "candidate").read_bytes()
            arguments = ["--cold", REVISION]
            if follower:
                arguments.append(f"{fixture}/configuration")
            if package:
                (root / "revision").write_text(REVISION)
                (root / "operation-ui.sh").write_text("operation ui")
                kit = root / "package.tar.gz"
                with tarfile.open(kit, "w:gz") as archive:
                    for relative, member in (
                        ("candidate", "pnt"), ("revision", "revision"), ("source/pnt.sh", "pnt.sh"),
                        ("source-tree/deploy/pnt.service", "deploy/pnt.service"),
                        ("operation-ui.sh", "deploy/operation-ui.sh"),
                    ):
                        archive.add(root / relative, arcname=member)
                digest = "0" * 64 if failure == "digest" else hashlib.sha256(kit.read_bytes()).hexdigest()
                arguments.extend((f"{fixture}/package.tar.gz", digest))
            env = dict(os.environ, FIXTURE=fixture, TRACE=f"{fixture}/trace", PNT_INVOKER="root",
                       REVISION=REVISION, BOOTSTRAP=bootstrap, FAILURE=failure, RETIRE_WAVE=retire_wave or "")
            if inventory or retire_wave is not None:
                action = ["update", "--cold"]
                if retire_wave is not None:
                    action.extend(("--retire-wave", retire_wave))
                if inventory:
                    action.extend(("--cold-inventory", f"{fixture}/inventory"))
                if follower:
                    action.extend(("--coordinator-config", f"{fixture}/configuration"))
            else:
                action = ["_worker", "update", "cold-test", *arguments]
            result = subprocess.run(
                [SHELL, "-c", 'PATH="$FIXTURE/commands:/usr/bin:$PATH"; export PATH; exec /bin/sh "$@"',
                 "sh", f"{fixture}/source/pnt.sh", *action],
                env=env, timeout=30, capture_output=True, text=True,
            )
            log_path = root / "operations/cold-test.log"
            if rejected:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(rejected, result.stderr)
                self.assertFalse(log_path.exists())
                self.assertEqual((root / "app/pnt").read_bytes(), original)
                return
            self.assertTrue(log_path.exists(), result.stdout + result.stderr)
            log = log_path.read_text(encoding="utf-8")
            worker_code = int((root / "operations/cold-test.result").read_text())
            self.assertEqual(worker_code, 0 if inventory else result.returncode, log)
            events = (root / "trace").read_text().splitlines()
            self.assertFalse(any("unexpected" in event or "update announce" in event for event in events), events)
            installed = (root / "app/pnt").read_bytes()
            recovery = list((root / "app").glob(".cold-update.*"))
            if active or failure == "digest":
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("publish", events)
                self.assertNotIn("verify-complete", events)
                self.assertNotIn("systemctl start pnt.service", events)
                self.assertEqual(installed, original)
            elif failure == "reload":
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("systemctl start pnt.service", events)
                self.assertEqual(installed, original)
                self.assertEqual((root / "unit").read_text(), "old unit")
                self.assertEqual(f"candidate _coordinator-bootstrap rollback {REVISION}" in events, bootstrap == "prepared")
            elif failure:
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(installed, staged)
                self.assertEqual((root / "active").read_text().strip(), "inactive")
                self.assertNotIn(f"candidate _coordinator-bootstrap rollback {REVISION}", events)
                self.assertEqual(len(recovery), 1)
                self.assertEqual((recovery[0] / "pnt").read_bytes(), original)
                self.assertEqual((recovery[0] / "pnt.service").read_text(), "old unit")
                if failure == "bootstrap":
                    self.assertNotIn("systemctl start pnt.service", events)
                else:
                    self.assertIn("systemctl stop pnt.service", events)
            else:
                self.assertEqual(result.returncode, 63 if inventory else 0, log)
                self.assertEqual(installed, staged)
                self.assertEqual((root / "unit").read_text(), "new unit")
                startup = events.index("systemctl start pnt.service")
                prepare = f"import {REVISION} {fixture}/configuration" if follower else REVISION
                if follower:
                    prepare_event = f"candidate _coordinator-bootstrap {prepare}"
                else:
                    suffix = f"/cold-source.git --retire-wave {retire_wave}" if retire_wave else "/cold-source.git"
                    prepare_event, = [event for event in events if
                                      event.startswith(f"candidate _coordinator-bootstrap {prepare} --source ") and
                                      event.endswith(suffix)]
                    self.assertLess(events.index("local-cold-fetch"), events.index("retained-archive"))
                    self.assertLess(events.index("retained-archive"), events.index(prepare_event))
                if package:
                    self.assertNotIn("publish", events)
                    self.assertLess(events.index("verify-complete"), startup)
                self.assertLess(events.index(prepare_event), startup)
                verified = events.index(f"candidate _coordinator-bootstrap verify {REVISION}")
                self.assertLess(startup, verified)
                if inventory:
                    self.assertLess(verified, events.index(f"candidate node coordinator migrate {fixture}/inventory"))
                    self.assertFalse(any("rollback" in event for event in events))
            if not failure or failure == "reload":
                self.assertFalse(recovery)

    def test_stopped_node_required(self):
        self.run_worker(active=True)

    def test_coordinator_prepared_before_start_and_verified_after(self):
        self.run_worker()

    def test_inventory_submission_failure_preserves_activated_coordinator(self):
        self.run_worker(inventory=True)

    def test_passes_exact_legacy_sha_to_first_coordinator(self):
        for inventory in (False, True):
            with self.subTest(inventory=inventory):
                self.run_worker(retire_wave=LEGACY_WAVE, inventory=inventory)

    def test_rejects_invalid_legacy_sha_before_launch(self):
        for invalid in ("", LEGACY_WAVE[:7], LEGACY_WAVE[:-1] + "g", LEGACY_WAVE.upper()):
            with self.subTest(invalid=invalid):
                self.run_worker(retire_wave=invalid, rejected="full lowercase Git SHA")
        self.run_worker(retire_wave=REVISION, rejected="must differ from the cold update revision")

    def test_follower_cannot_retire_legacy_wave(self):
        self.run_worker(follower=True, retire_wave=LEGACY_WAVE, rejected="Only the first coordinator")

    def test_follower_imports_assignment_before_start(self):
        self.run_worker(follower=True, bootstrap="existing")

    def test_follower_uses_verified_package(self):
        self.run_worker(follower=True, package=True)

    def test_follower_rejects_package_with_wrong_digest(self):
        self.run_worker(follower=True, package=True, failure="digest")

    def test_prestart_error_rolls_back_new_assignment_and_preserves_existing_one(self):
        for bootstrap in ("prepared", "existing"):
            with self.subTest(bootstrap=bootstrap):
                self.run_worker(bootstrap=bootstrap, failure="reload")

    def test_uncertain_bootstrap_or_started_service_preserves_recovery(self):
        for failure in ("bootstrap", "start", "verify"):
            with self.subTest(failure=failure):
                self.run_worker(failure=failure)

    def test_coordinated_runtime_cannot_fall_back_to_online_install(self):
        source = SOURCE.read_text(encoding="utf-8")
        runtime = re.search(r"(?ms)^prepare_cached_runtime\(\) \{.*?^\}", source).group()
        script = """
set -eu
COLD=0
KIT_DIR=/this-pnt-test-kit-does-not-exist
runtime_packages() { :; }
runtime_installed() { return 1; }
install_dependencies() { echo online-fallback; }
die() { echo "$1"; exit 1; }
""" + runtime + "\nprepare_cached_runtime"
        for coordinated in ("0", "1"):
            with self.subTest(coordinated=coordinated):
                result = subprocess.run([SHELL, "-c", script], capture_output=True, text=True, timeout=10,
                                        env=dict(os.environ, PNT_COORDINATED_UPDATE=coordinated))
                if coordinated == "1":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("online-fallback", result.stdout)
                else:
                    self.assertEqual(result.returncode, 0)
                    self.assertIn("online-fallback", result.stdout)


if __name__ == "__main__":
    unittest.main()
