"""Exercise the shell install flow with an SSH and cache fixture."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest


repo = Path(__file__).resolve().parents[3]
source = (repo / "pnt.sh").read_text(encoding="utf-8")
functions = "\n\n".join(re.search(r"(?ms)^" + name + r"\(\) \{.*?^\}", source).group() for name in (
    "canonical_ipv4", "remote_enrollment_target", "remote_install_target", "prepare_remote_package",
    "send_remote_package", "install_remote", "start_remote_install",
))
revision = "a" * 40
coordinator_pin = "D" * 64
successor_pin = "E" * 64
candidate_pin = "B" * 64
candidate_id = "0123456789abcdef"
signed_target = f"ready 192.0.2.11 {coordinator_pin}"

prelude = r"""
set -eu
SCRIPT_DIR=$TEST_REPO
TEMP_DIR=$TEST_WORK
BIN=$TEST_WORK/pnt-fixture
PROGRESS=$TEST_WORK/progress
die() { printf '%s\n' "$*" >&2; exit 1; }
begin_stage() { CURRENT_STAGE=$1; }
step() { begin_stage "$1"; shift; "$@"; }
require_root() { :; }
require_command() { :; }
install() { :; }
ssh() { :; }
build_remote_kit() { return 1; }
launch_operation() {
    [ "$1" = remote ] && [ "$2" = root@192.0.2.20 ] || return 84
    PACKAGE_SOURCE=${4:-}
    PACKAGE_FILE=${5:-}
    PACKAGE_DIGEST=$TEST_DIGEST
    [ "$PACKAGE_SOURCE" = "$TEST_MODE" ] || return 85
    install_remote "$2" "$3"
}
remote_ssh() {
    printf '%s\n' "$1" >> "$TEST_WORK/ssh-commands"
    case "$1" in
        'true') ;;
        'test -x '*) return 1 ;;
        '. /etc/os-release;'*) printf '%s\n' "$TEST_PLATFORM" ;;
        'umask 077; mktemp '*) printf '/var/tmp/pnt-package.ABCDe123\n' ;;
        'umask 077; cat > '*) cat > "$TEST_WORK/upload" ;;
        *'sha256sum --check --status'*)
            printf '%s' "$1" > "$TEST_WORK/remote-command"
            ;;
        'pnt _node-provision identity') echo target-node ;;
        'pnt _node-provision import') cat > "$TEST_WORK/received-credentials" ;;
        'pnt node join '*)
            printf '%s' "$1" > "$TEST_WORK/signed-command"
            printf 'Candidate ID %s. Fingerprint %s.\n' "$TEST_CANDIDATE_ID" "$TEST_CANDIDATE_PIN"
            ;;
        'pnt node status --require-cluster >/dev/null') [ -s "$TEST_WORK/received-credentials" ] ;;
        *) echo "Unexpected SSH command: $1" >&2; return 80 ;;
    esac
}
"""

bin_stub = r"""#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$TEST_WORK/commands"
case "$1 ${2:-} ${3:-}" in
    'cache release-get announced') exit 2 ;;
    'cache release-get '*) exit 2 ;;
    '--version  ') printf '1.0.0+%s\n' "$TEST_REVISION" ;;
    'node status --require-cluster') exit 0 ;;
    'cache release-resolve '*)
        [ "$3" = "$TEST_REVISION" ] || exit 81
        [ "$4" = linux-arm64-debian13 ] || exit 81
        [ "$TEST_DOWNLOAD_FAIL" = 0 ] || exit 1
        cp "$TEST_FILE" "$5"
        ;;
    'cache publish pnt-install-'*) ;;
    'cache fetch pnt-install-'*) cp "$TEST_FILE" "$4" ;;
    '_release-kit verify '*|'_release-kit verify-complete '*)
        [ "$4" = linux-arm64-debian13 ] && cmp "$3" "$TEST_FILE"
        ;;
    '_node-provision enrollment ')
        enrollment=$TEST_ENROLLMENT
        if [ -f "$TEST_WORK/remote-command" ]; then enrollment=$TEST_REFRESH_ENROLLMENT; fi
        if [ "$enrollment" = audit ]; then echo 'Enrollment unavailable during Audit' >&2; exit 1; fi
        printf '%s\n' "$enrollment"
        ;;
    '_node-provision export '*)
        [ "$(cat)" = target-node ] || exit 82
        echo transferred-via-stdin
        ;;
    *) exit 83 ;;
esac
"""


class RemoteInstall(unittest.TestCase):
    def run_install(self, mode="", platform="debian:13:aarch64", download_fails=False, enrollment="legacy",
                    refresh=None, join=None, error=None, after_upload=False, host="root@192.0.2.20"):
        with tempfile.TemporaryDirectory(prefix="pnt-remote-fixture-") as temp:
            root = Path(temp)
            kit = root / "local kit.tar.gz"
            with tarfile.open(kit, "w:gz") as archive:
                archive.add(repo / "pnt.sh", arcname="pnt.sh")
                archive.add(repo / "scripts/deploy/operation-ui.sh", arcname="deploy/operation-ui.sh")
            digest = hashlib.sha256(kit.read_bytes()).hexdigest()
            runner = root / "run.sh"
            arguments = ' "$TEST_MODE" "$TEST_PACKAGE"' if mode else ""
            runner.write_bytes((prelude + functions + '\nstart_remote_install "$TEST_HOST"' + arguments + "\n").encode())
            binary = root / "pnt-fixture"
            binary.write_bytes(bin_stub.encode())
            binary.chmod(0o755)
            env = dict(os.environ, TEST_REPO=repo.as_posix(), TEST_WORK=root.as_posix(), TEST_MODE=mode, TEST_HOST=host,
                       TEST_PLATFORM=platform, TEST_FILE=kit.as_posix(), TEST_DOWNLOAD_FAIL=str(int(download_fails)),
                       TEST_REVISION=revision, TEST_ENROLLMENT=enrollment, TEST_REFRESH_ENROLLMENT=refresh or enrollment,
                       TEST_CANDIDATE_ID=candidate_id, TEST_CANDIDATE_PIN=candidate_pin,
                       TEST_DIGEST=digest, TEST_PACKAGE="pnt-install-" + digest if mode == "--cached-package" else kit.as_posix())
            result = subprocess.run([env.get("PNT_TEST_SH", "sh"), runner.as_posix()],
                                    env=env, capture_output=True, timeout=30)
            if error is not None:
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(error, result.stderr.decode())
                self.assertEqual((root / "upload").exists(), after_upload)
                self.assertFalse((root / "received-credentials").exists())
                self.assertFalse((root / "signed-command").exists())
                return
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            commands = (root / "commands").read_text()
            self.assertEqual("cache release-resolve" in commands, mode == "")
            self.assertEqual("cache fetch" in commands, mode != "")
            self.assertEqual((root / "upload").read_bytes(), kit.read_bytes())
            ssh_commands = (root / "ssh-commands").read_text(encoding="utf-8")
            if join:
                self.assertEqual((root / "signed-command").read_text(), f"pnt node join {join}")
                self.assertFalse((root / "received-credentials").exists())
                self.assertNotIn("_node-provision export", commands)
                self.assertNotIn("_node-provision identity", ssh_commands)
                self.assertNotIn("_node-provision import", ssh_commands)
                self.assertIn(candidate_id, result.stdout.decode())
                self.assertIn(candidate_pin, result.stdout.decode())
                self.assertIn("pnt node accept <ID> --fingerprint <SHA-256>", result.stdout.decode())
            else:
                self.assertEqual((root / "received-credentials").read_text().strip(), "transferred-via-stdin")
                self.assertFalse((root / "signed-command").exists())
            with tarfile.open(kit) as bootstrap:
                self.assertEqual(set(bootstrap.getnames()), {"pnt.sh", "deploy/operation-ui.sh"})
            command = (root / "remote-command").read_text()
            self.assertIn(digest, command)
            self.assertIn('--package', command)
            self.assertNotIn('github.com', command)
            self.assertNotIn('git clone', command)

    def test_automatic_package_on_the_executor(self):
        self.run_install()

    def test_manual_package_from_the_executor(self):
        self.run_install("--package")

    def test_manual_package_from_another_pnt_member(self):
        self.run_install("--cached-package")

    def test_no_package_aborts_before_transfer(self):
        self.run_install(download_fails=True, error="Не удалось получить комплект")

    def test_unsupported_target_aborts_before_transfer(self):
        self.run_install(platform="ubuntu:24.04:x86_64", error="Неподдерживаемая платформа")

    def test_ready_uses_pinned_enrollment(self):
        self.run_install(enrollment=signed_target, join=f"192.0.2.11 --fingerprint {coordinator_pin}")

    def test_ready_refreshes_authority_after_install(self):
        self.run_install(enrollment=signed_target, refresh=f"ready 192.0.2.12 {successor_pin}",
                         join=f"192.0.2.12 --fingerprint {successor_pin}")

    def test_audit_aborts_before_transfer(self):
        self.run_install(enrollment="audit", error="Enrollment unavailable during Audit")

    def test_rejects_downgrade_during_install(self):
        self.run_install(enrollment=signed_target, refresh="legacy", after_upload=True,
                         error="Подписанная конфигурация координатора PNT стала недоступна")

    def test_rejects_untrusted_shell_input_before_transfer(self):
        for target, error in ((f"ready 192.0.02.11 {coordinator_pin}", "некорректный IPv4"),
                              (f"ready 192.0.256.11 {coordinator_pin}", "некорректный IPv4"),
                              (f"{signed_target}\nwhoami", "некорректный SHA-256"),
                              (f"ready 192.0.2.11 {coordinator_pin[:-1]}", "неполный SHA-256")):
            with self.subTest(target=target):
                self.run_install(enrollment=target, error=error)
        self.run_install(host="root@192.0.02.20", error="Invalid IPv4 address")


if __name__ == "__main__":
    unittest.main()
