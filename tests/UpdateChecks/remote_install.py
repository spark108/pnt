"""Exercise the shell install flow with an SSH and cache fixture."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest


repo = Path(__file__).resolve().parents[2]
source = (repo / "pnt.sh").read_text(encoding="utf-8")
functions = "\n\n".join(re.search(r"(?ms)^" + name + r"\(\) \{.*?^\}", source).group() for name in (
    "remote_install_target", "prepare_remote_package", "send_remote_package", "install_remote", "start_remote_install",
))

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
launch_operation() {
    [ "$1" = remote ] && [ "$2" = root@192.0.2.20 ] || return 84
    PACKAGE_SOURCE=${4:-}
    PACKAGE_FILE=${5:-}
    PACKAGE_DIGEST=$TEST_DIGEST
    [ "$PACKAGE_SOURCE" = "$TEST_MODE" ] || return 85
    install_remote "$2" "$3"
}
remote_ssh() {
    case "$1" in
        'true') ;;
        'test -x '*) return 1 ;;
        '. /etc/os-release;'*) printf '%s\n' "$TEST_PLATFORM" ;;
        'umask 077; mktemp '*) printf '/tmp/pnt-package.ABCDe123\n' ;;
        'umask 077; cat > '*) cat > "$TEST_WORK/upload" ;;
        *'sha256sum --check --status'*)
            printf '%s' "$1" > "$TEST_WORK/remote-command"
            cat > "$TEST_WORK/received-bootstrap.tar.gz"
            ;;
        'pnt _node-provision identity') echo target-node ;;
        'pnt _node-provision import') cat > "$TEST_WORK/received-credentials" ;;
        'pnt node status --require-cluster >/dev/null') [ -s "$TEST_WORK/received-credentials" ] ;;
        *) echo "Unexpected SSH command: $1" >&2; return 80 ;;
    esac
}
"""

bin_stub = r"""#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$TEST_WORK/commands"
case "$1 $2 ${3:-}" in
    'cache release-get announced') exit 2 ;;
    'node status --require-cluster') exit 0 ;;
    'cache release-resolve installed')
        [ "$4" = linux-arm64-debian13 ] || exit 81
        [ "$TEST_DOWNLOAD_FAIL" = 0 ] || exit 1
        cp "$TEST_FILE" "$5"
        ;;
    'cache fetch pnt-install-'*) cp "$TEST_FILE" "$4" ;;
    '_release-kit verify '*)
        [ "$4" = linux-arm64-debian13 ] && cmp "$3" "$TEST_FILE"
        ;;
    '_node-provision export '*)
        [ "$(cat)" = target-node ] || exit 82
        echo transferred-via-stdin
        ;;
    *) exit 83 ;;
esac
"""


class RemoteInstall(unittest.TestCase):
    def run_install(self, mode="", platform="debian:13:aarch64", fails=False):
        with tempfile.TemporaryDirectory(prefix="pnt-remote-fixture-") as temp:
            root = Path(temp)
            kit = root / "local kit.tar.gz"
            kit.write_bytes(b"verified fixture kit")
            digest = hashlib.sha256(kit.read_bytes()).hexdigest()
            runner = root / "run.sh"
            arguments = ' "$TEST_MODE" "$TEST_PACKAGE"' if mode else ""
            runner.write_bytes((prelude + functions + "\nstart_remote_install root@192.0.2.20" + arguments + "\n").encode())
            binary = root / "pnt-fixture"
            binary.write_bytes(bin_stub.encode())
            binary.chmod(0o755)
            env = dict(os.environ, TEST_REPO=repo.as_posix(), TEST_WORK=root.as_posix(), TEST_MODE=mode,
                       TEST_PLATFORM=platform, TEST_FILE=kit.as_posix(), TEST_DOWNLOAD_FAIL=str(int(fails)),
                       TEST_DIGEST=digest, TEST_PACKAGE="pnt-install-" + digest if mode == "--cached-package" else kit.as_posix())
            result = subprocess.run([env.get("PNT_TEST_SH", "sh"), runner.as_posix()],
                                    env=env, capture_output=True, timeout=30)
            if fails or platform != "debian:13:aarch64":
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse((root / "upload").exists())
                self.assertFalse((root / "received-credentials").exists())
                return
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            commands = (root / "commands").read_text()
            self.assertEqual("cache release-resolve" in commands, mode == "")
            self.assertEqual("cache fetch" in commands, mode == "--cached-package")
            self.assertEqual((root / "upload").read_bytes(), kit.read_bytes())
            self.assertEqual((root / "received-credentials").read_text().strip(), "transferred-via-stdin")
            with tarfile.open(root / "received-bootstrap.tar.gz") as bootstrap:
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
        self.run_install(fails=True)

    def test_unsupported_target_aborts_before_transfer(self):
        self.run_install(platform="ubuntu:24.04:x86_64")


if __name__ == "__main__":
    unittest.main()
