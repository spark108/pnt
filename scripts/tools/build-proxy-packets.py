"""Rebuild the packet handlers embedded in the PNT executable."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[2] / "proxy-packets"
TARGETS = {
    "linux-x64": ("linux", "amd64"),
    "linux-arm64": ("linux", "arm64"),
    "linux-x86": ("linux", "386"),
    "win-x64": ("windows", "amd64"),
    "win-arm64": ("windows", "arm64"),
    "win-x86": ("windows", "386"),
}


def build(go, rid, platform, arch, scratch):
    target = scratch / rid
    env = dict(os.environ, GOOS=platform, GOARCH=arch, CGO_ENABLED="0", GOTOOLCHAIN="local")
    subprocess.run(
        [go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", target, "."],
        cwd=ROOT, env=env, check=True,
    )
    with target.open("rb") as source, target.with_suffix(".gz").open("wb") as package:
        with gzip.GzipFile(filename="", fileobj=package, mode="wb", mtime=0) as compressed:
            shutil.copyfileobj(source, compressed)
    shutil.copyfile(target.with_suffix(".gz"), ROOT / f"{rid}.gz")
    print(f"Built {rid}", flush=True)


def write_notices(go):
    modules = subprocess.check_output(
        [go, "list", "-deps", "-mod=readonly", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}|{{.Dir}}{{end}}{{end}}", "."],
        cwd=ROOT, text=True,
    )
    goroot = subprocess.check_output([go, "env", "GOROOT"], cwd=ROOT, text=True).strip()
    entries = {"Go standard library": Path(goroot)}
    for line in modules.splitlines():
        if line:
            module, directory = line.split("|", maxsplit=1)
            entries[module] = Path(directory)
    notices = []
    for module, directory in sorted(entries.items()):
        notices.append(module)
        for path in sorted(directory.iterdir()):
            if path.is_file() and path.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
                notices.append(path.read_text(encoding="utf-8").rstrip())
    (ROOT / "licenses.txt").write_text("\n\n".join(notices) + "\n", encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="pnt-packets-") as directory, ThreadPoolExecutor(max_workers=3) as workers:
        builds = [workers.submit(build, args.go, rid, platform, arch, Path(directory))
                  for rid, (platform, arch) in TARGETS.items()]
        for result in builds:
            result.result()
    write_notices(args.go)


if __name__ == "__main__":
    main()
