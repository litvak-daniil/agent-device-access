"""The release build, as docs/release.md describes it: one static binary per platform, reproducible (-trimpath,
-buildvcs=false, CGO_ENABLED=0, GOTOOLCHAIN=go1.27.4: go.mod's toolchain line is only a minimum), with its sha256."""

import hashlib
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DIST = REPO / "dist"
VERSION_FLAG = "github.com/litvak-daniil/agent-device-access/node.Version"


def build(goos: str, goarch: str, version: str) -> Path:
    binary = DIST / f"device-access-{goos}-{goarch}"
    command = ["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", f"-s -w -X {VERSION_FLAG}={version}"]
    command += ["-o", str(binary), "./cmd/device-access"]
    env = {**os.environ, "GOTOOLCHAIN": "go1.27.4", "CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch}
    built = subprocess.run(command, cwd=REPO, env=env, check=False, capture_output=True, text=True)
    if built.returncode != 0:
        raise RuntimeError(f"go build for {goos}/{goarch} exited {built.returncode}:\n{built.stderr}")
    return binary


def build_broken_candidate(goos: str, goarch: str, real_build: str) -> Path:
    """tests/smoke/broken_candidate, told the path of the real build on the machine it runs on, as device-smoke.yml
    builds it."""
    binary = DIST / f"broken-candidate-{goos}-{goarch}"
    command = ["go", "build", "-ldflags", f"-X main.realBuild={real_build}", "-o", str(binary)]
    command += ["./tests/smoke/broken_candidate"]
    env = {**os.environ, "GOTOOLCHAIN": "go1.27.4", "CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch}
    built = subprocess.run(command, cwd=REPO, env=env, check=False, capture_output=True, text=True)
    if built.returncode != 0:
        raise RuntimeError(f"go build of the broken candidate exited {built.returncode}:\n{built.stderr}")
    return binary


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_platform() -> tuple[str, str]:
    machine = os.uname().machine
    return os.uname().sysname.lower(), {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
