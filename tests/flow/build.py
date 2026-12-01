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
    subprocess.run(command, cwd=REPO, env=env, check=True, capture_output=True)
    return binary


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_platform() -> tuple[str, str]:
    machine = os.uname().machine
    return os.uname().sysname.lower(), {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
