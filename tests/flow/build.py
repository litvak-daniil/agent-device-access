"""The binary under test, built as .github/workflows/release.yml builds it: static, with its version set."""

import hashlib
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VERSION_FLAG = "github.com/litvak-daniil/agent-device-access/node.Version"
TOOLCHAIN = "go1.27.4"  # the release toolchain, docs/release.md


def build(goos: str, goarch: str, version: str, directory: Path) -> Path:
    binary = directory / f"device-access-{goos}-{goarch}"
    command = ["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", f"-s -w -X {VERSION_FLAG}={version}"]
    command += ["-o", str(binary), "./cmd/device-access"]
    env = {**os.environ, "GOTOOLCHAIN": TOOLCHAIN, "CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch}
    built = subprocess.run(command, cwd=REPO, env=env, check=False, capture_output=True, text=True)
    if built.returncode != 0:
        raise RuntimeError(f"go build for {goos}/{goarch} exited {built.returncode}:\n{built.stderr}")
    return binary


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_platform() -> tuple[str, str]:
    machine = os.uname().machine
    return os.uname().sysname.lower(), {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
