"""What the VM tests share: the Lima VM, the ssh -R tunnel to the Mac's loopback, the download server, polling."""

import functools
import http.server
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.conftest import delete_service
from tests.flow.build import DIST
from tests.flow.transcript import VM, Transcript

F7_SIDE_EFFECT_LOG = "/var/tmp/device-access-f7.log"  # the file the flow's F7 command appends to
DEVICE_ACCESS_PATHS = [
    "/usr/local/bin/device-access",
    "/etc/device-access",
    "/var/lib/device-access",
    "/etc/systemd/system/device-access-node.service",
    "/usr/local/bin/device-access-node",  # where the node of 16b7710 installed itself
    "/var/lib/device-access.prev",  # the update's snapshot, and the dirs it works in
    "/var/lib/device-access.swap",
    "/var/lib/device-access.upgrade",
    F7_SIDE_EFFECT_LOG,
]
LIMA_SSH_CONFIG = Path.home() / ".lima" / VM / "ssh.config"


def until(condition: Callable[[], bool], limit_s: float, every_s: float = 0.5) -> float | None:
    started = time.monotonic()
    while time.monotonic() - started < limit_s:
        if condition():
            return round(time.monotonic() - started, 2)
        time.sleep(every_s)
    return None


def start_device(t: Transcript) -> None:
    status = t.host("limactl", "list", "--format", "{{.Status}}", VM).stdout.strip()
    if status == "":
        pytest.fail(f"the VM {VM} does not exist; create it with the command in tests/flow/test_flow.py")
    if status != "Running":
        assert t.host("limactl", "start", "--tty=false", VM).returncode == 0, "limactl start failed"
    fresh = t.device(" && ".join(f"test ! -e {path}" for path in DEVICE_ACCESS_PATHS))
    assert fresh.returncode == 0, "the device is not fresh: a device-access path exists"


def purge_device(t: Transcript) -> None:
    t.device("test ! -e /usr/local/bin/device-access || sudo device-access uninstall --purge")
    t.device(f"sudo rm -f {F7_SIDE_EFFECT_LOG}")


def delete_keychain_service(t: Transcript, service: str) -> None:
    delete_service(service)
    t.note(f"Keychain service {service} deleted")


class DownloadServer:
    """A directory (dist/, or the update test's served files) over plain HTTP on the Mac's loopback: the stand-in for
    the release URL `add --download-url` names."""

    def __init__(self, directory: Path = DIST) -> None:
        handler = functools.partial(QuietFiles, directory=str(directory))
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.port}/{name}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class QuietFiles(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


class Tunnel:
    """`ssh -R` for each port: 127.0.0.1:<port> in the VM reaches 127.0.0.1:<port> on the Mac. A reboot ends it."""

    def __init__(self, t: Transcript, ports: list[int]) -> None:
        self.t, self.ports = t, ports
        self.process: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        forwards = [arg for port in self.ports for arg in ("-R", f"127.0.0.1:{port}:127.0.0.1:{port}")]
        options = ["-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes"]
        options += ["-o", "ServerAliveInterval=5"]
        command = ["ssh", "-F", str(LIMA_SSH_CONFIG), "-N", *options, *forwards, f"lima-{VM}"]
        self.t.note(f"tunnel: ssh -R for ports {self.ports}")
        self.process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        probe = " && ".join(f"timeout 2 bash -c '</dev/tcp/127.0.0.1/{port}'" for port in self.ports)
        assert until(lambda: self.t.device(probe, quiet=True).returncode == 0, 30.0, 1.0) is not None, "no tunnel"

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(10)
