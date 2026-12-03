"""The Lima VM `device-access-test` as a Linux device: its shell, the download server on this machine's loopback, and
the `ssh -R` tunnel that lets the VM reach that loopback."""

import functools
import http.server
import json
import subprocess
import threading
import urllib.parse
from pathlib import Path

from tests.flow.actors import clean_environment, until
from tests.flow.transcript import Transcript

VM = "device-access-test"
LIMA_SSH_CONFIG = Path.home() / ".lima" / VM / "ssh.config"
VM_START_S = 300.0
TUNNEL_UP_S = 30.0
# Lima forwards each port a guest process listens on to this machine's loopback: the tunnel's 127.0.0.1:<hub port> in
# the VM would be forwarded back here, in front of the hub, and every request would loop. This rule forwards nothing.
FORWARD_NOTHING = {"guestIP": "0.0.0.0", "guestIPMustBeZero": False, "guestPortRange": [1, 65535], "ignore": True}
FORWARD_NOTHING_SET = (
    '.portForwards = [{"guestIP": "0.0.0.0", "guestIPMustBeZero": false, "guestPortRange": [1, 65535], '
    '"proto": "any", "ignore": true}]'
)
# What join without --no-service and the node write on Linux (node/paths_linux.go).
INSTALLED_PATHS = [
    "/usr/local/bin/device-access",
    "/var/lib/device-access",
    "/etc/systemd/system/device-access-node.service",
]


class LinuxVM:
    def __init__(self, transcript: Transcript) -> None:
        self.transcript = transcript

    def shell(self, script: str, timeout_s: float = 120.0) -> subprocess.CompletedProcess[str]:
        command = ["limactl", "shell", "--workdir", "/", VM, "sh", "-c", script]
        return self.transcript.run([f"[vm {VM}]", script], command, env=clean_environment(), timeout_s=timeout_s)

    def start(self) -> None:
        listed = subprocess.run(["limactl", "list", "--json", VM], capture_output=True, text=True, check=False)
        if listed.stdout.strip() == "":
            raise RuntimeError(f"the Lima VM {VM} does not exist; test_vm.py says how to create it")
        instance = json.loads(listed.stdout)
        forwards = instance["config"].get("portForwards") or []
        if not any(rule.items() >= FORWARD_NOTHING.items() for rule in forwards):
            raise RuntimeError(
                f"the Lima VM {VM} forwards its ports to this machine, which loops the tunnel to the hub; "
                f"run: limactl stop {VM}; limactl edit {VM} --tty=false --set '{FORWARD_NOTHING_SET}'"
            )
        if instance["status"] != "Running":
            started = self.transcript.run(
                ["limactl", "start", VM],
                ["limactl", "start", "--tty=false", VM],
                env=clean_environment(),
                timeout_s=VM_START_S,
            )
            assert started.returncode == 0, started.stderr

    def stop(self) -> None:
        stopped = self.transcript.run(
            ["limactl", "stop", VM], ["limactl", "stop", VM], env=clean_environment(), timeout_s=VM_START_S
        )
        assert stopped.returncode == 0, stopped.stderr

    def installed_paths(self) -> list[str]:
        found = self.shell(" ; ".join(f"test -e {path} && echo {path}" for path in INSTALLED_PATHS) + " ; true")
        return found.stdout.split()


class DownloadServer:
    """Serves a directory over HTTP on this machine's loopback, the stand-in for the release's download URL."""

    def __init__(self, directory: Path) -> None:
        handler = functools.partial(QuietFiles, directory=str(directory))
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port: int = self.server.server_port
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
    """`ssh -R` for each port: 127.0.0.1:<port> in the VM reaches 127.0.0.1:<port> here. A reboot of the VM ends it."""

    def __init__(self, vm: LinuxVM, ports: list[int]) -> None:
        forwards = [arg for port in ports for arg in ("-R", f"127.0.0.1:{port}:127.0.0.1:{port}")]
        options = ["-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes"]
        options += ["-o", "ServerAliveInterval=5"]
        command = ["ssh", "-F", str(LIMA_SSH_CONFIG), "-N", *options, *forwards, f"lima-{VM}"]
        vm.transcript.note(f"tunnel into the VM for the ports {ports}: {' '.join(command)}")
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        probe = " && ".join(f"timeout 2 bash -c '</dev/tcp/127.0.0.1/{port}'" for port in ports)
        until(lambda: vm.shell(probe, timeout_s=10).returncode == 0, f"the VM reaches the ports {ports}", TUNNEL_UP_S)

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(10)


def loopback_port(hub_url: str) -> int | None:
    """The port of a local stack's hub URL (http://127.0.0.1:<port>), which the VM reaches only through the tunnel."""
    parsed = urllib.parse.urlsplit(hub_url)
    if parsed.hostname in {"127.0.0.1", "localhost"}:
        return parsed.port
    return None
