"""A Linux device as a person adds one: the owner's `add` prints the one line, the line runs in the Lima VM
`device-access-test` and installs the node as a systemd service, which takes orders, comes back after a kill and
uninstalls clean.

The VM, created once:
    limactl create --name=device-access-test --cpus=2 --memory=2 --disk=10 --mount-none --containerd=none \\
      --tty=false --set '.portForwards = [{"guestIP": "0.0.0.0", "guestIPMustBeZero": false, \\
      "guestPortRange": [1, 65535], "proto": "any", "ignore": true}]' template:ubuntu-26.04
The VM forwards none of its ports (vm.py, FORWARD_NOTHING). The test starts it and stops it again. It serves the binary
from this machine's loopback and reaches it from the VM through `ssh -R`; a hub on this machine's loopback (the local
stack) goes through the same tunnel, a hosted hub (https://<ref>.supabase.co) the VM reaches itself. The hub and the
owner come from the same variables as the other flow tests (conftest.py).
"""

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.flow.actors import invite_of, until
from tests.flow.build import build, sha256_of
from tests.flow.conftest import TEST_VERSION
from tests.flow.contract import EXEC_FAILED
from tests.flow.hub_flow import HubFlow
from tests.flow.vm import DownloadServer, LinuxVM, Tunnel, loopback_port

pytestmark = pytest.mark.vm

JOIN_S = 120.0
RUNNING_FILE = "/var/lib/device-access/running.json"
SERVICE = "device-access-node"


@pytest.fixture
def vm(flow: HubFlow) -> Iterator[LinuxVM]:
    vm = LinuxVM(flow.transcript)
    vm.start()
    left = vm.installed_paths()
    assert left == [], f"an install is left in the VM ({left}): run sudo device-access uninstall --purge there"
    try:
        yield vm
    finally:
        vm.shell("test ! -e /usr/local/bin/device-access || sudo device-access uninstall --purge")
        vm.stop()


def test_a_linux_device_joins_with_the_line_add_prints_and_runs_as_a_service(
    flow: HubFlow, vm: LinuxVM, tmp_path: Path
) -> None:
    binary = build("linux", "arm64", TEST_VERSION, tmp_path)
    download = DownloadServer(tmp_path)
    hub_port = loopback_port(flow.settings.url)
    tunnel = Tunnel(vm, [download.port] + ([hub_port] if hub_port is not None else []))
    name = flow.name("vm")
    removed = False
    try:
        added = flow.owner.run("add", name, "--kinds", "info,exec", "--download-url", download.url(binary.name),
                               "--sha256", sha256_of(binary))  # fmt: skip
        assert added.returncode == 0, added.stderr
        line = added.stdout.strip()
        flow.transcript.hide(invite_of(line))

        joined = vm.shell(line, timeout_s=JOIN_S)
        check = vm.shell("sudo device-access check")
        info = flow.owner.run("info", name)
        root = flow.owner.run("exec", name, "--", f"id -u; systemctl is-active {SERVICE}")

        assert joined.returncode == 0, joined.stderr
        assert f"joined {flow.settings.url} as {name} " in joined.stdout
        assert f"service {SERVICE}.service enabled and running; its channel to the hub is up" in joined.stdout
        assert check.returncode == 0, check.stdout
        assert [row.split(" ")[0] for row in check.stdout.splitlines()] == ["PASS"] * 4
        assert info.returncode == 0, info.stderr
        assert '"os":"linux","arch":"aarch64"' in info.stdout
        assert f'"node_version":"{TEST_VERSION}"' in info.stdout
        assert (root.returncode, root.stdout) == (0, "0\nactive\n")

        running = flow.owner.start("exec", name, "--", "sleep 20")
        until(lambda: vm.shell(f"sudo test -f {RUNNING_FILE}").returncode == 0, "the node writes running.json", 30)
        killed = vm.shell(f"sudo systemctl kill --signal=KILL {SERVICE}")
        interrupted = running.finish()
        back = flow.owner.run("exec", name, "--", "echo back")

        assert killed.returncode == 0, killed.stderr
        assert (interrupted.returncode, interrupted.stdout) == (EXEC_FAILED, "")
        assert f"{name} interrupted the order: node restarted while running" in interrupted.stderr
        assert (back.returncode, back.stdout) == (0, "back\n")

        gone = flow.owner.run("remove", name)
        removed = gone.returncode == 0
        uninstalled = vm.shell("sudo device-access uninstall --purge")

        assert removed, gone.stderr
        assert uninstalled.returncode == 0, uninstalled.stderr
        assert vm.installed_paths() == []
    finally:
        if not removed:
            flow.owner.run("remove", name)
        tunnel.close()
        download.close()
