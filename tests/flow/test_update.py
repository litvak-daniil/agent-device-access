"""The rehearsal of `device-access update` and `rollback` on the Lima VM `device-access-test`, before they reach a real
device that runs the node of commit 16b7710 in its old layout with nobody on site.

Two devices to update from, a test and a transcript each:
  old-layout  the layout of 16b7710 (`--old-node`: that node built for linux/arm64). This tree's `add` and its one line
              install and enroll the device; then the install is turned into the layout of the real device: the unit
              stopped and disabled, /usr/local/bin/device-access and the unit file removed, the old node at
              /usr/local/bin/device-access-node (root's, 0755), its unit written verbatim (OLD_UNIT), daemon-reload,
              enable --now. node.env and the state dir stay as join wrote them, but for published.txt, which a node of
              16b7710 never writes (CONTRACT.md, "State on disk" 6) and the real device has not. node.env needs no
              change: the node of 16b7710 reads the same nine variables this tree's join writes.
  release     the node of release v0.7.0, installed by `add --download-url <its release asset> --sha256 <its sha256>`
              and the one line add prints.
In both, the owner revokes a pass of a second user before U1, so that the node keeps an owner record
(owner-record.txt), as the real device does.

The candidate is this tree built for linux/arm64 with node.Version=v0.0.0-candidate, served with its sha256 from the
Mac over plain HTTP through the ssh -R tunnel (tests/flow/vm.py). The board and the channel are the local fakes. The
owner's store is files in a config dir of the run's own (DEVICE_ACCESS_STORE=file, XDG_CONFIG_HOME); the rehearsal
user's bundle is kept there as the default user (`use -`), so the owner's commands and the user's run in one
environment.

The commands under test (the update feature): `update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX]
[--wait 5m]` and `rollback <device> [--wait 5m]` exit 0 when done, 1 when rolled back or timed out; the device keeps
its snapshot in <state dir>.prev.

Declared before the first run (2026-12-01):
  U1  the device to update from: `info` through this tree's CLI reports its node_version (16b7710 or v0.7.0) and arch
      aarch64; `exec` of `uname -a` prints the VM's line; `exec` of `ls -A` of the state dir lists what it lists on the
      real device (and published.txt for v0.7.0); binary, unit, node.env and both directories are as that node
      installs them.
  U2  `update vm --download-url <candidate> --sha256 <its sha256>` exits 0; `info` reports v0.0.0-candidate; `exec`
      works; the layout is this tree's (the candidate at /usr/local/bin/device-access, no device-access-node, this
      tree's unit); the snapshot exists.
  U3  `rollback vm` exits 0; `info` reports the version of U1; `exec` works; binary, unit and node.env are, byte for
      byte and in mode and owner, what they were before U2; the state dir holds every entry it held before U2.
  U4  `update` again, as U2.
  U5  a broken candidate (broken_candidate: its `upgrade` is the real candidate's, told to install the script itself,
      whose `run` exits 1): `update` exits 1 and says "rolled back"; `info` reports v0.0.0-candidate; `exec` works;
      the layout is that of U4.
  U6  `sudo device-access uninstall --purge` exits 0 and leaves no device-access path, no snapshot, no unit.
Each step needs the one before: a failed step stops the run. Whatever stopped it, the device is purged at the end.

Run (from the repository root; the node of 16b7710 as CONTRIBUTING.md, "Tests", says):
  uv run pytest -m update tests/flow/test_update.py --flow-run 1 --old-node <the node of 16b7710 for linux/arm64>
Transcripts: tests/flow/transcripts/<UTC date>/update-old-layout-run<N>.* and update-release-run<N>.*
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from tests.fakes.gateway import FakeGateway
from tests.fakes.nostr_relay import FakeRelay
from tests.flow.build import build, host_platform, sha256_of
from tests.flow.test_flow import Fakes
from tests.flow.transcript import VM, Transcript
from tests.flow.vm import DownloadServer, Tunnel, start_device, until

DEVICE = "vm"
USER = "rehearsal"
CANDIDATE_VERSION = "v0.0.0-candidate"
OLD_VERSION = "16b7710"
RELEASE_VERSION = "v0.7.0"
RELEASE_URL = f"https://github.com/litvak-daniil/agent-device-access/releases/download/{RELEASE_VERSION}/device-access-linux-arm64"
RELEASE_SHA256 = "c493b20a361b6aba17259a9957ef84d87fa0bc7a7c1887256f728cbe6ba35aad"  # its .sha256 asset

BINARY = "/usr/local/bin/device-access"
OLD_BINARY = "/usr/local/bin/device-access-node"
CONFIG_DIR = "/etc/device-access"
ENV_FILE = f"{CONFIG_DIR}/node.env"
STATE_DIR = "/var/lib/device-access"
SNAPSHOT = f"{STATE_DIR}.prev"
UNIT_FILE = "/etc/systemd/system/device-access-node.service"
REAL_CANDIDATE = "/var/tmp/device-access-real-candidate"  # what the broken candidate runs for all but `run`
# Every path an install, an update or a rollback may leave, with the .tmp files and the unit's enable links.
INSTALL_GLOBS = [
    "/usr/local/bin/device-access*",
    "/etc/device-access*",
    "/var/lib/device-access*",
    "/etc/systemd/system/device-access*",
    "/etc/systemd/system/*/device-access*",
]

# The unit of 16b7710, as the real device holds it.
OLD_UNIT = """[Unit]
Description=agent-device-access node: the agent's hand on this device
StartLimitIntervalSec=0

[Service]
EnvironmentFile=/etc/device-access/node.env
ExecStart=/usr/local/bin/device-access-node run
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
"""
# The unit of node/service_linux.go: the same but for the binary.
CURRENT_UNIT = OLD_UNIT.replace(f"ExecStart={OLD_BINARY} run", f"ExecStart={BINARY} run")
# `ls -A` of the state dir through `exec` on the real device; running.json is the order that lists it.
OLD_STATE_LISTING = ["answers.jsonl", "journal.jsonl", "node-key.txt", "owner-record.txt", "running.json"]

ADD_WAIT, ADD_EXIT_S = "5m", 360
UPDATE_WAIT, UPDATE_EXIT_S = "5m", 420
VERSION_LIMIT_S = 120.0
OWNER_RECORD_LIMIT_S = 90.0


@dataclass(frozen=True)
class Download:
    """A file the VM fetches from the Mac."""

    url: str
    sha256: str


@dataclass(frozen=True)
class FromNode:
    """The node a rehearsal updates from, as it is installed."""

    name: str  # in the transcript's name, without a dot (Transcript.write sets the suffix)
    version: str  # what info reports as node_version
    binary: str
    binary_sha256: str
    unit: str
    state_listing: list[str]  # `ls -A` of the state dir through exec


@dataclass(frozen=True)
class ServedFiles:
    """A directory of the run's own on the download server, at the Mac's loopback for the VM."""

    directory: Path
    server: DownloadServer

    def add(self, source: Path, name: str) -> Download:
        shutil.copyfile(source, self.directory / name)
        return Download(self.server.url(name), sha256_of(source))


@dataclass
class Rehearsal:
    t: Transcript
    start: FromNode
    served: ServedFiles
    candidate: Download
    vm_uname: str = ""
    files_before_update: dict[str, str] = field(default_factory=dict)
    state_before_update: set[str] = field(default_factory=set)


@pytest.mark.update
def test_update_from_old_layout(request: pytest.FixtureRequest) -> None:
    option = request.config.getoption("--old-node")
    if option is None:
        pytest.fail(
            "give the node of commit 16b7710 built for linux/arm64: --old-node <binary> (CONTRIBUTING.md, Tests)"
        )
    old_node = Path(option)
    if not old_node.is_file():
        pytest.fail(f"--old-node {old_node} is not a file")
    start = FromNode("old-layout", OLD_VERSION, OLD_BINARY, sha256_of(old_node), OLD_UNIT, OLD_STATE_LISTING)
    rehearse(request, start, lambda r: install_old_layout(r, r.served.add(old_node, "device-access-node-16b7710")))


@pytest.mark.update
def test_update_from_release(request: pytest.FixtureRequest) -> None:
    listing = sorted([*OLD_STATE_LISTING, "published.txt"])
    start = FromNode("release", RELEASE_VERSION, BINARY, RELEASE_SHA256, CURRENT_UNIT, listing)
    rehearse(request, start, install_release)


def owner_environment(config_dir: Path, fakes: Fakes) -> dict[str, str]:
    """The CLI's whole environment: this Mac's PATH and home (limactl reads ~/.lima), a file store and a config dir of
    the run's own, the fakes."""
    return {
        "HOME": str(Path.home()),
        "PATH": os.environ["PATH"],
        "XDG_CONFIG_HOME": str(config_dir),
        "DEVICE_ACCESS_STORE": "file",
        "DEVICE_ACCESS_GATEWAYS": ",".join(gateway.url for gateway in fakes.gateways),
        "DEVICE_ACCESS_RELAYS": ",".join(relay.url for relay in fakes.relays),
    }


def rehearse(request: pytest.FixtureRequest, start: FromNode, install: Callable[[Rehearsal], None]) -> None:
    run = request.config.getoption("--flow-run")
    if run is None:
        pytest.fail("give the run number: uv run pytest -m update tests/flow/test_update.py --flow-run 1 --old-node ..")
    workdir = Path(tempfile.mkdtemp(prefix="device-access-update-"))
    served = workdir / "served"
    served.mkdir()
    cli = build(*host_platform(), CANDIDATE_VERSION)
    candidate = build("linux", "arm64", CANDIDATE_VERSION)
    broken = workdir / "broken-candidate"
    broken.write_text(broken_candidate(REAL_CANDIDATE))
    fakes = Fakes([FakeGateway(), FakeGateway()], [FakeRelay(), FakeRelay()])
    t = Transcript.for_run(f"update-{start.name}-run{run}", owner_environment(workdir / "config", fakes), cli)
    server = DownloadServer(served)
    tunnel = Tunnel(t, [server.port, *fakes.ports()])
    files = ServedFiles(served, server)
    r = Rehearsal(t, start, files, files.add(candidate, "device-access-candidate"))
    t.note(f"update run {run} from {start.name}: node {start.version} at {start.binary}, sha256 {start.binary_sha256}")
    t.note(f"candidate {CANDIDATE_VERSION} sha256 {r.candidate.sha256}; gateways {t.env['DEVICE_ACCESS_GATEWAYS']}")
    try:
        start_device(t)
        left = leftovers(t)
        assert not left, f"the device is not fresh: {left}"
        tunnel.start()
        r.vm_uname = t.device("uname -a").stdout.strip()
        install(r)
        take_owner_record(t)
        give_pass(t)
        u1_from_node(r)
        u2_update(r)
        u3_rollback(r)
        update_to_candidate(r, "U4")
        u5_broken_update(r, files.add(broken, "device-access-broken-candidate"))
        u6_uninstall(r)
    finally:
        try:
            t.measured["removed_by_force"] = purge_device(t)
        finally:
            tunnel.stop()
            server.close()
            fakes.close()
            try:
                t.host("limactl", "stop", VM)
            finally:
                shutil.rmtree(workdir, ignore_errors=True)
                t.write(run)
    failed = {name: c.detail for name, c in t.criteria.items() if not c.passed}
    forced = t.measured["removed_by_force"]
    assert not failed and len(t.criteria) == 6 and not forced, f"failed {failed}; forced {forced}; {sorted(t.criteria)}"


def add_by_one_line(t: Transcript, binary: Download) -> None:
    """`add` in the background, the one line it printed run in the VM's shell in the home directory, as a person pastes
    it; add says the device is ready."""
    args = ["add", DEVICE, "--download-url", binary.url, "--sha256", binary.sha256, "--wait", ADD_WAIT]
    t.note(f"$ device-access {' '.join(args)}  (in the background; its one line goes to the device)")
    adding = subprocess.Popen([str(t.cli), *args], env=t.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert adding.stdout is not None
        one_line, *short_lines = [adding.stdout.readline().strip() for _ in range(3)]
        assert one_line.startswith("f=$(mktemp) && curl "), f"add printed no one line: {one_line!r}"
        joined = t.device(f"cd ~ && {one_line}", timeout_s=300)
        if joined.returncode != 0:
            adding.kill()  # it would wait for the join until --wait ends
        rest, said = adding.communicate(timeout=ADD_EXIT_S)
    finally:
        if adding.poll() is None:
            adding.kill()
    t.note(f"add exited {adding.returncode}: {said.strip()} {rest.strip()}; the short lines start {short_lines}")
    ready = adding.returncode == 0 and f"{DEVICE} is ready" in said
    assert joined.returncode == 0 and ready, f"the one line exited {joined.returncode}, add {adding.returncode}"


def install_downloaded(t: Transcript, binary: Download, path: str) -> None:
    """The file at the URL, checked against its sha256, installed at the path, root's, 0755."""
    fetched = t.device(
        f'f=$(mktemp) && curl -fsSLo "$f" \'{binary.url}\' && echo "{binary.sha256}  $f" | sha256sum -c - && '
        f'sudo install -m 0755 -o root -g root "$f" {path} && rm -f "$f"'
    )
    assert fetched.returncode == 0, f"{binary.url} did not reach {path}"


def install_old_layout(r: Rehearsal, old_node: Download) -> None:
    t = r.t
    add_by_one_line(t, r.candidate)
    publish_owner_record(t)
    stopped = t.device(
        f"sudo systemctl disable --now device-access-node && sudo rm {BINARY} {UNIT_FILE} {STATE_DIR}/published.txt"
    )
    assert stopped.returncode == 0, "this tree's install did not stop or its files did not go"
    install_downloaded(t, old_node, OLD_BINARY)
    unit = t.device(f"sudo tee {UNIT_FILE} >/dev/null && sudo chmod 0644 {UNIT_FILE}", stdin=OLD_UNIT)
    started = t.device("sudo systemctl daemon-reload && sudo systemctl enable --now device-access-node")
    assert unit.returncode == 0 and started.returncode == 0, "the unit of 16b7710 did not start"


def install_release(r: Rehearsal) -> None:
    add_by_one_line(r.t, Download(RELEASE_URL, RELEASE_SHA256))
    publish_owner_record(r.t)
    restarted = r.t.device("sudo systemctl restart device-access-node")  # it fetches the owner record at start
    assert restarted.returncode == 0, "the node of v0.7.0 did not restart"


def publish_owner_record(t: Transcript) -> None:
    """A pass revoked at once: its owner record is what the node keeps in owner-record.txt."""
    made = t.device_access("pass", "revoked", "--devices", DEVICE, "--kinds", "info", "--days", "1")
    jti = re.search(r"device-access revoke ([0-9a-f]{32})", made.stderr)
    assert made.returncode == 0 and jti is not None, f"no pass to revoke: {made.stderr}"
    revoked = t.device_access("revoke", jti[1])
    assert revoked.returncode == 0, f"the owner record was not published: {revoked.stderr}"


def take_owner_record(t: Transcript) -> None:
    taken_s = until(
        lambda: t.device(f"sudo test -s {STATE_DIR}/owner-record.txt", quiet=True).returncode == 0,
        OWNER_RECORD_LIMIT_S,
        2.0,
    )
    assert taken_s is not None, f"the node kept no owner record within {OWNER_RECORD_LIMIT_S} s"
    t.note(f"owner-record.txt written {taken_s} s after the node started")


def give_pass(t: Transcript) -> None:
    """The rehearsal user's pass, kept as the default user of the run's config dir."""
    made = t.device_access("pass", USER, "--devices", DEVICE, "--kinds", "info,exec", "--days", "1")
    assert made.returncode == 0 and made.stdout.count("\n") == 1, f"no bundle: {made.stderr}"
    used = t.device_access("use", "-", stdin=made.stdout)
    assert used.returncode == 0, f"use - failed: {used.stderr}"


def node_facts(t: Transcript) -> dict[str, Any]:
    """What `info` reports, or nothing when it fails."""
    info = t.device_access("info", DEVICE)
    facts: dict[str, Any] = json.loads(info.stdout) if info.returncode == 0 else {}
    return facts


def seconds_to_version(t: Transcript, version: str) -> float | None:
    return until(lambda: node_facts(t).get("node_version") == version, VERSION_LIMIT_S, 3.0)


def exec_works(r: Rehearsal) -> bool:
    ran = r.t.device_access("exec", DEVICE, "--", "uname -a")
    return ran.returncode == 0 and ran.stdout.strip() == r.vm_uname


def installed_files(t: Transcript) -> dict[str, str]:
    """Each file of an install: "<mode> <owner>:<group> <sha256>", or "absent"; each directory: "<mode>
    <owner>:<group>"."""
    lines = [
        f"if sudo test -e {path}; then echo \"{path} $(sudo stat -c '%a %U:%G' {path}) "
        f'$(sudo sha256sum {path} | cut -c1-64)"; else echo "{path} absent"; fi'
        for path in (BINARY, OLD_BINARY, UNIT_FILE, ENV_FILE)
    ]
    lines += [f"echo \"{path} $(sudo stat -c '%a %U:%G' {path})\"" for path in (CONFIG_DIR, STATE_DIR)]
    files: dict[str, str] = {}
    for line in t.device("; ".join(lines)).stdout.splitlines():
        path, state = line.split(" ", 1)
        files[path] = state
    return files


def layout_problems(files: dict[str, str], binary: str, binary_sha256: str, unit: str) -> list[str]:
    """How the install differs from one whose node is the binary with that sha256 and whose unit is that text: the
    other binary path absent, node.env 0600, its directory and the state dir 0700, all root's."""
    other = OLD_BINARY if binary == BINARY else BINARY
    expected = {
        binary: f"755 root:root {binary_sha256}",
        other: "absent",
        UNIT_FILE: f"644 root:root {hashlib.sha256(unit.encode()).hexdigest()}",
        CONFIG_DIR: "700 root:root",
        STATE_DIR: "700 root:root",
    }
    problems = [f"{path} is {files[path]!r}, not {want!r}" for path, want in expected.items() if files[path] != want]
    if not files[ENV_FILE].startswith("600 root:root "):
        problems.append(f"{ENV_FILE} is {files[ENV_FILE]!r}, not 0600 root's")
    return problems


def state_entries(t: Transcript) -> set[str]:
    return set(t.device(f"sudo ls -A {STATE_DIR}").stdout.split())


def u1_from_node(r: Rehearsal) -> None:
    t, start = r.t, r.start
    answered_s = seconds_to_version(t, start.version)
    facts = node_facts(t)
    works = exec_works(r)
    listing = t.device_access("exec", DEVICE, "--", f"ls -A {STATE_DIR}").stdout.split()
    problems = layout_problems(installed_files(t), start.binary, start.binary_sha256, start.unit)
    ok = answered_s is not None and facts.get("arch") == "aarch64" and works
    ok = ok and sorted(listing) == sorted(start.state_listing) and not problems
    detail = f"info node_version {facts.get('node_version')}, arch {facts.get('arch')}, after {answered_s} s; "
    detail += f"exec uname: {works}; state dir through exec {listing}; layout problems {problems}"
    t.record("U1", ok, detail)
    assert ok, "U1 failed: the device is not the one to update from; nothing after it can run"


def update_to_candidate(r: Rehearsal, name: str) -> None:
    t = r.t
    started = time.monotonic()
    args = ["--download-url", r.candidate.url, "--sha256", r.candidate.sha256, "--wait", UPDATE_WAIT]
    updated = t.device_access("update", DEVICE, *args, timeout_s=UPDATE_EXIT_S)
    t.measured[f"{name}_update_s"] = round(time.monotonic() - started, 2)
    answered_s = seconds_to_version(t, CANDIDATE_VERSION) if updated.returncode == 0 else None
    works = exec_works(r)
    problems = layout_problems(installed_files(t), BINARY, r.candidate.sha256, CURRENT_UNIT)
    snapshot = t.device(f"sudo test -e {SNAPSHOT}").returncode == 0
    ok = updated.returncode == 0 and answered_s is not None and works and not problems and snapshot
    detail = f"update exit {updated.returncode}; info {CANDIDATE_VERSION} after {answered_s} s; exec uname: {works}; "
    detail += f"layout problems {problems}; snapshot {SNAPSHOT}: {snapshot}"
    t.record(name, ok, detail)
    assert ok, f"{name} failed; nothing after it can run"


def u2_update(r: Rehearsal) -> None:
    r.files_before_update = installed_files(r.t)
    r.state_before_update = state_entries(r.t)
    update_to_candidate(r, "U2")


def u3_rollback(r: Rehearsal) -> None:
    t = r.t
    rolled = t.device_access("rollback", DEVICE, "--wait", UPDATE_WAIT, timeout_s=UPDATE_EXIT_S)
    answered_s = seconds_to_version(t, r.start.version) if rolled.returncode == 0 else None
    works = exec_works(r)
    files = installed_files(t)
    changed = {path: f"{was} -> {files[path]}" for path, was in r.files_before_update.items() if files[path] != was}
    missing = sorted(r.state_before_update - state_entries(t))
    ok = rolled.returncode == 0 and answered_s is not None and works and not changed and not missing
    detail = f"rollback exit {rolled.returncode}; info {r.start.version} after {answered_s} s; exec uname: {works}; "
    detail += f"changed since before U2 {changed}; state entries missing {missing}"
    t.record("U3", ok, detail)
    assert ok, "U3 failed; nothing after it can run"


def broken_candidate(real_candidate: str) -> str:
    """A candidate whose `run` exits 1: its `upgrade` is the real candidate's, told to install this script instead of
    the real one; any other command is the real candidate's."""
    return f"""#!/bin/sh
# The broken candidate of tests/flow/test_update.py, U5.
case "$1" in
run)
  echo "broken candidate: run exits 1" >&2
  exit 1
  ;;
upgrade)
  self=$(readlink -f "$0")
  shift
  skip=no
  for arg do
    shift
    if [ "$skip" = yes ]; then skip=no; continue; fi
    case "$arg" in
      --binary) skip=yes; continue ;;
      --binary=*) continue ;;
    esac
    set -- "$@" "$arg"
  done
  exec {real_candidate} upgrade --binary "$self" "$@"
  ;;
esac
exec {real_candidate} "$@"
"""


def u5_broken_update(r: Rehearsal, broken: Download) -> None:
    t = r.t
    install_downloaded(t, r.candidate, REAL_CANDIDATE)
    args = ["--download-url", broken.url, "--sha256", broken.sha256, "--wait", UPDATE_WAIT]
    updated = t.device_access("update", DEVICE, *args, timeout_s=UPDATE_EXIT_S)
    said_rolled_back = "rolled back" in updated.stdout + updated.stderr
    answered_s = seconds_to_version(t, CANDIDATE_VERSION)
    works = exec_works(r)
    problems = layout_problems(installed_files(t), BINARY, r.candidate.sha256, CURRENT_UNIT)
    t.device(f"sudo rm {REAL_CANDIDATE}")
    ok = updated.returncode == 1 and said_rolled_back and answered_s is not None and works and not problems
    detail = f"update exit {updated.returncode}, says rolled back: {said_rolled_back}; info {CANDIDATE_VERSION} after "
    detail += f"{answered_s} s; exec uname: {works}; layout problems {problems}"
    t.record("U5", ok, detail)
    assert ok, "U5 failed; nothing after it can run"


def leftovers(t: Transcript) -> list[str]:
    shown = t.device(f"sudo sh -c 'ls -d {' '.join(INSTALL_GLOBS)} {REAL_CANDIDATE} 2>/dev/null; true'")
    return shown.stdout.split()


def u6_uninstall(r: Rehearsal) -> None:
    t = r.t
    removed = t.device(f"sudo {BINARY} uninstall --purge")
    left = leftovers(t)
    unit = t.device("systemctl list-unit-files device-access-node.service --no-legend").stdout.strip()
    ok = removed.returncode == 0 and not left and unit == ""
    t.record("U6", ok, f"uninstall exit {removed.returncode}; left {left}; unit {unit!r}")


def purge_device(t: Transcript) -> list[str]:
    """The VM fresh for the next VM test, whatever step stopped the run: each installed binary's own uninstall
    --purge, then by force what none of them removed. Returns what had to go by force."""
    for binary in (BINARY, OLD_BINARY):
        t.device(f"test ! -e {binary} || sudo {binary} uninstall --purge")
    forced = leftovers(t)
    if forced:
        t.note(f"cleanup: no uninstall removed {forced}; removed by force")
        t.device(
            f"sudo systemctl disable --now device-access-node; sudo rm -rf {' '.join(forced)}; "
            "sudo systemctl daemon-reload"
        )
        left = leftovers(t)
        assert not left, f"the VM is not clean after the cleanup: {left}"
    return forced
