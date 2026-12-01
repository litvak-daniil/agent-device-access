"""The flow of contract v3 on a Linux device with the one binary `device-access`: the owner adds the device with two
typed lines and a short code, users run orders with their bundles, through a reboot, a kill and a revocation, an
impostor gets nothing, and the device is left clean.

Device: the Lima VM `device-access-test` (Ubuntu 26.04, aarch64, systemd, 2 CPU, 2 GiB), created once with
  limactl create --name=device-access-test --cpus=2 --memory=2 --disk=10 --mount-none --containerd=none --tty=false \\
    template:ubuntu-26.04
It has no host mounts. The test starts the VM if it is stopped and stops it at the end.

Two modes, one flow:
  flow (`-m flow`): the board and the channel are the fakes of tests/fakes, on the Mac's loopback.
  live (`-m live`): the public gateways and relays (wire/public.go). For the whole run an nftables table in the VM
      (output hook, policy drop) passes only loopback, replies of sshd, TCP 443 and DNS to the VM's resolver, as in the
      probe of 2026-11-20; a unit loads it at every boot (F6 reboots), a timer removes it after 40 minutes in case the
      run dies, the test removes both at the end.
In both modes `ssh -R` through the VM's Lima ssh config forwards loopback ports of the VM to the same ports on the
Mac: the download of the binary (a file server on dist/) and, in flow mode, the fakes. So 127.0.0.1:<port> names one
server on both sides and nothing listens beyond loopback. The owner's secrets are in a Keychain service of the run's
own, deleted at the end; known_devices and the board timestamps in a config dir of its own.

Declared before the first run of v3 (2026-11-20), F1-F10 of the first flow adapted; changed for the one binary
(2026-11-20) and for the short code (2026-11-20, D11) before their first runs:
  F1  `device-access add` prints two short lines (`curl -fLo d <url>`,
      `chmod +x d && printf %s <code> | sudo ./d join ...`);
      typed in the VM's shell in the home directory, both exit 0; `d` is the binary of dist; join read the invite under
      the code, printed its node key and "enrollment record published" with a 2xx; the unit is active and enabled.
  F2  `add` says the device is ready with the key join printed; `device-access devices` shows it online;
      `sudo device-access check` exits 0 with five PASS lines and no FAIL; the second line typed again exits 1 with
      "is used up"; a wrong code exits 1 with "no gateway serves a record under the code".
  F3  `info` with claude's bundle returns the device's hostname, arch aarch64, os linux, every field non-null.
  F4  `exec` of `uname -a; df -h /; journalctl -u device-access-node -n 5 --no-pager` exits 0 with the VM's uname
      line, the root filesystem and node journal lines (`device-access[<pid>]`); `ls` of a missing path exits 2.
  F5  the reader's bundle (info only) is refused exec "kind not in token", exit 255; the device's journal and
      journalctl name both users.
  F6  after `sudo systemctl reboot` exec works again; the device's uptime is shorter than the time since the reboot
      command (live: the firewall table is back after the boot).
  F7  `sudo kill -9` of the node while an exec runs: systemd starts a new node, the CLI's next copy of the order is
      answered "interrupted ... node restarted while running" (exit 255) as a repeat from the store; the command ran
      once (one line in its side-effect file), one journal entry; then a new exec works.
  F8  `device-access revoke` of claude's pass, then `systemctl restart device-access-node`: once the node logged that
      it took the owner record, claude's exec is refused "token revoked"; restarted again (flow: with both gateways
      emptied first, and once the node published its record again), the first exec is refused: the record is kept
      on disk.
  F10 with the node stopped, an impostor publishes a device record of its own and a packet under the device's key
      signed by the impostor (flow: a gateway serves it; live: sent to the public gateways, which refuse it): `info`
      gets no answer and exits 1; `devices` still shows the device's own record; with the node started again `info`
      works (flow: also while a relay forges an answer to every order).
  F9  `sudo device-access uninstall --purge` exits 0 and leaves no unit, binary, env or state.

Run (one command, from the repository root; transcripts tests/flow/transcripts/<UTC date>/v3-<mode>-run<N>.*):
  uv run pytest -m flow tests/flow/test_flow.py --flow-run 1
  uv run pytest -m live tests/flow/test_flow.py --flow-run 1
"""

import base64
import contextlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.fakes.board import signed_payload, z_encode
from tests.fakes.gateway import FakeGateway
from tests.fakes.nostr_relay import FakeRelay
from tests.flow.build import DIST, build, host_platform, sha256_of
from tests.flow.transcript import VM, Transcript
from tests.flow.vm import (
    DEVICE_ACCESS_PATHS,
    F7_SIDE_EFFECT_LOG,
    DownloadServer,
    Tunnel,
    delete_keychain_service,
    purge_device,
    start_device,
    until,
)

DEVICE = "device-access-test"
DIRECT = "127.0.0.1:7701"
EXEC_FAILED = 255
DEBUG_COMMAND = "uname -a; df -h /; journalctl -u device-access-node -n 5 --no-pager"
SIDE_EFFECT = f"echo ran >> {F7_SIDE_EFFECT_LOG}; sleep 4; echo done"
# Seconds between two orders in live mode, an explicit parameter of the public relays' rate limit, not a wait for a
# result: relay.damus.io banned an IP after about 5 events in 7 s.
LIVE_PACE_S = 3.0
REPEAT_LOGGED = "a repeat, the first answer is sent again"
PUBLIC_GATEWAYS = ["https://pkarr.pubky.app", "https://relay.pkarr.org"]
FIREWALL_TABLE = "device_access_live"
FIREWALL_RULES = "/etc/device-access-live.nft"
FIREWALL_UNIT = "device-access-live-firewall.service"
FAILSAFE = "device-access-live-failsafe"


class Mode(StrEnum):
    FLOW = "flow"
    LIVE = "live"


@dataclass
class Fakes:
    gateways: list[FakeGateway]
    relays: list[FakeRelay]

    def ports(self) -> list[int]:
        return [gateway.port for gateway in self.gateways] + [relay.port for relay in self.relays]

    def close(self) -> None:
        for gateway in self.gateways:
            gateway.close()
        for relay in self.relays:
            relay.stop()


@dataclass
class Flow:
    """One run: the transcript, the mode, what the owner and the users hold, and what the steps learn."""

    t: Transcript
    mode: Mode
    fakes: Fakes | None
    download: DownloadServer
    tunnel: Tunnel
    bundles: dict[str, str] = field(default_factory=dict)
    jtis: dict[str, str] = field(default_factory=dict)
    hostname: str = ""
    uname: str = ""
    joined_key: str = ""
    round_trips_s: list[float] = field(default_factory=list)

    def gateways(self) -> list[str]:
        return [gateway.url for gateway in self.fakes.gateways] if self.fakes else PUBLIC_GATEWAYS

    def as_user(self, user: str, *args: str, quiet: bool = False) -> subprocess.CompletedProcess[str]:
        """A command with the user's bundle in the environment; paced in live mode. An order is timed and written, a
        quiet call (a poll) is neither."""
        if self.mode is Mode.LIVE:
            time.sleep(LIVE_PACE_S)
        started = time.monotonic()
        done = self.t.device_access(*args, env={"DEVICE_ACCESS_BUNDLE": self.bundles[user]}, quiet=quiet)
        if not quiet:
            self.round_trips_s.append(round(time.monotonic() - started, 2))
        return done

    def exec(self, user: str, command: str, *, quiet: bool = False) -> subprocess.CompletedProcess[str]:
        return self.as_user(user, "exec", DEVICE, "--", command, quiet=quiet)

    def main_pid(self, *, quiet: bool = False) -> int:
        shown = self.t.device("systemctl show -p MainPID --value device-access-node", quiet=quiet)
        return int(shown.stdout.strip() or 0)

    def device_journal(self) -> list[dict[str, object]]:
        entries: list[dict[str, object]] = json.loads(self.t.device(f"curl -s http://{DIRECT}/journal").stdout)
        return entries

    def node_log_since_start(self) -> str:
        invocation = "$(systemctl show -p InvocationID --value device-access-node)"
        return self.t.device(f"journalctl -o cat _SYSTEMD_INVOCATION_ID={invocation}", quiet=True).stdout


@pytest.mark.flow
def test_flow(request: pytest.FixtureRequest) -> None:
    run_flow(request, Mode.FLOW)


@pytest.mark.live
def test_live(request: pytest.FixtureRequest) -> None:
    run_flow(request, Mode.LIVE)


def owner_environment(workdir: Path, service: str, fakes: Fakes | None) -> dict[str, str]:
    """The CLI's whole environment: this Mac's PATH and home, a Keychain service and a config dir of the run's own."""
    env = {"HOME": str(Path.home()), "PATH": os.environ["PATH"], "XDG_CONFIG_HOME": str(workdir)}
    env["DEVICE_ACCESS_KEYCHAIN_SERVICE"] = service
    if fakes is not None:
        env["DEVICE_ACCESS_GATEWAYS"] = ",".join(gateway.url for gateway in fakes.gateways)
        env["DEVICE_ACCESS_RELAYS"] = ",".join(relay.url for relay in fakes.relays)
    return env


def run_flow(request: pytest.FixtureRequest, mode: Mode) -> None:
    run = request.config.getoption("--flow-run")
    if run is None:
        pytest.fail(f"give the run number: uv run pytest -m {mode} tests/flow/test_flow.py --flow-run 1")
    workdir = Path(tempfile.mkdtemp(prefix=f"device-access-{mode}-"))
    service = f"device-access-test-{secrets.token_hex(4)}"
    cli = build(*host_platform(), f"v3-{mode}-run{run}")
    build("linux", "arm64", f"v3-{mode}-run{run}")
    fakes = Fakes([FakeGateway(), FakeGateway()], [FakeRelay(), FakeRelay()]) if mode is Mode.FLOW else None
    t = Transcript.for_run(f"v3-{mode}-run{run}", owner_environment(workdir, service, fakes), cli)
    download = DownloadServer()
    flow = Flow(t, mode, fakes, download, Tunnel(t, [download.port, *(fakes.ports() if fakes else [])]))
    t.note(f"v3 {mode} run {run}; Keychain service {service}; gateways {flow.gateways()}")
    # Each cleanup step is registered once what it cleans may exist and runs, last in first out, whatever an earlier
    # step raised; the errors surface at the end, chained.
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(t.write, run)
        cleanup.callback(shutil.rmtree, workdir, ignore_errors=True)
        cleanup.callback(t.host, "limactl", "stop", VM)
        if fakes is not None:
            cleanup.callback(fakes.close)
        cleanup.callback(download.close)
        cleanup.callback(flow.tunnel.stop)
        cleanup.callback(purge_if_stopped_before_f9, t)
        cleanup.callback(delete_keychain_service, t, service)
        start_device(t)
        flow.tunnel.start()
        if mode is Mode.LIVE:
            cleanup.callback(remove_firewall, t)
            install_firewall(t)
        flow.hostname = t.device("hostname").stdout.strip()
        flow.uname = t.device("uname -a").stdout.strip()
        for step in (f1_f2, passes, f3, f4, f5, f6, f7, f8, f10, f9):
            step(flow)
    failed = {name: c.detail for name, c in t.criteria.items() if not c.passed}
    assert not failed and len(t.criteria) == 10, f"failed {failed}; recorded {sorted(t.criteria)}"


def purge_if_stopped_before_f9(t: Transcript) -> None:
    if "F9" not in t.criteria:
        t.note("cleanup: the flow stopped before F9, so the device is purged for the next run")
        purge_device(t)


def run_add(t: Transcript, args: list[str]) -> tuple[list[subprocess.CompletedProcess[str]], list[str], str]:
    """`device-access add` in the background: its two short lines typed in the VM's shell in the home directory, as a
    person does, and what add said at the end."""
    t.note(f"$ device-access {' '.join(args)}  (in the background; its two lines go to the device)")
    adding = subprocess.Popen([str(t.cli), *args], env=t.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert adding.stdout is not None
    lines = [adding.stdout.readline().strip(), adding.stdout.readline().strip()]
    typed = [t.device(f"cd ~ && {line}", timeout_s=300) for line in lines]
    rest, said = adding.communicate(timeout=360)
    t.note(f"add exited {adding.returncode}: {said.strip()} {rest.strip()}")
    return typed, lines, f"exit {adding.returncode}: {said}"


def f1_f2(flow: Flow) -> None:
    t = flow.t
    binary = "device-access-linux-arm64"
    url, sha256 = flow.download.url(binary), sha256_of(DIST / binary)
    started = time.monotonic()
    typed, lines, added = run_add(t, ["add", DEVICE, "--download-url", url, "--wait", "5m"])
    t.measured["add_wall_s"] = round(time.monotonic() - started, 2)
    downloaded, installed = typed
    unit = t.device("systemctl is-active device-access-node; systemctl is-enabled device-access-node").stdout.split()
    joined = re.search(r"node key (\S+);", installed.stdout)
    enrolled = re.search(r"enrollment record published: (.*); the owner's add, while it waits", installed.stdout)
    is_dist = sha256 in t.device("sha256sum ~/d").stdout
    ok = lines[0] == f"curl -fLo d {url}"
    ok = ok and lines[1].startswith("chmod +x d && printf %s ") and " | sudo ./d join" in lines[1]
    ok = ok and downloaded.returncode == 0 and installed.returncode == 0 and is_dist and unit == ["active", "enabled"]
    ok = ok and "read the invite under the code" in installed.stdout and joined is not None
    ok = ok and enrolled is not None and re.search(r": 2\d\d", enrolled[1]) is not None
    shown = enrolled[1] if enrolled else None
    t.record("F1", ok, f"lines exit {[d.returncode for d in typed]}; d is dist's: {is_dist}; unit {unit}; {shown}")
    assert joined is not None and ok, "F1 failed; nothing after it can run"
    flow.joined_key = joined[1]
    online_s = until(
        lambda: f"node key {flow.joined_key}  online" in t.device_access("devices", quiet=True).stdout, 120.0, 3.0
    )
    ready = added.startswith("exit 0") and f"{DEVICE} is ready: node key {flow.joined_key}" in added
    checked = t.device("sudo device-access check")
    passed = checked.returncode == 0 and checked.stdout.count("PASS ") == 5 and "FAIL" not in checked.stdout
    again = t.device(f"cd ~ && {lines[1]}")
    used = again.returncode == 1 and "is used up" in again.stderr
    gateways = f" --gateways {','.join(flow.gateways())}" if flow.fakes else ""
    wrong = t.device(f"cd ~ && sudo ./d join 0000-0000-0000{gateways}")
    refused = wrong.returncode == 1 and "no gateway serves a record under the code" in wrong.stderr
    t.device("rm -f ~/d")
    ok = ready and online_s is not None and passed and used and refused
    detail = f"add {added[:120]}; online after {online_s} s; check exit {checked.returncode}; "
    detail += f"the code again exit {again.returncode}; a wrong code exit {wrong.returncode}"
    t.record("F2", ok, detail)
    t.measured["binary_bytes"] = int(t.device("stat -c %s /usr/local/bin/device-access").stdout)
    t.measured["env_file_mode"] = t.device("sudo stat -c %a /etc/device-access/node.env").stdout.strip()


def passes(flow: Flow) -> None:
    for user, kinds in (("claude", "info,exec"), ("reader", "info")):
        made = flow.t.device_access("pass", user, "--devices", DEVICE, "--kinds", kinds, "--days", "1")
        jti = re.search(r"device-access revoke ([0-9a-f]{32})", made.stderr)
        assert made.returncode == 0 and jti is not None, made.stderr
        flow.bundles[user], flow.jtis[user] = flow.t.hide_bundle(made.stdout), jti[1]


def f3(flow: Flow) -> None:
    info = flow.as_user("claude", "info", DEVICE)
    facts = json.loads(info.stdout) if info.returncode == 0 else {}
    ok = facts.get("hostname") == flow.hostname and facts.get("arch") == "aarch64" and facts.get("os") == "linux"
    ok = ok and len(facts) == 10 and all(value is not None for value in facts.values())
    flow.t.record("F3", ok, f"hostname {facts.get('hostname')} (VM: {flow.hostname}), arch {facts.get('arch')}")
    flow.t.measured["info"] = facts
    flow.t.measured["rss_kib_idle"] = rss_kib(flow)


def f4(flow: Flow) -> None:
    debug = flow.exec("claude", DEBUG_COMMAND)
    missing = flow.exec("claude", "ls /nonexistent-device-access-path")
    ok = debug.returncode == 0 and flow.uname in debug.stdout and " /\n" in debug.stdout
    ok = ok and "device-access[" in debug.stdout and missing.returncode == 2  # journal lines of the node process
    flow.t.record("F4", ok, f"debug command exit {debug.returncode}; ls of a missing path exit {missing.returncode}")
    more = 10 if flow.mode is Mode.FLOW else 2
    flow.t.measured[f"{more}_more_exec_exit_codes"] = [flow.exec("claude", "true").returncode for _ in range(more)]
    flow.t.measured["rss_kib_after_orders"] = rss_kib(flow)


def f5(flow: Flow) -> None:
    t = flow.t
    refused = flow.exec("reader", "id")
    flow.as_user("reader", "info", DEVICE)
    senders = {entry["sender"] for entry in flow.device_journal()}
    # Only the node started by this run's join: the VM's journal keeps the units of earlier runs.
    invocation = "$(systemctl show -p InvocationID --value device-access-node)"
    logged = t.device(f"journalctl -o cat _SYSTEMD_INVOCATION_ID={invocation} | grep -o -E 'from [a-z]+ via' | sort -u")
    ok = refused.returncode == EXEC_FAILED and "refused the order: kind not in token" in refused.stderr
    ok = ok and {"claude", "reader"} <= senders
    ok = ok and set(logged.stdout.split()) - {"from", "via"} == {"claude", "reader"}
    shown = f"journal {sorted(map(str, senders))}; journalctl {logged.stdout!r}"
    t.record("F5", ok, f"exit {refused.returncode}; {shown}")


def f6(flow: Flow) -> None:
    t = flow.t
    rebooted_at = time.monotonic()
    t.device("sudo systemctl reboot", timeout_s=60)
    flow.tunnel.stop()
    shell_s = until(lambda: t.device("true", quiet=True).returncode == 0, 180.0, 2.0)
    assert shell_s is not None, "no shell on the device after the reboot"
    flow.tunnel.start()
    firewall_back = flow.mode is Mode.FLOW or FIREWALL_TABLE in t.device("sudo nft list tables").stdout
    working_s = until(lambda: flow.exec("claude", "true", quiet=True).returncode == 0, 180.0, 5.0)
    after = flow.exec("claude", "cat /proc/uptime")
    to_working_s = round(time.monotonic() - rebooted_at, 1)
    uptime_s = float(after.stdout.split()[0]) if after.returncode == 0 else float("inf")
    ok = after.returncode == 0 and uptime_s < time.monotonic() - rebooted_at and firewall_back
    t.record(
        "F6",
        ok,
        f"shell after {shell_s} s; exec working {working_s} s after the shell, {to_working_s} s after the reboot "
        f"command; uptime {uptime_s}; firewall back after the boot: {firewall_back}",
    )
    t.measured["reboot_to_exec_s"] = to_working_s


def f7(flow: Flow) -> None:
    t = flow.t
    t.device(f"sudo rm -f {F7_SIDE_EFFECT_LOG}")
    result: list[subprocess.CompletedProcess[str]] = []
    running = threading.Thread(target=lambda: result.append(flow.exec("claude", SIDE_EFFECT)))
    running.start()
    started_s = until(lambda: t.device(f"test -s {F7_SIDE_EFFECT_LOG}", quiet=True).returncode == 0, 30.0)
    pid_before = flow.main_pid()
    t.device(f"sudo kill -9 {pid_before}")
    restarted_s = until(lambda: flow.main_pid(quiet=True) not in (0, pid_before), 15.0)
    running.join(120)
    cut = result[0] if result else None
    # The node logs the repeat when it answers the CLI's second copy of the order from the store; a second run of the
    # command would have appended its line before that answer, so the count is read once this line is there.
    repeat_s = until(lambda: REPEAT_LOGGED in flow.node_log_since_start(), 30.0, 1.0)
    repeat = repeat_s is not None
    runs = t.device(f"wc -l < {F7_SIDE_EFFECT_LOG}").stdout.strip()
    entries = [entry for entry in flow.device_journal() if entry["decision"] == "interrupted"]
    after = flow.exec("claude", "true")
    ok = cut is not None and cut.returncode == EXEC_FAILED and "node restarted while running" in cut.stderr
    ok = ok and restarted_s is not None and runs == "1" and len(entries) == 1 and repeat and after.returncode == 0
    said = (cut.returncode, cut.stderr.strip()[-80:]) if cut else None
    t.record(
        "F7",
        ok,
        f"command started after {started_s} s; new pid after {restarted_s} s; the CLI got {said}; side effect lines "
        f"{runs}; interrupted entries {len(entries)}; repeat logged {repeat}; next exec exit {after.returncode}",
    )
    t.device(f"sudo rm -f {F7_SIDE_EFFECT_LOG}")


def f8(flow: Flow) -> None:
    t = flow.t
    revoked = t.device_access("revoke", flow.jtis["claude"])
    t.device("sudo systemctl restart device-access-node")
    taken_s = until(lambda: "board: owner record updated" in flow.node_log_since_start(), 90.0, 2.0)
    first = flow.exec("claude", "true")
    refused = first.returncode == EXEC_FAILED and "token revoked" in first.stderr
    if flow.fakes is not None:
        t.device("sudo systemctl stop device-access-node")
        for gateway in flow.fakes.gateways:
            gateway.forget_everything()
        t.note("both fake gateways emptied")
    t.device("sudo systemctl restart device-access-node")
    online_s = until(
        lambda: f"node key {flow.joined_key}  online" in t.device_access("devices", quiet=True).stdout, 60.0, 2.0
    )
    again = flow.exec("claude", "true")
    kept = again.returncode == EXEC_FAILED and "token revoked" in again.stderr
    emptied = " with the gateways emptied" if flow.fakes else ""
    t.record(
        "F8",
        revoked.returncode == 0 and taken_s is not None and refused and online_s is not None and kept,
        f"revoke exit {revoked.returncode}; owner record taken {taken_s} s after a restart; refused 'token revoked': "
        f"{refused}; node online again after {online_s} s (None: it never listed the node online within 60 s, so the "
        f"last refusal proves nothing); after another restart{emptied}: {kept}",
    )


def put(url: str, payload: bytes) -> str:
    request = urllib.request.Request(url, data=payload, method="PUT")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return str(response.status)
    except urllib.error.HTTPError as error:
        return str(error.code)
    except OSError as error:
        return repr(error)


def f10(flow: Flow) -> None:
    t = flow.t
    device_key = base64.urlsafe_b64decode(flow.joined_key + "=")
    t.device("sudo systemctl stop device-access-node")
    impostor = Ed25519PrivateKey.generate()
    impostor_key = impostor.public_key().public_bytes_raw()
    entries = ["v=dap/3", f"nostr={'ab' * 32}", "x25519=" + "A" * 43, "relay=wss://relay.example", "node=impostor"]
    now_us = time.time_ns() // 1000
    own_record = signed_payload(impostor, impostor_key, entries, now_us)
    own = [put(f"{gateway}/{z_encode(impostor_key)}", own_record) for gateway in flow.gateways()]
    own_accepted = all(re.fullmatch(r"2\d\d", status) for status in own)
    forged = signed_payload(impostor, device_key, entries, now_us)
    if flow.fakes is not None:
        flow.fakes.gateways[0].inject(z_encode(device_key), forged)
        sent = "a fake gateway serves it"
    else:
        sent = ", ".join(put(f"{gateway}/{z_encode(device_key)}", forged) for gateway in flow.gateways())
    t.note(f"impostor: its own record -> {own}; a packet under the device key signed by it -> {sent}")
    silent = flow.as_user("reader", "info", DEVICE)
    listed = t.device_access("devices").stdout
    still_device = "node impostor" not in listed and f"node key {flow.joined_key}" in listed
    t.device("sudo systemctl start device-access-node")
    forging = ""
    if flow.fakes is not None:
        flow.fakes.relays[0].forge = True
        forging = " while a relay forges answers"
    back_s = until(lambda: flow.as_user("reader", "info", DEVICE, quiet=True).returncode == 0, 60.0, 2.0)
    forged_answers = 0
    if flow.fakes is not None:
        forged_answers = flow.fakes.relays[0].forged
        flow.fakes.relays[0].forge = False
        flow.fakes.gateways[0].forget_everything()
    forgery_happened = flow.fakes is None or forged_answers > 0
    ok = silent.returncode == 1 and "no answer within" in silent.stderr and still_device and back_s is not None
    ok = ok and own_accepted and forgery_happened
    t.record(
        "F10",
        ok,
        f"impostor's own record answered {own} (2xx on every gateway: {own_accepted}); info with the node stopped: "
        f"exit {silent.returncode}; devices still shows the device's own record: {still_device}; info works again "
        f"after {back_s} s{forging}; the relay forged {forged_answers} answers (flow mode: more than 0)",
    )


def f9(flow: Flow) -> None:
    t = flow.t
    t.device("journalctl -u device-access-node --no-pager -o short-iso")  # the node's side of the run
    removed = t.device("sudo device-access uninstall --purge")
    left = t.device("; ".join(f"test -e {path} && echo LEFT {path}" for path in DEVICE_ACCESS_PATHS) + "; true")
    unit = t.device(
        "systemctl list-unit-files device-access-node.service --no-legend; systemctl is-active device-access-node"
    )
    ok = removed.returncode == 0 and "LEFT" not in left.stdout and unit.stdout.split() == ["inactive"]
    t.record("F9", ok, f"uninstall exit {removed.returncode}; left {left.stdout.split()}; unit {unit.stdout.split()}")
    t.measured["round_trips_s"] = flow.round_trips_s


def rss_kib(flow: Flow) -> int:
    return int(flow.t.device(f"ps -o rss= -p {flow.main_pid()}").stdout.strip())


def firewall_rules(resolvers: list[str]) -> str:
    dns = ", ".join(resolvers)
    return f"""table inet {FIREWALL_TABLE} {{
\tchain output {{
\t\ttype filter hook output priority filter; policy drop;
\t\toif "lo" counter accept comment "loopback: the resolver stub and the test's ssh forwards"
\t\ttcp sport 22 counter accept comment "replies of sshd (limactl, the test's tunnel)"
\t\ttcp dport 443 counter accept comment "the one allowed outbound port"
\t\tip daddr {{ {dns} }} udp dport 53 counter accept comment "DNS to the configured resolver"
\t\tip daddr {{ {dns} }} tcp dport 53 counter accept comment "DNS over TCP to the configured resolver"
\t\tmeta l4proto udp counter drop comment "all other UDP"
\t\tcounter drop comment "all other output"
\t}}
}}
"""


def install_firewall(t: Transcript) -> None:
    """The probe's policy, loaded now and at every boot until remove_firewall; a timer removes it after 40 min."""
    resolv = t.device("cat /run/systemd/resolve/resolv.conf").stdout
    ipv4 = re.compile(r"nameserver \d+\.\d+\.\d+\.\d+")
    resolvers = [line.split()[1] for line in resolv.splitlines() if ipv4.fullmatch(line)]
    assert resolvers, f"no IPv4 nameserver in /run/systemd/resolve/resolv.conf: {resolv}"
    unit = (
        "[Unit]\nDescription=device-access live test: only TCP 443 and DNS out (removed by the test)\n"
        "DefaultDependencies=no\nBefore=network-pre.target\nWants=network-pre.target\n\n"
        f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/nft -f {FIREWALL_RULES}\n\n"
        "[Install]\nWantedBy=sysinit.target\n"
    )
    failsafe_service = (
        "[Service]\nType=oneshot\n"
        f"ExecStart=/bin/sh -c 'nft delete table inet {FIREWALL_TABLE}; systemctl disable {FIREWALL_UNIT}'\n"
    )
    failsafe_timer = (
        f"[Timer]\nOnBootSec=40min\nOnActiveSec=40min\nUnit={FAILSAFE}.service\n\n[Install]\nWantedBy=timers.target\n"
    )
    for path, text in (
        (FIREWALL_RULES, firewall_rules(resolvers)),
        (f"/etc/systemd/system/{FIREWALL_UNIT}", unit),
        (f"/etc/systemd/system/{FAILSAFE}.service", failsafe_service),
        (f"/etc/systemd/system/{FAILSAFE}.timer", failsafe_timer),
    ):
        assert t.device(f"sudo tee {path} >/dev/null", stdin=text).returncode == 0, path
    started = t.device(f"sudo systemctl daemon-reload && sudo systemctl enable --now {FIREWALL_UNIT} {FAILSAFE}.timer")
    assert started.returncode == 0, "the firewall did not start"
    t.device(f"sudo nft list table inet {FIREWALL_TABLE}")
    checks = t.device(
        "timeout 3 bash -c '</dev/tcp/1.1.1.1/443' && echo TCP443-OK; timeout 3 bash -c '</dev/tcp/1.1.1.1/80' "
        "|| echo TCP80-BLOCKED; (echo > /dev/udp/1.1.1.1/53) 2>/dev/null || echo UDP-BLOCKED; getent hosts nos.lol"
    ).stdout
    assert all(word in checks for word in ("TCP443-OK", "TCP80-BLOCKED", "UDP-BLOCKED")), checks
    t.measured["firewall_checks"] = checks.split()


def remove_firewall(t: Transcript) -> None:
    t.device(f"sudo nft list table inet {FIREWALL_TABLE}")  # the counters, into the transcript
    t.device(
        f"sudo systemctl disable --now {FAILSAFE}.timer {FIREWALL_UNIT}; sudo nft delete table inet {FIREWALL_TABLE}; "
        f"sudo rm -f {FIREWALL_RULES} /etc/systemd/system/{FIREWALL_UNIT} /etc/systemd/system/{FAILSAFE}.service "
        f"/etc/systemd/system/{FAILSAFE}.timer; sudo systemctl daemon-reload; true"
    )
    left = t.device("sudo nft list tables; ls /etc/systemd/system | grep device-access-live; true").stdout
    t.measured["firewall_left"] = FIREWALL_TABLE in left or "device-access-live" in left
    assert not t.measured["firewall_left"], f"the live firewall is still on the device: {left}"
