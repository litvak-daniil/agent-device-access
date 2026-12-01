"""The Quick start of docs/reference.md, from scratch: the command lines are read from that section itself, so the
documentation cannot drift from what is tested, and run as written on this Mac and on a fresh Lima VM
`device-access-test`.

What the test substitutes, and only that: `--download-url` added to the add line (a file server on dist/ serving the
binary built from this tree, reached from the VM through ssh -R, see tests/flow/test_flow.py, in place of the GitHub
release); on the device it types the two lines add printed, which are the section's two short device lines with the
download URL, the code add drew and `--gateways` of the fakes (the file server is plain http, over which add reads no
sha256, so add prints the two short lines alone); `<bundle>` (what the pass lines printed, the
first user line takes the first user's, the second the second's; a `use -` line gets it on stdin, as a person pastes
it). The board and the channel are the local fakes
(DEVICE_ACCESS_GATEWAYS, DEVICE_ACCESS_RELAYS in the environment, not in the lines); the owner's store is an empty
Keychain service of the run's own, deleted at the end; the config dir is new. Of the section's two ways to the owner's
binary, the test runs the build line (Q1), not the README's download, so that the Mac runs this tree.

Declared before the first run (2026-11-20); Q1 and Q2 changed for the short code (2026-11-20, D11) before its first
run; the section moved from README.md to docs/reference.md (2026-12-01) with the same lines, and README.md keeps the
sentence of Q5:
  Q1  the section's build line exits 0.
  Q2  the add line prints two lines, the section's device lines but for the URL, the code and `--gateways`; typed in
      the fresh VM's shell they exit 0, and add says "jetson-1 is ready"; the section's check line exits 0 with no
      FAIL, and `systemctl is-active device-access-node` prints active.
  Q3  each pass line prints one bundle on stdout and says on stderr that it is a secret like an API key.
  Q4  each user line exits 0 and prints the VM's `uname -a` line: one user with DEVICE_ACCESS_BUNDLE, the other
      through `use` (from 2026-12-01 `use -`, the bundle on stdin).
  Q5  the device's journal names both users; the README holds the one sentence for an agent; uninstall leaves nothing.

Run (from the repository root): uv run pytest -m quickstart tests/flow/test_quick_start.py --flow-run 1
Transcript: tests/flow/transcripts/<UTC date>/v3-quick-start-run<N>.txt and .json
"""

import contextlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from tests.fakes.gateway import FakeGateway
from tests.fakes.nostr_relay import FakeRelay
from tests.flow.build import DIST, REPO, build, sha256_of
from tests.flow.test_flow import Fakes, owner_environment
from tests.flow.transcript import VM, Transcript
from tests.flow.vm import (
    DEVICE_ACCESS_PATHS,
    DownloadServer,
    Tunnel,
    delete_keychain_service,
    purge_device,
    start_device,
)

QUICK_START = REPO / "docs" / "reference.md"
QUICK_START_HEADING = "## Quick start: one device, two users"
QUICK_START_URL = (
    "https://github.com/litvak-daniil/agent-device-access/releases/download/v0.9.0/device-access-linux-arm64"
)
QUICK_START_CODE = "K7QM-3XRA-9TPW"
AGENT_SENTENCE = "Install agent-device-access and use the bundle in DEVICE_ACCESS_BUNDLE to run `uname -a` on jetson-1."

# How each kind of the section's command lines starts.
BUILD_LINE = "go build"
ADD_LINE = "bin/device-access add"
DEVICE_LINES = ("curl -fLo d", "chmod +x d")
CHECK_LINE = "sudo device-access check"
BUNDLE_LINE = "bin/device-access pass"
USER_LINES = ("DEVICE_ACCESS_BUNDLE=", "bin/device-access use")


def quick_start_lines() -> list[str]:
    """The command lines of the Quick start of docs/reference.md in order: its indented code lines."""
    section = QUICK_START.read_text().split(QUICK_START_HEADING + "\n", 1)[1].split("\n## ", 1)[0]
    return [line.strip() for line in section.splitlines() if re.match(r"    +\S", line)]


def lines_starting(lines: list[str], *prefixes: str) -> list[str]:
    return [line for line in lines if line.startswith(prefixes)]


def readme_holds_agent_sentence() -> bool:
    return AGENT_SENTENCE in " ".join((REPO / "README.md").read_text().split())


def test_the_quick_start_holds_the_lines_the_vm_test_runs() -> None:
    """Without the VM: the section parses into the lines test_quick_start types, with the URL and the code it replaces,
    a `<bundle>` line and a `use -` line, and two users; README.md holds the sentence for an agent."""
    lines = quick_start_lines()
    device = lines_starting(lines, *DEVICE_LINES)
    users = lines_starting(lines, *USER_LINES)
    named = [line.split()[2] for line in lines_starting(lines, BUNDLE_LINE)]
    assert len(lines_starting(lines, BUILD_LINE)) == 1, lines
    assert len(lines_starting(lines, ADD_LINE)) == 1, lines
    assert len(lines_starting(lines, CHECK_LINE)) == 1, lines
    assert len(device) == 2 and QUICK_START_URL in device[0] and QUICK_START_CODE in device[1], device
    assert len(users) == 2 and "<bundle>" in users[0] and " use - " in users[1], users
    assert len(set(named)) == 2, named
    assert readme_holds_agent_sentence()


@pytest.mark.quickstart
def test_quick_start(request: pytest.FixtureRequest) -> None:
    run = request.config.getoption("--flow-run")
    if run is None:
        pytest.fail("give the run number: uv run pytest -m quickstart tests/flow/test_quick_start.py --flow-run 1")
    lines = quick_start_lines()
    workdir = Path(tempfile.mkdtemp(prefix="device-access-quick-start-"))
    service = f"device-access-test-{secrets.token_hex(4)}"
    fakes = Fakes([FakeGateway(), FakeGateway()], [FakeRelay(), FakeRelay()])
    env = owner_environment(workdir, service, fakes)
    if "GOPATH" in os.environ:
        env["GOPATH"] = os.environ["GOPATH"]
    t = Transcript.for_run(f"v3-quick-start-run{run}", env, REPO / "bin" / "device-access")
    download = DownloadServer()
    tunnel = Tunnel(t, [download.port, *fakes.ports()])
    t.note(f"quick start run {run}; {len(lines)} lines read from {QUICK_START.name}; Keychain service {service}")
    # Each cleanup step runs, last in first out, whatever an earlier one raised; the errors surface at the end, chained.
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(t.write, run)
        cleanup.callback(shutil.rmtree, workdir, ignore_errors=True)
        cleanup.callback(t.host, "limactl", "stop", VM)
        cleanup.callback(fakes.close)
        cleanup.callback(download.close)
        cleanup.callback(tunnel.stop)
        cleanup.callback(purge_if_stopped_before_q5, t)
        cleanup.callback(delete_keychain_service, t, service)
        start_device(t)
        tunnel.start()
        steps(t, lines, download)
    failed = {name: c.detail for name, c in t.criteria.items() if not c.passed}
    assert not failed and len(t.criteria) == 5, f"failed {failed}; recorded {sorted(t.criteria)}"


def purge_if_stopped_before_q5(t: Transcript) -> None:
    if "Q5" not in t.criteria:
        purge_device(t)


def steps(t: Transcript, lines: list[str], download: DownloadServer) -> None:
    once = lines_starting(lines, BUILD_LINE)
    done = [t.shell(line) for line in once]
    t.record("Q1", len(once) == 1 and all(d.returncode == 0 for d in done), f"{len(once)} lines")
    assert all(d.returncode == 0 for d in done), "Q1 failed; nothing after it can run"
    binary = build("linux", "arm64", "v3-quick-start")
    url = download.url(binary.name)
    t.note(f"the binary for the device, built from this tree: {binary.name} sha256 {sha256_of(DIST / binary.name)}")

    (add_line,) = lines_starting(lines, ADD_LINE)
    add_line = f"{add_line} --download-url {url}"
    t.note(f"$ {add_line}  (in the background; its two lines go to the device)")
    adding = subprocess.Popen(["/bin/sh", "-c", add_line], cwd=REPO, env=t.env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)  # fmt: skip
    assert adding.stdout is not None
    printed = [adding.stdout.readline().strip(), adding.stdout.readline().strip()]
    code = re.search(r" printf %s (\S+) ", printed[1])
    gateways = " --gateways " + t.env["DEVICE_ACCESS_GATEWAYS"]
    documented = lines_starting(lines, *DEVICE_LINES)
    expected = [
        documented[0].replace(QUICK_START_URL, url),
        documented[1].replace(QUICK_START_CODE, code[1] if code else "") + gateways,
    ]
    typed = [t.device(f"cd ~ && {line}", timeout_s=300) for line in printed]
    _, said = adding.communicate(timeout=360)
    t.note(f"add exited {adding.returncode}: {said.strip()}")
    (check_line,) = lines_starting(lines, CHECK_LINE)
    checked = t.device(check_line)
    active = t.device("systemctl is-active device-access-node").stdout.strip()
    t.device("rm -f ~/d")
    ok = len(documented) == 2 and printed == expected and all(d.returncode == 0 for d in typed)
    ok = ok and adding.returncode == 0 and "jetson-1 is ready" in said
    ok = ok and checked.returncode == 0 and "FAIL" not in checked.stdout and active == "active"
    detail = f"lines as the Quick start's: {printed == expected}; exits {[d.returncode for d in typed]}; "
    detail += f"check exit {checked.returncode}; {active}; add: {said.strip()[-120:]}"
    t.record("Q2", ok, detail)

    bundles: list[str] = []
    for line in lines_starting(lines, BUNDLE_LINE):
        made = t.shell(line)
        if made.returncode == 0 and made.stdout.count("\n") == 1 and "a secret like an API key" in made.stderr:
            bundles.append(t.hide_bundle(made.stdout))
    t.record("Q3", len(bundles) == 2, f"{len(bundles)} bundles")

    uname = t.device("uname -a").stdout.strip()
    users = lines_starting(lines, *USER_LINES)
    ran = [
        t.shell(line.replace("<bundle>", bundle), stdin=f"{bundle}\n" if " use - " in line else None)
        for line, bundle in zip(users, bundles, strict=True)
    ]
    worked = len(ran) == 2 and all(r.returncode == 0 and uname in r.stdout for r in ran)
    t.record("Q4", worked, f"exits {[r.returncode for r in ran]}")

    journal = json.loads(t.device("curl -s http://127.0.0.1:7701/journal").stdout)
    senders = {entry["sender"] for entry in journal}
    users_in_lines = {line.split()[2] for line in lines_starting(lines, BUNDLE_LINE)}
    removed = t.device("sudo device-access uninstall --purge")
    left = t.device("; ".join(f"test -e {path} && echo LEFT {path}" for path in DEVICE_ACCESS_PATHS) + "; true")
    ok = users_in_lines <= senders and readme_holds_agent_sentence() and removed.returncode == 0
    t.record("Q5", ok and "LEFT" not in left.stdout, f"journal senders {sorted(senders)}; left {left.stdout.split()}")
