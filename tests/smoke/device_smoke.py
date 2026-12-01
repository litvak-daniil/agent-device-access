"""The device side on a real machine of each OS, as a person adds one: .github/workflows/device-smoke.yml runs this on
GitHub's Linux, macOS and Windows runners, where sudo, launchd and the Windows service manager are at hand and the
runner may be changed. Through the public Pkarr gateways and Nostr relays, as `-m live` of tests/flow does.

What it substitutes, and only that: the release download is the binary built from the checkout, served over plain
HTTP on 127.0.0.1 (`add --download-url ... --sha256 ...`, so add prints the one line); the update's download is a
second build of the same checkout with another node version (`-X .../node.Version=...`), served the same way; the
owner's store is files in a temporary config dir (DEVICE_ACCESS_STORE=file, XDG_CONFIG_HOME).

Steps, each one a failure when it does not hold:
  S1  `add smoke-<os> --os <os>` prints three lines: the one line, then the two short lines.
  S2  the one line, run as a person does (sh, whose sudo needs no password on the runner; PowerShell as
      Administrator), exits 0, and add says "smoke-<os> is ready" and exits 0.
  S3  `check`, as root or Administrator, exits 0 with no FAIL line (tried again for up to 3 minutes: the board record
      and the relay subscription take a moment).
  S4  `pass ci --devices smoke-<os> --days 1` prints one bundle; with it `exec smoke-<os> -- whoami` prints the node's
      account (root; nt authority\\system) and `info smoke-<os>` the device's OS.
  S6  `update smoke-<os> --download-url <the second build> --sha256 <its sha256>` exits 0; then info says the second
      build's version, and exec whoami still works.
  S7  `rollback smoke-<os>` exits 0; then info says the first build's version, and exec whoami still works.
  S8  (Linux and macOS) `update` to a broken candidate, a shell script whose `upgrade` runs the second build's upgrade
      with itself as the binary to install and whose `run` exits 1, exits 1 saying "rolled back"; then info says the
      first build's version, and exec whoami still works. Windows has no such script: a candidate is an .exe.
  S5  `uninstall --purge` exits 0, the service manager no longer knows the service, and no installed path is left,
      the snapshot and the upgrade's status and log included.
The node's log and the upgrade's log are printed before the uninstall, which removes them on macOS and Windows.

Run (only on a machine you may install on and remove from, as a user with sudo, or as Administrator):
    go build -o dist/device-access ./cmd/device-access   (dist/device-access.exe on Windows)
    go build -ldflags "-X github.com/litvak-daniil/agent-device-access/node.Version=smoke-next" \\
        -o dist/device-access-next ./cmd/device-access   (dist/device-access-next.exe on Windows)
    uv run --frozen python -m tests.smoke.device_smoke --os linux --binary dist/device-access \\
        --next-binary dist/device-access-next
"""

import argparse
import base64
import functools
import hashlib
import html
import http.server
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

LOG = logging.getLogger("device-smoke")
ADD_WAIT = "10m"
ADD_EXIT_S = 12 * 60
CHECK_TRIES, CHECK_EVERY_S = 10, 20
GONE_TRIES = 10
COMMAND_TIMEOUT_S = 300
# update and rollback wait up to 5 minutes (their --wait) for the device's outcome, after the order that starts it.
UPDATE_TIMEOUT_S = 8 * 60


@dataclass(frozen=True)
class Device:
    """What differs per OS on the device side: where the binary is installed, how a command gets root or
    Administrator, how to read the node's log and the upgrade's, what says the service is gone, and every path the
    install and an upgrade make."""

    os: str  # add --os
    installed: Path
    elevate: list[str]
    show_log: list[str]
    show_upgrade_log: list[str]
    service_known: list[str]  # exits 0 while the service manager knows the service
    paths: list[Path]
    account: str  # what `whoami` prints for the node's account
    info_os: str


def device_of(os_name: str) -> Device:
    if os_name == "windows":
        program_files, program_data = Path(os.environ["PROGRAMFILES"]), Path(os.environ["PROGRAMDATA"])
        log = program_data / "device-access" / "node.log"
        upgrade_log = program_data / "device-access.upgrade" / "upgrade.log"
        return Device(
            os="windows",
            installed=program_files / "device-access" / "device-access.exe",
            elevate=[],  # GitHub's Windows runner runs as Administrator, elevated
            show_log=["powershell", "-NoProfile", "-Command", f"Get-Content -Tail 200 '{log}'"],
            show_upgrade_log=["powershell", "-NoProfile", "-Command", f"Get-Content -Tail 200 '{upgrade_log}'"],
            service_known=["sc.exe", "query", "device-access-node"],
            paths=[program_files / "device-access", *with_upgrade_dirs(program_data / "device-access")],
            account="nt authority\\system",
            info_os="windows",
        )
    if os_name == "macos":
        return Device(
            os="macos",
            installed=Path("/usr/local/bin/device-access"),
            elevate=["sudo"],
            show_log=["sudo", "tail", "-n", "200", "/var/log/device-access.log"],
            show_upgrade_log=["sudo", "tail", "-n", "200", "/var/db/device-access.upgrade/upgrade.log"],
            service_known=["launchctl", "print", "system/device-access-node"],
            paths=[
                Path("/usr/local/bin/device-access"),
                Path("/etc/device-access"),
                *with_upgrade_dirs(Path("/var/db/device-access")),
                Path("/Library/LaunchDaemons/device-access-node.plist"),
                Path("/var/log/device-access.log"),
            ],
            account="root",
            info_os="darwin",
        )
    if os_name == "linux":
        return Device(
            os="linux",
            installed=Path("/usr/local/bin/device-access"),
            elevate=["sudo"],
            show_log=["sudo", "journalctl", "-u", "device-access-node.service", "--no-pager", "-n", "200"],
            show_upgrade_log=["sudo", "tail", "-n", "200", "/var/lib/device-access.upgrade/upgrade.log"],
            service_known=["systemctl", "cat", "device-access-node.service"],
            paths=[
                Path("/usr/local/bin/device-access"),
                Path("/etc/device-access"),
                *with_upgrade_dirs(Path("/var/lib/device-access")),
                Path("/etc/systemd/system/device-access-node.service"),
            ],
            account="root",
            info_os="linux",
        )
    raise ValueError(f"--os {os_name!r} is not linux, macos or windows")


def with_upgrade_dirs(state: Path) -> list[Path]:
    """The state directory and the three an upgrade keeps beside it: the snapshot, a rollback's swap, and the
    upgrade's status, log, lock and supervisor (node/install.go, upgradeDirs)."""
    return [state, *(state.with_name(state.name + suffix) for suffix in (".prev", ".swap", ".upgrade"))]


class QuietFiles(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def serve_binary(binary: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    """The binary's directory over plain HTTP on 127.0.0.1, and the URL of the directory there."""
    handler = functools.partial(QuietFiles, directory=str(binary.parent))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/"


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


CLIXML_ERROR = re.compile(r'<S S="Error">(.*?)</S>', re.DOTALL)
CLIXML_ESCAPE = re.compile(r"_x([0-9A-Fa-f]{4})_")


def readable(output: str) -> str:
    """Windows PowerShell's output as text: started with -EncodedCommand and its stderr a pipe, it writes errors as
    CLIXML, `#< CLIXML` and XML with each line in an <S S="Error"> element and line ends as _x000D__x000A_."""
    if not output.startswith("#< CLIXML"):
        return output
    lines = (html.unescape(line) for line in CLIXML_ERROR.findall(output))
    return "".join(CLIXML_ESCAPE.sub(lambda m: chr(int(m[1], 16)), line) for line in lines)


def run(
    command: list[str], env: dict[str, str], shown: str = "", timeout_s: int = COMMAND_TIMEOUT_S
) -> subprocess.CompletedProcess[str]:
    """The command (or what shown says of it, for the one line, which holds the invite), its exit code and output in
    the log; the bundle and the invite stay out of it."""
    LOG.info("$ %s", shown or " ".join(command))
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=timeout_s, check=False)
    LOG.info("exit %d\n%s%s", done.returncode, readable(done.stdout), readable(done.stderr))
    return done


def one_line_command(device: Device, line: str) -> list[str]:
    """The one line as a person runs it: sh (the line calls sudo itself), or Windows PowerShell 5.1, the one every
    Windows has, given the line encoded so that no quoting of the command line can change it."""
    if device.os == "windows":
        encoded = base64.b64encode(line.encode("utf-16-le")).decode()
        return ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    return ["/bin/sh", "-c", line]


class SmokeFailedError(Exception):
    """A step that did not hold."""


def expect(holds: bool, step: str, detail: str) -> None:
    if not holds:
        raise SmokeFailedError(f"{step} failed: {detail}")
    LOG.info("%s passed: %s", step, detail)


def add_and_join(cli: list[str], device: Device, url: str, sha256: str, env: dict[str, str]) -> None:
    """S1, S2: add in the background, the one line it printed run on this machine."""
    name = f"smoke-{device.os}"
    command = [*cli, "add", name, "--os", device.os, "--download-url", url, "--sha256", sha256, "--wait", ADD_WAIT]
    LOG.info("$ %s  (in the background)", " ".join(command))
    adding = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert adding.stdout is not None
        lines = [adding.stdout.readline().rstrip("\n") for _ in range(3)]
        short = [line.split(" join ")[0] for line in lines[1:]]
        expect(all(lines), "S1", f"{len(lines[0])} characters of the one line; the short lines start {short}")
        joined = run(one_line_command(device, lines[0]), env, shown=f"{one_line_command(device, '')[0]} <the one line>")
        if joined.returncode != 0:
            adding.kill()  # it would wait for the join until --wait ends
        stdout, stderr = adding.communicate(timeout=ADD_EXIT_S)
    finally:
        if adding.poll() is None:
            adding.kill()
    LOG.info("add exited %d\n%s%s", adding.returncode, stdout, stderr)
    ready = adding.returncode == 0 and f"{name} is ready" in stderr
    expect(joined.returncode == 0 and ready, "S2", f"the line exited {joined.returncode}, add {adding.returncode}")


def check_until_pass(device: Device, env: dict[str, str]) -> None:
    """S3."""
    for attempt in range(1, CHECK_TRIES + 1):
        checked = run([*device.elevate, str(device.installed), "check"], env)
        if checked.returncode == 0 and "FAIL" not in checked.stdout:
            LOG.info("S3 passed: check at attempt %d", attempt)
            return
        time.sleep(CHECK_EVERY_S)
    expect(False, "S3", f"check did not pass in {CHECK_TRIES} attempts")


def use_the_device(cli: list[str], device: Device, env: dict[str, str]) -> dict[str, str]:
    """S4: a pass, then exec and info with it. The environment with the pass's bundle, for the steps after."""
    name = f"smoke-{device.os}"
    LOG.info("$ %s pass ci --devices %s --days 1  (the bundle is not logged)", " ".join(cli), name)
    command = [*cli, "pass", "ci", "--devices", name, "--days", "1"]
    made = subprocess.run(command, env=env, capture_output=True, text=True, timeout=COMMAND_TIMEOUT_S, check=False)
    LOG.info("pass exited %d", made.returncode)
    bundle = made.stdout.strip()
    expect(made.returncode == 0 and bundle != "" and "\n" not in bundle, "S4", "pass printed one bundle")
    with_bundle = {**env, "DEVICE_ACCESS_BUNDLE": bundle}
    ran = run([*cli, "exec", name, "--", "whoami"], with_bundle)
    account = ran.stdout.strip().lower()
    expect(ran.returncode == 0 and account == device.account, "S4", f"exec whoami printed {account!r}")
    info = run([*cli, "info", name], with_bundle)
    facts = json.loads(info.stdout) if info.returncode == 0 else {}
    expect(facts.get("os") == device.info_os, "S4", f"info says os {facts.get('os')!r}")
    return with_bundle


def runs_version(cli: list[str], device: Device, env: dict[str, str], step: str, version: str) -> None:
    """info says the node version, and exec whoami still prints the node's account."""
    name = f"smoke-{device.os}"
    info = run([*cli, "info", name], env)
    facts = json.loads(info.stdout) if info.returncode == 0 else {}
    expect(
        facts.get("node_version") == version, step, f"info says node {facts.get('node_version')!r}, want {version!r}"
    )
    ran = run([*cli, "exec", name, "--", "whoami"], env)
    account = ran.stdout.strip().lower()
    expect(ran.returncode == 0 and account == device.account, step, f"exec whoami printed {account!r}")


def version_of(binary: Path) -> str:
    return subprocess.run([str(binary), "version"], capture_output=True, text=True, check=True).stdout.strip()


def update_and_roll_back(
    cli: list[str], device: Device, base_url: str, binary: Path, next_binary: Path, env: dict[str, str]
) -> None:
    """S6, S7: update to the second build, then roll back to the first."""
    name = f"smoke-{device.os}"
    url, sha256 = base_url + next_binary.name, sha256_of(next_binary)
    updated = run([*cli, "update", name, "--download-url", url, "--sha256", sha256], env, timeout_s=UPDATE_TIMEOUT_S)
    expect(updated.returncode == 0, "S6", f"update exited {updated.returncode}")
    runs_version(cli, device, env, "S6", version_of(next_binary))
    rolled = run([*cli, "rollback", name], env, timeout_s=UPDATE_TIMEOUT_S)
    expect(rolled.returncode == 0, "S7", f"rollback exited {rolled.returncode}")
    runs_version(cli, device, env, "S7", version_of(binary))


BROKEN_CANDIDATE = """#!/bin/sh
# S8's broken candidate: its upgrade is the real one, given this script as the binary to install; its node exits 1.
case "$1" in
upgrade) exec '{real}' "$@" ;;
version) echo smoke-broken ;;
*) exit 1 ;;
esac
"""


def update_to_a_broken_candidate(
    cli: list[str], device: Device, base_url: str, binary: Path, next_binary: Path, env: dict[str, str]
) -> None:
    """S8: the device rolls back by itself, and update says so."""
    name = f"smoke-{device.os}"
    broken = binary.parent / "broken-candidate"
    broken.write_text(BROKEN_CANDIDATE.format(real=next_binary), encoding="utf-8")
    url, sha256 = base_url + broken.name, sha256_of(broken)
    updated = run([*cli, "update", name, "--download-url", url, "--sha256", sha256], env, timeout_s=UPDATE_TIMEOUT_S)
    said = updated.stdout + updated.stderr
    expect(updated.returncode == 1 and "rolled back" in said, "S8", f"update exited {updated.returncode}")
    runs_version(cli, device, env, "S8", version_of(binary))


def uninstall(device: Device, env: dict[str, str]) -> None:
    """S5."""
    removed = run([*device.elevate, str(device.installed), "uninstall", "--purge"], env)
    # Windows' service manager deletes a service once the last handle to it is closed, which may come a moment later.
    for _ in range(GONE_TRIES):
        known = run(device.service_known, env)
        if known.returncode != 0:
            break
        time.sleep(1)
    left = [str(path) for path in device.paths if path.exists()]
    detail = f"uninstall exited {removed.returncode}; service known: {known.returncode == 0}; left {left}"
    expect(removed.returncode == 0 and known.returncode != 0 and not left, "S5", detail)


def smoke(device: Device, binary: Path, next_binary: Path) -> None:
    config = Path(tempfile.mkdtemp(prefix="device-access-smoke-"))
    # PSModulePath goes too: the step's shell on Windows is PowerShell 7, and Windows PowerShell 5.1 started with 7's
    # PSModulePath cannot load its own modules; without the variable 5.1 sets its own, as when a person opens it.
    env = {k: v for k, v in os.environ.items() if not k.startswith("DEVICE_ACCESS_") and k.upper() != "PSMODULEPATH"}
    env |= {"DEVICE_ACCESS_STORE": "file", "XDG_CONFIG_HOME": str(config)}
    if next_binary.parent != binary.parent:
        raise ValueError("--next-binary must be in the directory of --binary, which the test serves")
    server, base_url = serve_binary(binary)
    cli = [str(binary)]
    try:
        add_and_join(cli, device, base_url + binary.name, sha256_of(binary), env)
        check_until_pass(device, env)
        with_bundle = use_the_device(cli, device, env)
        update_and_roll_back(cli, device, base_url, binary, next_binary, with_bundle)
        if device.os != "windows":
            update_to_a_broken_candidate(cli, device, base_url, binary, next_binary, with_bundle)
    finally:
        LOG.info("the node's log:")
        run(device.show_log, env)
        LOG.info("the upgrade's log:")
        run(device.show_upgrade_log, env)
        if device.installed.exists():
            uninstall(device, env)
        server.shutdown()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--os", required=True, choices=["linux", "macos", "windows"])
    parser.add_argument("--binary", required=True, type=Path, help="device-access built from this checkout")
    parser.add_argument(
        "--next-binary", required=True, type=Path, help="the same checkout built with another node.Version, beside it"
    )
    args = parser.parse_args()
    smoke(device_of(args.os), args.binary.resolve(), args.next_binary.resolve())


if __name__ == "__main__":
    main()
