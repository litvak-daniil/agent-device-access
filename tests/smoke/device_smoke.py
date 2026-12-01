"""The device side on a real machine of each OS, as a person adds one: .github/workflows/device-smoke.yml runs this on
GitHub's Linux, macOS and Windows runners, where sudo, launchd and the Windows service manager are at hand and the
runner may be changed. Through the public Pkarr gateways and Nostr relays, as `-m live` of tests/flow does.

What it substitutes, and only that: the release download is the binary built from the checkout, served over plain
HTTP on 127.0.0.1 (`add --download-url ... --sha256 ...`, so add prints the one line); the owner's store is files in a
temporary config dir (DEVICE_ACCESS_STORE=file, XDG_CONFIG_HOME).

Steps, each one a failure when it does not hold:
  S1  `add smoke-<os> --os <os>` prints three lines: the one line, then the two short lines.
  S2  the one line, run as a person does (sh, whose sudo needs no password on the runner; PowerShell as
      Administrator), exits 0, and add says "smoke-<os> is ready" and exits 0.
  S3  `check`, as root or Administrator, exits 0 with no FAIL line (tried again for up to 3 minutes: the board record
      and the relay subscription take a moment).
  S4  `pass ci --devices smoke-<os> --days 1` prints one bundle; with it `exec smoke-<os> -- whoami` prints the node's
      account (root; nt authority\\system) and `info smoke-<os>` the device's OS.
  S5  `uninstall --purge` exits 0, the service manager no longer knows the service, and no installed path is left.
The node's log is printed before the uninstall, which removes it on macOS and Windows.

Run (only on a machine you may install on and remove from, as a user with sudo, or as Administrator):
    go build -o dist/device-access ./cmd/device-access   (dist/device-access.exe on Windows)
    uv run --frozen python -m tests.smoke.device_smoke --os linux --binary dist/device-access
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


@dataclass(frozen=True)
class Device:
    """What differs per OS on the device side: where the binary is installed, how a command gets root or
    Administrator, how to read the node's log, what says the service is gone, and every path the install makes."""

    os: str  # add --os
    installed: Path
    elevate: list[str]
    show_log: list[str]
    service_known: list[str]  # exits 0 while the service manager knows the service
    paths: list[Path]
    account: str  # what `whoami` prints for the node's account
    info_os: str


def device_of(os_name: str) -> Device:
    if os_name == "windows":
        program_files, program_data = Path(os.environ["PROGRAMFILES"]), Path(os.environ["PROGRAMDATA"])
        log = program_data / "device-access" / "node.log"
        return Device(
            os="windows",
            installed=program_files / "device-access" / "device-access.exe",
            elevate=[],  # GitHub's Windows runner runs as Administrator, elevated
            show_log=["powershell", "-NoProfile", "-Command", f"Get-Content -Tail 200 '{log}'"],
            service_known=["sc.exe", "query", "device-access-node"],
            paths=[program_files / "device-access", program_data / "device-access"],
            account="nt authority\\system",
            info_os="windows",
        )
    if os_name == "macos":
        return Device(
            os="macos",
            installed=Path("/usr/local/bin/device-access"),
            elevate=["sudo"],
            show_log=["sudo", "tail", "-n", "200", "/var/log/device-access.log"],
            service_known=["launchctl", "print", "system/device-access-node"],
            paths=[
                Path("/usr/local/bin/device-access"),
                Path("/etc/device-access"),
                Path("/var/db/device-access"),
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
            service_known=["systemctl", "cat", "device-access-node.service"],
            paths=[
                Path("/usr/local/bin/device-access"),
                Path("/etc/device-access"),
                Path("/var/lib/device-access"),
                Path("/etc/systemd/system/device-access-node.service"),
            ],
            account="root",
            info_os="linux",
        )
    raise ValueError(f"--os {os_name!r} is not linux, macos or windows")


class QuietFiles(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def serve_binary(binary: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    """The binary's directory over plain HTTP on 127.0.0.1, and the binary's URL there."""
    handler = functools.partial(QuietFiles, directory=str(binary.parent))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/{binary.name}"


CLIXML_ERROR = re.compile(r'<S S="Error">(.*?)</S>', re.DOTALL)
CLIXML_ESCAPE = re.compile(r"_x([0-9A-Fa-f]{4})_")


def readable(output: str) -> str:
    """Windows PowerShell's output as text: started with -EncodedCommand and its stderr a pipe, it writes errors as
    CLIXML, `#< CLIXML` and XML with each line in an <S S="Error"> element and line ends as _x000D__x000A_."""
    if not output.startswith("#< CLIXML"):
        return output
    lines = (html.unescape(line) for line in CLIXML_ERROR.findall(output))
    return "".join(CLIXML_ESCAPE.sub(lambda m: chr(int(m[1], 16)), line) for line in lines)


def run(command: list[str], env: dict[str, str], shown: str = "") -> subprocess.CompletedProcess[str]:
    """The command (or what shown says of it, for the one line, which holds the invite), its exit code and output in
    the log; the bundle and the invite stay out of it."""
    LOG.info("$ %s", shown or " ".join(command))
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=COMMAND_TIMEOUT_S, check=False)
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


def use_the_device(cli: list[str], device: Device, env: dict[str, str]) -> None:
    """S4: a pass, then exec and info with it."""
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


def smoke(device: Device, binary: Path) -> None:
    config = Path(tempfile.mkdtemp(prefix="device-access-smoke-"))
    # PSModulePath goes too: the step's shell on Windows is PowerShell 7, and Windows PowerShell 5.1 started with 7's
    # PSModulePath cannot load its own modules; without the variable 5.1 sets its own, as when a person opens it.
    env = {k: v for k, v in os.environ.items() if not k.startswith("DEVICE_ACCESS_") and k.upper() != "PSMODULEPATH"}
    env |= {"DEVICE_ACCESS_STORE": "file", "XDG_CONFIG_HOME": str(config)}
    server, url = serve_binary(binary)
    cli = [str(binary)]
    try:
        add_and_join(cli, device, url, hashlib.sha256(binary.read_bytes()).hexdigest(), env)
        check_until_pass(device, env)
        use_the_device(cli, device, env)
    finally:
        LOG.info("the node's log:")
        run(device.show_log, env)
        if device.installed.exists():
            uninstall(device, env)
        server.shutdown()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--os", required=True, choices=["linux", "macos", "windows"])
    parser.add_argument("--binary", required=True, type=Path, help="device-access built from this checkout")
    args = parser.parse_args()
    smoke(device_of(args.os), args.binary.resolve())


if __name__ == "__main__":
    main()
