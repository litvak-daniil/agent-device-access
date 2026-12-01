"""The device side on a real machine of each OS, as a person adds one: .github/workflows/device-smoke.yml runs this on
GitHub's Linux, macOS and Windows runners, where sudo, launchd and the Windows service manager are at hand and the
runner may be changed. Through the public Pkarr gateways and Nostr relays, as `-m live` of tests/flow does.

What it substitutes, and only that: the release download is the binary built from the checkout, served over plain
HTTP on 127.0.0.1 (`add --download-url ... --sha256 ...`, so add prints the one line); the update's download is a
second build of the same checkout with another node version (`-X .../node.Version=...`), served the same way; the
owner's store is files in a temporary config dir (DEVICE_ACCESS_STORE=file, XDG_CONFIG_HOME).

Steps, each one a failure when it does not hold. They run in this order: S9, S1, S2, S3, S10, S4, S11, S12, S6, S7,
S8, S13, S5; each of S6, S7 and S8 ends with a `check`.
  S9  the owner, local mode: `init` makes the owner key; a second `init` exits 1 ("init never replaces one").
  S1  `add smoke-<os> --os <os>` prints three lines: the one line, then the two short lines.
  S2  the one line, run as a person does (sh, whose sudo needs no password on the runner; PowerShell as
      Administrator), exits 0, and add says "smoke-<os> is ready" and exits 0.
  S3  `check`, as root or Administrator, exits 0 with no FAIL line (tried again for up to 3 minutes: the board record
      and the relay subscription take a moment).
  S10 `devices` lists smoke-<os> with its node key, online.
  S4  `pass ci --devices smoke-<os> --kinds info,exec --days 1` prints one bundle whose pass names kinds info and exec
      and expires in a day; with it `exec smoke-<os> -- whoami` prints the node's account (root; nt authority\\system)
      and `info smoke-<os>` the device's OS.
  S11 the user, on a machine of its own (a config dir with no owner key): `use -` keeps the bundle of a pass of kind
      info; `status` names the user and the device online; `info` works; `exec` exits 255 saying the kind is not in
      the token. Then `use -` of the S4 bundle: `status` names that user, and `exec` of a command that prints on stdout
      and on stderr and exits 3 prints both, in one stream, and exits 3.
  S12 `revoke <jti>` of a third pass, which worked before: within 6 minutes (the documented 5, and the gateways) the
      device refuses it, "token revoked", exit 255, while the S4 bundle still works.
  S6  `update smoke-<os> --download-url <the second build> --sha256 <its sha256>` exits 0; then info says the second
      build's version, exec whoami still works, and `check` passes.
  S7  `rollback smoke-<os>` exits 0; then info says the first build's version, exec whoami still works, `check` passes.
  S8  `update` to a broken candidate (tests/smoke/broken_candidate: its `upgrade` is the second build's, told to
      install the candidate itself, and its `run` exits 1) exits 1 saying "rolled back"; then info says the first
      build's version, exec whoami still works, and `check` passes. On every OS.
  S13 `remove smoke-<os>` exits 0 and says so; `devices` lists none; a second `remove` and a `pass` for the device
      exit 1 and print no bundle; the S4 bundle, granted before, still runs `whoami` on the device, as the docs say.
  S5  `uninstall --purge` exits 0, the service manager no longer knows the service, and no installed path is left,
      the snapshot and the upgrade's status and log included.
The node's log and the upgrade's log are printed before the uninstall, which removes them on macOS and Windows.

Run (only on a machine you may install on and remove from, as a user with sudo, or as Administrator):
    go build -o dist/device-access ./cmd/device-access   (dist/device-access.exe on Windows)
    go build -ldflags "-X github.com/litvak-daniil/agent-device-access/node.Version=smoke-next" \\
        -o dist/device-access-next ./cmd/device-access   (dist/device-access-next.exe on Windows)
    go build -ldflags "-X main.realBuild=$PWD/dist/device-access-next" \\
        -o dist/broken-candidate ./tests/smoke/broken_candidate   (the path of the second build, as the device sees it)
    uv run --frozen python -m tests.smoke.device_smoke --os linux --binary dist/device-access \\
        --next-binary dist/device-access-next --broken-binary dist/broken-candidate
"""

import argparse
import base64
import contextlib
import functools
import hashlib
import html
import http.server
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOG = logging.getLogger("device-smoke")
ADD_WAIT = "10m"
ADD_EXIT_S = 12 * 60
CHECK_TRIES, CHECK_EVERY_S = 10, 20
GONE_TRIES = 10
COMMAND_TIMEOUT_S = 300
# update and rollback wait up to 5 minutes (their --wait) for the device's outcome, after the order that starts it.
UPDATE_TIMEOUT_S = 8 * 60
# A device refuses a revoked pass within 5 minutes (its fetch of the owner record, docs/reference.md, Known limits 2);
# the gateways may need a minute more to serve the new record.
REVOKE_WAIT_S, REVOKE_EVERY_S = 6 * 60, 10
DEVICES_TRIES, DEVICES_EVERY_S = 6, 10
DAY_S = 24 * 60 * 60
EXEC_REFUSED = 255
OUT_ERR_EXIT = 3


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
    out_err_exit3: str  # a command in the device's shell: prints out on stdout, err on stderr, exits OUT_ERR_EXIT
    out_err_printed: str  # what exec prints for it: the two streams in one, as text (line ends read as \n)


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
            out_err_exit3="echo out& echo err>&2& exit 3",
            out_err_printed="out\nerr\n",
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
            out_err_exit3="printf out; printf err >&2; exit 3",
            out_err_printed="outerr",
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
            out_err_exit3="printf out; printf err >&2; exit 3",
            out_err_printed="outerr",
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


# The short code in a short line: it opens the invite until the device joined, so it stays out of the log.
SHORT_CODE = re.compile(r"\b[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\b")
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
    command: list[str],
    env: dict[str, str],
    shown: str = "",
    timeout_s: int = COMMAND_TIMEOUT_S,
    stdin: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """The command (or what shown says of it, for the one line, which holds the invite), its exit code and output in
    the log; the bundle and the invite stay out of it, so a bundle goes in through stdin, which the log does not
    show."""
    LOG.info("$ %s", shown or " ".join(command))
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=timeout_s, check=False, input=stdin)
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
        short = [SHORT_CODE.sub("<code>", line) for line in lines[1:]]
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


def owner_makes_the_key(cli: list[str], env: dict[str, str]) -> None:
    """S9: init makes the owner key, and never replaces it."""
    made = run([*cli, "init"], env)
    again = run([*cli, "init"], env)
    ok = made.returncode == 0 and "owner key created" in made.stderr
    expect(ok, "S9", f"init exited {made.returncode}")
    refused = again.returncode == 1 and "init never replaces one" in again.stderr
    expect(refused, "S9", f"a second init exited {again.returncode}")


def check_until_pass(device: Device, env: dict[str, str], step: str) -> None:
    """S3, and the check after each update step."""
    for attempt in range(1, CHECK_TRIES + 1):
        checked = run([*device.elevate, str(device.installed), "check"], env)
        if checked.returncode == 0 and "FAIL" not in checked.stdout:
            LOG.info("%s passed: check at attempt %d", step, attempt)
            return
        time.sleep(CHECK_EVERY_S)
    expect(False, step, f"check did not pass in {CHECK_TRIES} attempts")


def owner_lists_the_device(cli: list[str], device: Device, env: dict[str, str]) -> None:
    """S10: devices says the device's node key and that it is online (the record may take a moment to reach the
    gateways the owner reads)."""
    name = f"smoke-{device.os}"
    for _ in range(DEVICES_TRIES):
        listed = run([*cli, "devices"], env)
        if listed.returncode == 0 and listed.stdout.startswith(f"{name}  node key ") and "online" in listed.stdout:
            expect(True, "S10", "devices lists the device online")
            return
        time.sleep(DEVICES_EVERY_S)
    expect(False, "S10", f"devices did not list {name} online in {DEVICES_TRIES} tries")


def pass_for(cli: list[str], env: dict[str, str], user: str, device: Device, kinds: str, step: str) -> str:
    """A pass of one day for the user on the device, with the kinds: its bundle. Not logged."""
    name = f"smoke-{device.os}"
    command = [*cli, "pass", user, "--devices", name, "--kinds", kinds, "--days", "1"]
    LOG.info("$ %s  (the bundle is not logged)", " ".join(command))
    made = subprocess.run(command, env=env, capture_output=True, text=True, timeout=COMMAND_TIMEOUT_S, check=False)
    LOG.info("pass exited %d\n%s", made.returncode, made.stderr)
    bundle = made.stdout.strip()
    expect(made.returncode == 0 and bundle != "" and "\n" not in bundle, step, f"pass {user} printed one bundle")
    return bundle


def unpadded_b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def token_of(bundle: str) -> dict[str, Any]:
    """The pass inside a bundle, read without checking its signature (the device checks that): the bundle is b64url of
    JSON with the pass, and the pass is b64url of the token's JSON, a dot and the signature."""
    pass_blob = json.loads(unpadded_b64url(bundle))["pass"]
    token: dict[str, Any] = json.loads(unpadded_b64url(pass_blob.split(".")[0]))
    return token


def use_the_device(cli: list[str], device: Device, env: dict[str, str]) -> dict[str, str]:
    """S4: a pass, then exec and info with it. The environment with the pass's bundle, for the steps after."""
    name = f"smoke-{device.os}"
    bundle = pass_for(cli, env, "ci", device, "info,exec", "S4")
    token = token_of(bundle)
    lifetime_s = token["exp"] - time.time()
    expect(token["kinds"] == ["info", "exec"], "S4", f"the pass grants {token['kinds']}")
    expect(0 < DAY_S - lifetime_s < 5 * 60, "S4", f"the pass expires in {lifetime_s / 3600:.2f} h, want a day")
    with_bundle = {**env, "DEVICE_ACCESS_BUNDLE": bundle}
    ran = run([*cli, "exec", name, "--", "whoami"], with_bundle)
    account = ran.stdout.strip().lower()
    expect(ran.returncode == 0 and account == device.account, "S4", f"exec whoami printed {account!r}")
    info = run([*cli, "info", name], with_bundle)
    facts = json.loads(info.stdout) if info.returncode == 0 else {}
    expect(facts.get("os") == device.info_os, "S4", f"info says os {facts.get('os')!r}")
    return with_bundle


def user_side(cli: list[str], device: Device, env: dict[str, str], owner_bundle: str) -> None:
    """S11: a user on a machine of its own, a config dir with no owner key and no known device: a pass that grants
    info, refused exec, then the pass that grants exec, and exec's output and exit code."""
    name = f"smoke-{device.os}"
    with tempfile.TemporaryDirectory(prefix="device-access-smoke-user-") as user_config:
        user_env = {**env, "XDG_CONFIG_HOME": user_config}
        user_env.pop("DEVICE_ACCESS_BUNDLE", None)
        reader = pass_for(cli, env, "reader", device, "info", "S11")
        kept = run([*cli, "use", "-"], user_env, stdin=reader + "\n")
        expect(kept.returncode == 0 and "default user now" in kept.stderr, "S11", f"use exited {kept.returncode}")
        said = run([*cli, "status"], user_env).stdout
        expect(
            "user reader" in said and f"{name}  online" in said, "S11", "status names the user and the device online"
        )
        info = run([*cli, "info", name], user_env)
        facts = json.loads(info.stdout) if info.returncode == 0 else {}
        expect(facts.get("os") == device.info_os, "S11", f"the reader's info says os {facts.get('os')!r}")
        refused = run([*cli, "exec", name, "--", "whoami"], user_env)
        holds = refused.returncode == EXEC_REFUSED and "kind not in token" in refused.stderr and refused.stdout == ""
        expect(holds, "S11", f"the reader's exec exited {refused.returncode}")
        run([*cli, "use", "-"], user_env, stdin=owner_bundle + "\n")
        said = run([*cli, "status"], user_env).stdout
        expect("user ci" in said, "S11", "status names the user of the second bundle")
        ran = run([*cli, "exec", name, "--", device.out_err_exit3], user_env)
        holds = ran.returncode == OUT_ERR_EXIT and ran.stdout == device.out_err_printed
        expect(holds, "S11", f"exec exited {ran.returncode} and printed {ran.stdout!r}")


def revoke_a_pass(cli: list[str], device: Device, env: dict[str, str]) -> None:
    """S12: the device refuses a revoked pass within the documented time, and the other pass goes on working."""
    name = f"smoke-{device.os}"
    victim = pass_for(cli, env, "victim", device, "info,exec", "S12")
    victim_env = {**env, "DEVICE_ACCESS_BUNDLE": victim}
    before = run([*cli, "exec", name, "--", "whoami"], victim_env)
    expect(before.returncode == 0, "S12", f"exec with the pass before revoke exited {before.returncode}")
    jti = token_of(victim)["jti"]
    revoked = run([*cli, "revoke", jti], env)
    expect(revoked.returncode == 0 and f"revoked {jti}" in revoked.stderr, "S12", f"revoke exited {revoked.returncode}")
    started = time.monotonic()
    while time.monotonic() - started < REVOKE_WAIT_S:
        after = run([*cli, "exec", name, "--", "whoami"], victim_env)
        if after.returncode == EXEC_REFUSED and "token revoked" in after.stderr:
            break
        time.sleep(REVOKE_EVERY_S)
    else:
        expect(False, "S12", f"the device still ran the revoked pass after {REVOKE_WAIT_S} s")
    expect(True, "S12", f"the device refused the revoked pass {time.monotonic() - started:.0f} s after revoke")
    other = run([*cli, "exec", name, "--", "whoami"], env)
    expect(other.returncode == 0, "S12", f"the pass that was not revoked exited {other.returncode}")


def owner_removes_the_device(cli: list[str], device: Device, env: dict[str, str]) -> None:
    """S13: remove takes the device off the owner's list and no new pass names it; a pass granted before still runs
    on it."""
    name = f"smoke-{device.os}"
    removed = run([*cli, "remove", name], env)
    expect(
        removed.returncode == 0 and f"removed {name}" in removed.stderr, "S13", f"remove exited {removed.returncode}"
    )
    listed = run([*cli, "devices"], env)
    expect(listed.returncode == 0 and "no device enrolled" in listed.stdout, "S13", "devices lists none")
    again = run([*cli, "remove", name], env)
    expect(again.returncode == 1, "S13", f"a second remove exited {again.returncode}")
    no_pass = run([*cli, "pass", "late", "--devices", name, "--days", "1"], env)
    expect(no_pass.returncode == 1 and no_pass.stdout == "", "S13", f"pass for the removed exited {no_pass.returncode}")
    ran = run([*cli, "exec", name, "--", "whoami"], env)
    account = ran.stdout.strip().lower()
    expect(ran.returncode == 0 and account == device.account, "S13", f"the earlier pass's exec printed {account!r}")


def runs_version(cli: list[str], device: Device, env: dict[str, str], step: str, version: str) -> None:
    """info says the node version, exec whoami still prints the node's account, and check passes."""
    name = f"smoke-{device.os}"
    info = run([*cli, "info", name], env)
    facts = json.loads(info.stdout) if info.returncode == 0 else {}
    expect(
        facts.get("node_version") == version, step, f"info says node {facts.get('node_version')!r}, want {version!r}"
    )
    ran = run([*cli, "exec", name, "--", "whoami"], env)
    account = ran.stdout.strip().lower()
    expect(ran.returncode == 0 and account == device.account, step, f"exec whoami printed {account!r}")
    check_until_pass(device, env, step)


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


def update_to_a_broken_candidate(
    cli: list[str], device: Device, base_url: str, binary: Path, broken: Path, env: dict[str, str]
) -> None:
    """S8: the device rolls back by itself, and update says so."""
    name = f"smoke-{device.os}"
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


def show_logs(device: Device, env: dict[str, str]) -> None:
    LOG.info("the node's log:")
    try:
        run(device.show_log, env)
    finally:
        LOG.info("the upgrade's log:")
        run(device.show_upgrade_log, env)


def uninstall_if_installed(device: Device, env: dict[str, str]) -> None:
    if device.installed.exists():
        uninstall(device, env)


def smoke(device: Device, binary: Path, next_binary: Path, broken_binary: Path) -> None:
    config = Path(tempfile.mkdtemp(prefix="device-access-smoke-"))
    # PSModulePath goes too: the step's shell on Windows is PowerShell 7, and Windows PowerShell 5.1 started with 7's
    # PSModulePath cannot load its own modules; without the variable 5.1 sets its own, as when a person opens it.
    env = {k: v for k, v in os.environ.items() if not k.startswith("DEVICE_ACCESS_") and k.upper() != "PSMODULEPATH"}
    env |= {"DEVICE_ACCESS_STORE": "file", "XDG_CONFIG_HOME": str(config)}
    if {next_binary.parent, broken_binary.parent} != {binary.parent}:
        raise ValueError(
            "--next-binary and --broken-binary must be in the directory of --binary, which the test serves"
        )
    server, base_url = serve_binary(binary)
    cli = [str(binary)]
    # Each cleanup step runs, last in first out, whatever an earlier one raised; the errors surface chained.
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(shutil.rmtree, config, ignore_errors=True)
        cleanup.callback(server.shutdown)
        cleanup.callback(uninstall_if_installed, device, env)
        cleanup.callback(show_logs, device, env)  # before the uninstall, which removes them on macOS and Windows
        owner_makes_the_key(cli, env)
        add_and_join(cli, device, base_url + binary.name, sha256_of(binary), env)
        check_until_pass(device, env, "S3")
        owner_lists_the_device(cli, device, env)
        with_bundle = use_the_device(cli, device, env)
        user_side(cli, device, env, with_bundle["DEVICE_ACCESS_BUNDLE"])
        revoke_a_pass(cli, device, with_bundle)
        update_and_roll_back(cli, device, base_url, binary, next_binary, with_bundle)
        update_to_a_broken_candidate(cli, device, base_url, binary, broken_binary, with_bundle)
        owner_removes_the_device(cli, device, with_bundle)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--os", required=True, choices=["linux", "macos", "windows"])
    parser.add_argument("--binary", required=True, type=Path, help="device-access built from this checkout")
    parser.add_argument(
        "--next-binary", required=True, type=Path, help="the same checkout built with another node.Version, beside it"
    )
    parser.add_argument(
        "--broken-binary",
        required=True,
        type=Path,
        help="tests/smoke/broken_candidate built with the path of --next-binary, beside --binary",
    )
    args = parser.parse_args()
    smoke(device_of(args.os), args.binary.resolve(), args.next_binary.resolve(), args.broken_binary.resolve())


if __name__ == "__main__":
    main()
