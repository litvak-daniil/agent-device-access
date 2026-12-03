"""The parties of a flow test, each the real binary: a user of the CLI (the owner, a person, an agent) with a store of
its own, and a device, which is `join` and then a `run` process."""

import json
import os
import re
import shlex
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tests.flow.transcript import Transcript

CALL_TIMEOUT_S = 90.0
NODE_UP_S = 30.0
NODE_STOP_S = 10.0
POLL_EVERY_S = 0.1
# What the one line of `add` pipes into join: printf '%s\n' '<invite>' | sudo "$f" join -
INVITE_IN_LINE = re.compile(r"printf '%s\\n' '([A-Za-z0-9_.-]+)'")
LOGIN_LINE = re.compile(r"^(DEVICE_ACCESS_EMAIL|DEVICE_ACCESS_PASSWORD)=(.+)$", re.MULTILINE)


def until(condition: Callable[[], bool], what: str, limit_s: float) -> None:
    """Polls condition until it holds; raises AssertionError naming what did not happen within limit_s."""
    deadline = time.monotonic() + limit_s
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not within {limit_s:.0f} s")
        time.sleep(POLL_EVERY_S)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def clean_environment() -> dict[str, str]:
    """This process's environment without any DEVICE_ACCESS_ variable, which would steer the CLI."""
    return {name: value for name, value in os.environ.items() if not name.startswith("DEVICE_ACCESS_")}


@dataclass
class CliUser:
    """One user of the CLI: its own file store under config_dir, and the environment an agent logs in with."""

    label: str
    binary: Path
    config_dir: Path
    transcript: Transcript
    extra_env: dict[str, str] = field(default_factory=dict)

    @property
    def env(self) -> dict[str, str]:
        return (
            clean_environment()
            | {"DEVICE_ACCESS_STORE": "file", "XDG_CONFIG_HOME": str(self.config_dir)}
            | self.extra_env
        )

    def run(
        self, *args: str, stdin: str | None = None, timeout_s: float = CALL_TIMEOUT_S
    ) -> subprocess.CompletedProcess[str]:
        shown = [f"[{self.label}]", "device-access", *args]
        return self.transcript.run(shown, [str(self.binary), *args], env=self.env, stdin=stdin, timeout_s=timeout_s)

    def start(self, *args: str) -> "RunningCall":
        """A call that runs while the test goes on; its stderr can be waited for line by line."""
        return RunningCall(self, list(args))


class RunningCall:
    def __init__(self, user: CliUser, args: list[str]) -> None:
        self.user, self.args = user, args
        self.started_at, self.started = time.strftime("%H:%M:%S"), time.monotonic()
        self.process = subprocess.Popen(
            [str(user.binary), *args],
            env=user.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.stdout_parts: list[str] = []
        self.stderr_lines: list[str] = []
        self.stderr_ended = False
        self.changed = threading.Condition()
        self.readers = [
            threading.Thread(target=self._read_stdout, daemon=True),
            threading.Thread(target=self._read_stderr, daemon=True),
        ]
        for reader in self.readers:
            reader.start()

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        self.stdout_parts.append(self.process.stdout.read())

    def _read_stderr(self) -> None:
        assert self.process.stderr is not None
        for line in self.process.stderr:
            with self.changed:
                self.stderr_lines.append(line)
                self.changed.notify_all()
        with self.changed:
            self.stderr_ended = True
            self.changed.notify_all()

    def wait_for_stderr(self, text: str, limit_s: float) -> str:
        """The first stderr line holding text; AssertionError when none came within limit_s or the call ended."""
        deadline = time.monotonic() + limit_s
        with self.changed:
            while True:
                found = next((line for line in self.stderr_lines if text in line), None)
                if found is not None:
                    return found
                left = deadline - time.monotonic()
                if left <= 0 or self.stderr_ended:
                    raise AssertionError(f"device-access {shlex.join(self.args)} said no {text!r}: {self.stderr_lines}")
                self.changed.wait(left)

    def finish(self, limit_s: float = CALL_TIMEOUT_S) -> subprocess.CompletedProcess[str]:
        try:
            code = self.process.wait(limit_s)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise
        finally:
            for reader in self.readers:
                reader.join(5)
            ended = f"exit {self.process.returncode} in {time.monotonic() - self.started:.2f} s"
            shown = [f"[{self.user.label}]", "device-access", *self.args]
            stdout, stderr = "".join(self.stdout_parts), "".join(self.stderr_lines)
            self.user.transcript.block(self.started_at, shown, None, ended, stdout, stderr)
        return subprocess.CompletedProcess(self.args, code, stdout, stderr)


@dataclass
class Device:
    """A device on this machine: `join --no-service` into directory, then `run` as a child process."""

    name: str
    binary: Path
    directory: Path
    transcript: Transcript
    health_addr: str = field(default_factory=lambda: f"127.0.0.1:{free_port()}")
    process: subprocess.Popen[bytes] | None = None

    @property
    def log_path(self) -> Path:
        return self.directory.with_name(self.directory.name + ".log")

    def command(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        shown = [f"[device {self.name}]", "device-access", *args]
        env = clean_environment()
        return self.transcript.run(shown, [str(self.binary), *args], env=env, stdin=stdin, timeout_s=CALL_TIMEOUT_S)

    def join(self, invite: str) -> subprocess.CompletedProcess[str]:
        args = ["join", "-", "--dir", str(self.directory), "--no-service", "--health-addr", self.health_addr]
        return self.command(*args, stdin=invite + "\n")

    def start(self) -> None:
        """Starts `run --dir`; its log (the node's stderr) goes to log_path."""
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError(f"the node of {self.name} runs already (pid {self.process.pid})")
        with self.log_path.open("ab") as log:
            self.process = subprocess.Popen(
                [str(self.binary), "run", "--dir", str(self.directory)],
                env=clean_environment(),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
            )
        self.transcript.note(f"[device {self.name}] device-access run --dir {self.directory}: pid {self.process.pid}")

    def wait_until_up(self) -> dict[str, Any]:
        """The /health reply once hub_up is true."""
        until(lambda: self.health().get("hub_up") is True, f"{self.name}'s /health says hub_up", NODE_UP_S)
        return self.health()

    def health(self) -> dict[str, Any]:
        """GET /health; {} while nothing answers."""
        try:
            with urllib.request.urlopen(f"http://{self.health_addr}/health", timeout=2) as reply:
                answer: dict[str, Any] = json.load(reply)
                return answer
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            return {}

    def stop(self) -> None:
        """SIGTERM, as a service manager stops the node."""
        self._end(signal.SIGTERM)

    def kill(self) -> None:
        self._end(signal.SIGKILL)

    def _end(self, how: signal.Signals) -> None:
        if self.process is None or self.process.poll() is not None:
            raise RuntimeError(f"the node of {self.name} does not run")
        self.process.send_signal(how)
        code = self.process.wait(NODE_STOP_S)
        self.transcript.note(f"[device {self.name}] {how.name} to pid {self.process.pid}: exit {code}")

    @property
    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def log(self) -> str:
        return self.log_path.read_text() if self.log_path.exists() else ""

    def journal(self) -> list[dict[str, Any]]:
        path = self.directory / "journal.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def login(self) -> dict[str, Any]:
        """login.json: the device's email, password and its session, which the node refreshes."""
        login: dict[str, Any] = json.loads((self.directory / "login.json").read_text())
        return login

    def config(self) -> dict[str, Any]:
        config: dict[str, Any] = json.loads((self.directory / "node.json").read_text())
        return config

    def write_config(self, config: dict[str, Any]) -> None:
        (self.directory / "node.json").write_text(json.dumps(config))
        self.transcript.note(f"[device {self.name}] node.json is now {json.dumps(config)}")


def invite_of(add_line: str) -> str:
    """The invite inside the one line `add` printed."""
    found = INVITE_IN_LINE.search(add_line)
    if found is None:
        raise AssertionError(f"add printed no line with an invite: {add_line!r}")
    return found.group(1)


def login_of(member_add_stdout: str) -> dict[str, str]:
    """DEVICE_ACCESS_EMAIL and DEVICE_ACCESS_PASSWORD from the two lines `member add` prints for a login it made."""
    login = dict(LOGIN_LINE.findall(member_add_stdout))
    if set(login) != {"DEVICE_ACCESS_EMAIL", "DEVICE_ACCESS_PASSWORD"}:
        raise AssertionError(f"member add printed no login: {sorted(login)}")
    return login
