"""The flow tests' transcript: every CLI call and device command with its output and exit, masked, and the line that
replays the run."""

import getpass
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
# Git ignores it (.gitignore): a transcript names the paths of the machine that ran it.
TRANSCRIPTS = PROJECT_ROOT / "tests" / "flow" / "transcripts"

# A JWT (an access token) first: its three parts would read as a signed blob and a stray part.
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
# An order, an answer or an invite: b64(payload) "." b64(signature of 64 bytes).
SIGNED_BLOB = re.compile(r"[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{80,}")
PASSWORD_LINE = re.compile(r"(DEVICE_ACCESS_PASSWORD=)\S+")
# A Supabase project's host (`<ref>.supabase.co`, the ref is 20 lowercase letters) names the owner's project.
SUPABASE_HOST = re.compile(r"\b[a-z]{20}\.supabase\.(?:co|in)\b")
PUBLISHABLE_KEY = re.compile(r"\bsb_publishable_[A-Za-z0-9_-]+")
SECRET_KEY = re.compile(r"\bsb_secret_[A-Za-z0-9_-]+")
# Test addresses end in .invalid (RFC 2606); any other address is a person's.
REAL_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@(?![A-Za-z0-9.-]*\.invalid\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
TEMP_DIRS = sorted({tempfile.gettempdir(), str(Path(tempfile.gettempdir()).resolve())}, key=len, reverse=True)
# info answers with the machine's name, and pytest's temp dir carries the user's: both name a person.
HOSTNAMES = sorted({socket.gethostname(), socket.gethostname().removesuffix(".local")}, key=len, reverse=True)
PYTEST_TEMP = f"pytest-of-{getpass.getuser()}"


def mask(text: str) -> str:
    """The text without tokens, signed blobs, passwords, project hosts, keys, real emails, local paths and names."""
    text = text.replace(str(PROJECT_ROOT), "<repo>")
    for temp_dir in TEMP_DIRS:
        text = text.replace(temp_dir, "<tmp>")
    text = text.replace(str(Path.home()), "~").replace(PYTEST_TEMP, "pytest-of-<user>")
    for hostname in HOSTNAMES:
        text = text.replace(hostname, "<hostname>")
    text = JWT.sub("<jwt>", text)
    text = SIGNED_BLOB.sub("<signed blob>", text)
    text = PASSWORD_LINE.sub(r"\1<password>", text)
    text = SUPABASE_HOST.sub("<project>.supabase.co", text)
    text = PUBLISHABLE_KEY.sub("sb_publishable_<key>", text)
    text = SECRET_KEY.sub("<secret key>", text)
    return REAL_EMAIL.sub("<email>", text)


@dataclass
class Transcript:
    """Lines in the order the calls ended; secrets registered with hide() never reach the file."""

    path: Path
    lines: list[str] = field(default_factory=list)
    secrets: set[str] = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def for_run(cls, name: str, replay: str) -> "Transcript":
        """tests/flow/transcripts/<UTC date>/<UTC time>-<name>.txt, headed by the command that replays the run."""
        now = datetime.now(UTC)
        transcript = cls(TRANSCRIPTS / now.date().isoformat() / f"{now.strftime('%H%M%S')}-{name}.txt")
        transcript.note(f"replay: {replay}")
        return transcript

    def hide(self, secret: str) -> str:
        if secret.strip() == "":
            raise ValueError("an empty secret would hide nothing")
        with self.lock:
            self.secrets.add(secret)
        return secret

    def note(self, text: str) -> None:
        with self.lock:
            self.lines.append(f"[{_clock()}] # {text}")

    def run(
        self,
        shown: list[str],
        command: list[str],
        *,
        env: dict[str, str],
        stdin: str | None = None,
        timeout_s: float,
    ) -> subprocess.CompletedProcess[str]:
        """Runs command and writes shown, stdin, the exit and both outputs as one block when it ends."""
        started_at, started = _clock(), time.monotonic()
        try:
            done = subprocess.run(
                command, env=env, input=stdin, capture_output=True, text=True, timeout=timeout_s, check=False
            )
        except subprocess.TimeoutExpired:
            self.block(started_at, shown, stdin, f"timed out after {timeout_s:.0f} s", "", "")
            raise
        ended = f"exit {done.returncode} in {time.monotonic() - started:.2f} s"
        self.block(started_at, shown, stdin, ended, done.stdout, done.stderr)
        return done

    def block(self, started_at: str, shown: list[str], stdin: str | None, ended: str, stdout: str, stderr: str) -> None:
        lines = [f"[{started_at}] $ {shlex.join(shown)}"]
        if stdin is not None:
            lines += ["  stdin:", *(f"    {line}" for line in stdin.splitlines())]
        lines.append(f"  {ended}")
        for stream, text in (("stdout", stdout), ("stderr", stderr)):
            if text:
                lines += [f"  {stream}:", *(f"    {line}" for line in text.splitlines())]
        with self.lock:
            self.lines.extend(lines)

    def attach(self, title: str, text: str) -> None:
        """A file's text, a node's log say, under a title."""
        with self.lock:
            self.lines.append(f"[{_clock()}] # {title}:")
            self.lines.extend(f"    {line}" for line in text.splitlines())

    def masked(self) -> str:
        with self.lock:
            text = "\n".join(self.lines) + "\n"
            secrets = sorted(self.secrets, key=len, reverse=True)
        for secret in secrets:
            text = text.replace(secret, "<secret>")
        return mask(text)

    def write(self) -> Path:
        """Writes the masked lines; a registered secret that still reached the file is an error."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = self.masked()
        with self.path.open("x") as written:
            written.write(text)
        leaked = sum(secret in text for secret in self.secrets)
        if leaked:
            raise RuntimeError(f"{leaked} registered secret(s) reached {self.path}")
        return self.path


def replay_command(variables: list[str]) -> str:
    """The pytest command of this run, with the environment it reads named, not valued."""
    env = " ".join(f'{name}="${name}"' for name in variables if name in os.environ)
    return f"{env} uv run pytest {shlex.join(sys.argv[1:])}".strip()


def _clock() -> str:
    return time.strftime("%H:%M:%S")
