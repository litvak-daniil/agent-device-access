"""The flow test's transcript: every CLI call and every command run on the device, with its output.

Signed blobs (tokens, invites, orders, answers) never reach the file: anything shaped like one is replaced by
`<signed blob>` before it is written. An invite also carries the one-time invite key, so this matters; so does a short
code, which opens the invite (`<short code>`), and a bundle (`<bundle>`). Polls
(`quiet=True`: is the shell back, is the tunnel up, did a log line appear) are counted, not written.
"""

import json
import re
import shlex
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

PROJECT_ROOT = Path(__file__).resolve().parents[2]
# Git ignores it (.gitignore): a transcript names the hosts and paths of the machine that ran it.
TRANSCRIPTS = PROJECT_ROOT / "tests" / "flow" / "transcripts"

SIGNED_BLOB = re.compile(r"[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{40,}")
# A bundle (`device-access pass`) is b64 of JSON that starts with {"v":3,"typ":"bundle": a secret like an API key.
BUNDLE = re.compile(r"eyJ2IjozLCJ0eXAiOiJidW5kbGUi[A-Za-z0-9_-]+")
# A short code (`device-access add`) opens the invite until the device joined.
SHORT_CODE = re.compile(r"\b[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\b")
# A Supabase project's host (`<ref>.supabase.co`, the ref is 20 lowercase letters) names the owner's project.
SUPABASE_HOST = re.compile(r"\b[a-z]{20}\.supabase\.(?:co|in)\b")
# The temporary directory ($TMPDIR on macOS is /var/folders/..., named per user), as given and as resolved.
TEMP_DIRS = sorted({tempfile.gettempdir(), str(Path(tempfile.gettempdir()).resolve())}, key=len, reverse=True)
VM = "device-access-test"


def mask(text: str) -> str:
    """No signed blob, bundle or short code, no path that names the Mac's user or its temporary directory, and no
    Supabase project host reaches the transcript."""
    text = text.replace(str(PROJECT_ROOT), "<repo>")
    for temp_dir in TEMP_DIRS:
        text = text.replace(temp_dir, "<tmp>")
    text = text.replace(str(Path.home()), "~")
    text = SUPABASE_HOST.sub("<project>.supabase.co", text)
    text = SHORT_CODE.sub("<short code>", text)
    return BUNDLE.sub("<bundle>", SIGNED_BLOB.sub("<signed blob>", text))


@dataclass
class Criterion:
    passed: bool
    detail: str


@dataclass
class Transcript:
    path: Path  # write adds .txt and .json
    env: dict[str, str]
    cli: Path  # the device-access binary built for this Mac
    lines: list[str] = field(default_factory=list)
    criteria: dict[str, Criterion] = field(default_factory=dict)
    measured: dict[str, Any] = field(default_factory=dict)
    polls: int = 0

    @classmethod
    def for_run(cls, name: str, env: dict[str, str], cli: Path) -> Self:
        """A VM test run's transcript: tests/flow/transcripts/<the UTC date the run started>/<name>.txt and .json."""
        return cls(TRANSCRIPTS / datetime.now(UTC).date().isoformat() / name, env, cli)

    def device_access(
        self, *args: str, timeout_s: float = 120.0, env: dict[str, str] | None = None, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """The CLI; `env` adds variables for this call only (a user's DEVICE_ACCESS_BUNDLE), `stdin` is what its prompts
        read (login's password and code)."""
        return self._run(["device-access", *args], [str(self.cli), *args], timeout_s, stdin, env)

    def shell(self, line: str, timeout_s: float = 300.0, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        """A shell line on this Mac, as README.md writes it; `stdin` is what a person pastes into it (`use -`)."""
        return self._run([line], ["/bin/sh", "-c", line], timeout_s, stdin)

    def device(
        self, script: str, timeout_s: float = 120.0, *, quiet: bool = False, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """A command in a shell on the device, as its login user (who has sudo), never with a host mount. A quiet
        call is a poll: it is not written, and a timeout is a failed poll (exit -1), not an error."""
        command = ["limactl", "shell", "--workdir", "/", VM, "sh", "-c", script]
        if not quiet:
            return self._run([f"[device {VM}]", script], command, timeout_s, stdin)
        self.polls += 1
        try:
            return subprocess.run(
                command, env=self.env, input=stdin, capture_output=True, text=True, timeout=timeout_s, check=False
            )
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(command, -1, "", "timed out")

    def host(self, *command: str, timeout_s: float = 300.0) -> subprocess.CompletedProcess[str]:
        return self._run(list(command), list(command), timeout_s)

    def note(self, text: str) -> None:
        self.lines.append(f"[{_clock()}] # {mask(text)}")

    def record(self, name: str, passed: bool, detail: str) -> None:
        self.criteria[name] = Criterion(passed, mask(detail))
        self.note(f"{name} {'PASS' if passed else 'FAIL'}: {detail}")

    def write(self, run: int) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.with_suffix(".txt").write_text("\n".join(self.lines) + "\n")
        results = {
            "run": run,
            "criteria": {name: vars(criterion) for name, criterion in self.criteria.items()},
            "measured": self.measured,
            "polls_not_written": self.polls,
        }
        self.path.with_suffix(".json").write_text(json.dumps(results, indent=2) + "\n")

    def write_call(
        self, started_at: str, shown: list[str], stdin: str | None, ended: str, stdout: str, stderr: str
    ) -> None:
        """A call the test drove itself (a Popen it reads and writes), written as the calls of this class are."""
        self._write_command(started_at, shown, stdin)
        self._write_ending(ended, stdout, stderr)

    def _write_command(self, started_at: str, shown: list[str], stdin: str | None) -> None:
        self.lines.append(f"[{started_at}] $ {mask(shlex.join(shown))}")
        if stdin is not None:
            self.lines.append("  stdin:")
            self.lines.extend(f"    {line}" for line in mask(stdin).splitlines())

    def _write_ending(self, ended: str, stdout: str, stderr: str) -> None:
        self.lines.append(f"  {ended}")
        for stream, text in (("stdout", stdout), ("stderr", stderr)):
            if text:
                self.lines.append(f"  {stream}:")
                self.lines.extend(f"    {line}" for line in mask(text).splitlines())

    def _run(
        self,
        shown: list[str],
        command: list[str],
        timeout_s: float,
        stdin: str | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        started = time.monotonic()
        self._write_command(_clock(), shown, stdin)
        try:
            done = subprocess.run(
                command,
                env={**self.env, **(env or {})},
                input=stdin,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
                cwd=PROJECT_ROOT,
            )
        except subprocess.TimeoutExpired:
            self.lines.append(f"  timed out after {timeout_s:.0f} s")
            raise
        self._write_ending(f"exit {done.returncode} in {time.monotonic() - started:.2f} s", done.stdout, done.stderr)
        return done


def _clock() -> str:
    return time.strftime("%H:%M:%S")
