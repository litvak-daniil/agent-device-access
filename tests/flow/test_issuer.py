"""The pass issuer on Supabase, live: the owner's commands and second factor, add through the issuer, passes by the
owner's rule only, revocation, the import of the Mac's ledger, and an audit that holds every step and no secret.
Stand: the test project of supabase/README.md or a local stack (CONTRIBUTING.md), the public gateways and relays, and
the Lima VM `device-access-test`.

Configuration, all required; a missing one fails the test with its name:
  DEVICE_ACCESS_ISSUER                     the project URL https://<ref>.supabase.co, or http://127.0.0.1:54321 locally
  DEVICE_ACCESS_ISSUER_KEY                 its publishable key (public)
  DEVICE_ACCESS_TEST_SUPABASE_SECRET_FILE  a 0600 file with the project's secret key sb_secret_..., for the test only
  DEVICE_ACCESS_TEST_ADMIN_EMAIL           the admin user, listed in ISSUER_ADMINS
  DEVICE_ACCESS_TEST_ADMIN_PASSWORD_FILE   a 0600 file with the admin's password

Steps, in the order I8, I1 to I6, I9, I7:
  I1  the owner adds device-access-test through the issuer; its devices and audit rows name the node key.
  I2  A's request within his rule gets a pass whose rows hold no seed; 10 execs with it succeed.
  I3  A's request over max_days exits 1 with the 403 that names the member add that would widen his rule.
  I4  B, who has no rule, gets the 403 "you have no rule in this group".
  I5  A cannot revoke the owner's pass: 403, only the owner revokes; nothing revoked.
  I6  the owner revokes A's I2 pass: the device refuses it within 360 s, and A's CLI gets a fresh pass by the rule.
  I7  this run's audit rows hold every step and no secret.
  I8  owner commands work at aal1 until a factor is enrolled, then need aal2; an expired session refreshes once.
  I9  `import` of the Mac's ledger; A's revoke of an imported pass gets 403, the owner's goes through.

Run: uv run pytest -m issuer tests/flow --flow-run 1
"""

import base64
import contextlib
import dataclasses
import functools
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import secrets
import select
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.flow.build import REPO, build, host_platform
from tests.flow.test_flow import DEVICE, EXEC_FAILED, LIVE_PACE_S, run_add
from tests.flow.transcript import SIGNED_BLOB, VM, Transcript, mask
from tests.flow.vm import DownloadServer, Tunnel, purge_device, start_device, until

RUN_COMMAND = "uv run pytest -m issuer tests/flow --flow-run {run}"
LINUX_BINARY = "device-access-linux-arm64"
CI_AGENT = "ci-agent"
RULE_KINDS = ["info", "exec"]
RULE_MAX_DAYS = 2
OVER_RULE_DAYS = 5
# handlers.ts outsideRule and NO_RULE_TEXT; A's rule may not add devices, hence --no-add.
OUTSIDE_RULE = (
    f"{OVER_RULE_DAYS} days (your rule gives up to {RULE_MAX_DAYS}): outside your rule; a pass comes only from your "
    "rule, so ask the owner to widen it: device-access member add <your email> --devices device-access-test --kinds "
    f"info,exec --days {OVER_RULE_DAYS} --no-add"
)
DAY_S = 24 * 60 * 60
EXP_SLACK_S = 120  # the Mac's clock against the Edge Function's
EXECS = 10
REVOCATION_LIMIT_S = 360.0  # OWNER_RECORD_EVERY_S=300 plus a minute
REVOCATION_POLL_S = 5.0
ISSUER_CALL_TIMEOUT_S = 180.0  # over the CLI's issuerTimeout of 160 s, so its own error shows
HTTP_TIMEOUT_S = 30.0
RETURN_ROWS = "return=representation"
FORBIDDEN_FIELD_WORDS = ("seed", "token", "pass")
# Field names that hold a forbidden word and no secret: issuer_import's audit row counts the passes it stored.
NOT_SECRET_FIELDS = frozenset({"passes_stored"})
AUDIT_REASON_CHARS = 200  # handlers.ts shortText
NO_RULE = (
    "you have no rule in this group, so no pass: ask the owner to add you with device-access member add <your email>"
)
SECOND_FACTOR = "the owner's commands need a second factor: run device-access mfa enroll, then log in again"
OWNER_ONLY_REVOKE = "only the owner revokes; device-access logout forgets this machine's passes"  # handlers.ts
MEMBER_REVOKE_REFUSED = f"the issuer answered 403 to POST /revoke: {OWNER_ONLY_REVOKE}"
SESSION_ACCOUNT = "issuer-session"
REFRESH_PATH = "/auth/v1/token?grant_type=refresh_token"
EXPIRED_AGO_S = 3600
RELAYED_HEADERS = ("apikey", "Authorization", "Content-Type")  # every header the CLI sets (cli/issuer.go send)
# The TOTP parameters Supabase Auth checks (internal/api/mfa.go verifyTOTPFactor).
TOTP_STEP_S = 30
TOTP_DIGITS = 6
TOTP_URI_PARAMETERS = {"algorithm": "SHA1", "digits": str(TOTP_DIGITS), "period": str(TOTP_STEP_S)}
TOTP_MARGIN_S = 5  # a step with less left is not typed in: the code may be stale when Auth checks it
NO_CODE_YET = 0
# I9; rev_seq and timestamp_us are the stored owner record's, not the Mac's.
IMPORT_ANSWER = {"applied": False, "revoked_stored": 0, "passes_stored": 1}
GATEWAY_LINE = re.compile(r"^(\S+)  (\d+)  ", re.MULTILINE)  # cli/owner_issuer.go revoke: gateway, status, detail
JTI_TO_REVOKE = re.compile(r"device-access revoke ([0-9a-f]{32})")


@dataclass(frozen=True)
class IssuerSetup:
    url: str
    publishable_key: str
    secret_key: str
    admin_email: str
    admin_password: str


def issuer_setup() -> IssuerSetup:
    url = required("DEVICE_ACCESS_ISSUER").rstrip("/")
    if not url.startswith("https://") and not is_loopback_http(url):
        pytest.fail(
            f"DEVICE_ACCESS_ISSUER {url!r} is not the project URL https://<ref>.supabase.co (http:// only on the "
            "loopback, for a local Supabase)"
        )
    secret_key = owner_only_file_text("DEVICE_ACCESS_TEST_SUPABASE_SECRET_FILE")
    if not secret_key.startswith("sb_secret_"):
        pytest.fail("DEVICE_ACCESS_TEST_SUPABASE_SECRET_FILE does not hold a secret key sb_secret_...")
    return IssuerSetup(
        url=url,
        publishable_key=required("DEVICE_ACCESS_ISSUER_KEY"),
        secret_key=secret_key,
        admin_email=required("DEVICE_ACCESS_TEST_ADMIN_EMAIL"),
        admin_password=owner_only_file_text("DEVICE_ACCESS_TEST_ADMIN_PASSWORD_FILE"),
    )


def is_loopback_http(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1")


def required(variable: str) -> str:
    value = os.environ.get(variable, "")
    if value == "":
        pytest.fail(f"set {variable}: the docstring of tests/flow/test_issuer.py says what it holds")
    return value


def owner_only_file_text(variable: str) -> str:
    path = Path(required(variable))
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode != 0o600:
        pytest.fail(f"{variable} names a file of mode {mode:o}, not 600: chmod 600 it")
    text = path.read_text().strip()
    if text == "":
        pytest.fail(f"{variable} names an empty file")
    return text


@dataclass
class Scrubber:
    """Exact secret values kept out of the transcript, the results and assertion messages; `mask` runs after them."""

    secret_values: dict[str, str] = field(default_factory=dict)  # value -> label
    personal_values: dict[str, str] = field(default_factory=dict)
    code_values: dict[str, str] = field(default_factory=dict)

    def hide_secret(self, label: str, value: str) -> str:
        self.secret_values[nonempty(label, value)] = label
        return value

    def hide_personal(self, label: str, value: str) -> str:
        self.personal_values[nonempty(label, value)] = label
        return value

    def hide_code(self, label: str, code: str) -> str:
        """Six digits also occur in timestamps, so a code is replaced only as a whole word and is not leak-checked."""
        self.code_values[nonempty(label, code)] = label
        return code

    def __call__(self, text: str) -> str:
        hidden = {**self.personal_values, **self.secret_values}
        for value in sorted(hidden, key=len, reverse=True):
            text = text.replace(value, f"<{hidden[value]}>")
        for code, label in self.code_values.items():
            text = re.sub(rf"(?<![0-9A-Za-z]){re.escape(code)}(?![0-9A-Za-z])", f"<{label}>", text)
        return mask(text)


def nonempty(label: str, value: str) -> str:
    if value == "":
        raise ValueError(f"the {label} is empty")
    return value


@dataclass(frozen=True)
class Session:
    access_token: str
    user_id: str


class Project:
    """The test project's Auth admin API, password grant and PostgREST. The secret key goes only in the apikey
    header: as a Bearer token the admin API answers 401 "Invalid API key"."""

    def __init__(self, t: Transcript, scrub: Scrubber, setup: IssuerSetup) -> None:
        self.t, self.scrub, self.setup = t, scrub, setup

    def create_user(self, email: str, password: str) -> str:
        body = {"email": email, "password": password, "email_confirm": True}
        user = self._call("POST", "/auth/v1/admin/users", body, expected=200)
        user_id: str = user["id"]
        return user_id

    def delete_user(self, user_id: str) -> None:
        self._call("DELETE", f"/auth/v1/admin/users/{user_id}", None, expected=200)
        self._call("GET", f"/auth/v1/admin/users/{user_id}", None, expected=404)

    def factor_ids(self, user_id: str) -> list[str]:
        """Every MFA factor of the user, verified or not; Auth answers null for none (a nil Go slice)."""
        path = f"/auth/v1/admin/users/{user_id}/factors"
        factors: list[dict[str, Any]] | None = self._call("GET", path, None, expected=200)
        return [factor["id"] for factor in factors or []]

    def delete_factors(self, user_id: str) -> None:
        for factor_id in self.factor_ids(user_id):
            path = f"/auth/v1/admin/users/{user_id}/factors/{factor_id}"
            self._call("DELETE", path, None, expected=200)
        left = self.factor_ids(user_id)
        if left:
            raise RuntimeError(f"the factors {left} of {user_id} are still there after their delete")

    def password_grant(self, email: str, password: str, who: str) -> Session:
        path, body = "/auth/v1/token?grant_type=password", {"email": email, "password": password}
        status, answer, elapsed = self._send("POST", path, {"apikey": self.setup.publishable_key}, body)
        shown: Any = token_answer_shown(self.scrub, answer, who) if status == 200 else answer
        self._write("POST", path, body, status, elapsed, shown)
        if status != 200:
            raise RuntimeError(f"the password grant of {who} answered {status}: {self.scrub(json.dumps(answer))}")
        return Session(access_token=answer["access_token"], user_id=answer["user"]["id"])

    def select(self, table: str, query: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = self._call("GET", f"/rest/v1/{table}?{query}", None, expected=200)
        return rows

    def insert(self, table: str, row: dict[str, Any]) -> dict[str, Any]:
        stored: list[dict[str, Any]] = self._call("POST", f"/rest/v1/{table}", row, expected=201, prefer=RETURN_ROWS)
        return stored[0]

    def delete(self, table: str, query: str) -> list[dict[str, Any]]:
        deleted: list[dict[str, Any]] = self._call(
            "DELETE", f"/rest/v1/{table}?{query}", None, expected=200, prefer=RETURN_ROWS
        )
        return deleted

    def _call(self, method: str, path: str, body: object, *, expected: int, prefer: str | None = None) -> Any:
        headers = {"apikey": self.setup.secret_key}
        if prefer is not None:
            headers["Prefer"] = prefer
        status, answer, elapsed = self._send(method, path, headers, body)
        self._write(method, path, body, status, elapsed, answer)
        if status != expected:
            raise RuntimeError(f"{method} {path} answered {status}, not {expected}: {self.scrub(json.dumps(answer))}")
        return answer

    def _send(self, method: str, path: str, headers: dict[str, str], body: object) -> tuple[int, Any, float]:
        data = None if body is None else json.dumps(body).encode()
        all_headers = {**headers, "Content-Type": "application/json", "Accept": "application/json"}
        request = urllib.request.Request(self.setup.url + path, data=data, method=method, headers=all_headers)
        started = time.monotonic()
        status: int
        try:
            with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_S) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        elapsed = time.monotonic() - started
        text = raw.decode()
        try:
            answer: Any = json.loads(text) if text else None
        except json.JSONDecodeError as error:
            excerpt = self.scrub(text[:200])
            raise RuntimeError(
                f"{method} {path} answered {status} with a body that is not JSON: {excerpt!r}"
            ) from error
        return status, answer, elapsed

    def _write(self, method: str, path: str, body: object, status: int, elapsed: float, shown: Any) -> None:
        write_http_call(self.t, self.scrub, f"{method} {self.setup.url}{path}", body, status, elapsed, shown)


def write_http_call(
    t: Transcript, scrub: Scrubber, call: str, body: object, status: int, elapsed: float, shown: Any
) -> None:
    t.lines.append(f"[{time.strftime('%H:%M:%S')}] HTTP {call}")
    if body is not None:
        t.lines.append(f"  request: {scrub(json.dumps(body, sort_keys=True))}")
    t.lines.append(f"  status {status} in {elapsed:.2f} s")
    if shown is None:
        return
    t.lines.append("  response:")
    t.lines.extend(f"    {scrub(json.dumps(item, sort_keys=True))}" for item in as_list(shown))


def token_answer_shown(scrub: Scrubber, answer: dict[str, Any], who: str) -> dict[str, Any]:
    """Hides the tokens; of the user only the id is shown, since the rest may carry personal data."""
    scrub.hide_secret(f"access token of {who}", answer["access_token"])
    scrub.hide_secret(f"refresh token of {who}", answer["refresh_token"])
    shown = {key: answer[key] for key in ("access_token", "refresh_token", "expires_in")}
    shown["user"] = {"id": answer["user"]["id"]}
    return shown


@dataclass(frozen=True)
class RelayedCall:
    method: str
    path: str
    status: int


class ProjectRelay:
    """Relays the CLI's own calls from a loopback DEVICE_ACCESS_ISSUER to the project and into the transcript."""

    def __init__(self, t: Transcript, scrub: Scrubber, setup: IssuerSetup) -> None:
        self.t, self.scrub, self.setup = t, scrub, setup
        self.calls: list[RelayedCall] = []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(RelayHandler, self))
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def __enter__(self) -> "ProjectRelay":
        return self

    def __exit__(self, *_: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    def relay(self, method: str, path: str, headers: dict[str, str], body: bytes | None) -> tuple[int, str, bytes]:
        request = urllib.request.Request(self.setup.url + path, data=body, method=method, headers=headers)
        started = time.monotonic()
        try:
            with NO_REDIRECTS.open(request, timeout=ISSUER_CALL_TIMEOUT_S) as response:
                status, content_type, raw = response.status, response.headers.get("Content-Type", ""), response.read()
        except urllib.error.HTTPError as error:
            status, content_type, raw = error.code, error.headers.get("Content-Type", ""), error.read()
        elapsed = time.monotonic() - started
        self.calls.append(RelayedCall(method, path, status))
        sent = None if body is None else self._shown_json(body)
        if isinstance(sent, dict) and "refresh_token" in sent:
            self.scrub.hide_secret("refresh token of the owner's CLI", sent["refresh_token"])
        shown = self._shown_json(raw)
        if path.startswith("/auth/v1/token?") and status == 200 and isinstance(shown, dict):
            shown = token_answer_shown(self.scrub, shown, "the owner's CLI")
        call = f"{method} {self.setup.url}{path} (sent by the CLI, relayed)"
        write_http_call(self.t, self.scrub, call, sent, status, elapsed, shown)
        return status, content_type, raw

    @staticmethod
    def _shown_json(raw: bytes) -> Any:
        if raw == b"":
            return None
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return f"({len(raw)} bytes that are not JSON)"


class RelayHandler(http.server.BaseHTTPRequestHandler):
    def __init__(self, relay: ProjectRelay, *args: Any) -> None:
        self.relay = relay
        super().__init__(*args)

    def do_GET(self) -> None:
        self._relay()

    def do_POST(self) -> None:
        self._relay()

    def _relay(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else None
        headers = {name: value for name in RELAYED_HEADERS if (value := self.headers.get(name)) is not None}
        status, content_type, raw = self.relay.relay(self.command, self.path, headers, body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:
        return


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


NO_REDIRECTS = urllib.request.build_opener(NoRedirect)


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


@dataclass(frozen=True)
class User:
    email: str
    user_id: str
    access_token: str
    config_dir: Path

    def env(self) -> dict[str, str]:
        return {"XDG_CONFIG_HOME": str(self.config_dir), "DEVICE_ACCESS_ISSUER_TOKEN": self.access_token}


@dataclass
class IssuerRun:
    t: Transcript
    project: Project
    scrub: Scrubber
    download: DownloadServer
    workdir: Path
    admin_id: str
    audit_after: int  # the largest audit id before the run: this run's rows have larger ones
    a: User
    b: User
    rule_sub: str
    node_key: str = ""
    jtis: dict[str, str] = field(default_factory=dict)

    def owner(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self.t.device_access(*args, timeout_s=ISSUER_CALL_TIMEOUT_S)

    def as_user(self, user: User, *args: str) -> subprocess.CompletedProcess[str]:
        return self.t.device_access(*args, timeout_s=ISSUER_CALL_TIMEOUT_S, env=user.env())

    def order(self, user: User, *args: str) -> subprocess.CompletedProcess[str]:
        time.sleep(LIVE_PACE_S)
        return self.as_user(user, *args)

    def a_with_i2_pass(self) -> User:
        return dataclasses.replace(self.a, config_dir=self.workdir / "a-with-i2-pass")

    def order_without_issuer(self, user: User, *args: str) -> subprocess.CompletedProcess[str]:
        """An order in local mode: the CLI sends its stored pass without asking the issuer whether it is live."""
        time.sleep(LIVE_PACE_S)
        return self.t.device_access(
            *args, timeout_s=ISSUER_CALL_TIMEOUT_S, env={**user.env(), "DEVICE_ACCESS_ISSUER": ""}
        )

    def audit_rows(self) -> list[dict[str, Any]]:
        people = ",".join((self.admin_id, self.a.user_id, self.b.user_id))
        return self.project.select("audit", f"select=*&id=gt.{self.audit_after}&user_id=in.({people})&order=id.asc")

    def pass_rows(self, query: str) -> list[dict[str, Any]]:
        return self.project.select("passes", f"select=*&{query}")

    def grant_rows(self) -> list[dict[str, Any]]:
        return [row for row in self.audit_rows() if row["action"] == "grant"]


@pytest.mark.issuer
def test_issuer(request: pytest.FixtureRequest) -> None:
    run_number: int | None = request.config.getoption("--flow-run")
    if run_number is None:
        pytest.fail(f"give the run number: {RUN_COMMAND.format(run=1)}")
    setup = issuer_setup()
    scrub = Scrubber()
    scrub.hide_secret("secret key", setup.secret_key)
    scrub.hide_secret("admin password", setup.admin_password)
    scrub.hide_personal("admin email", setup.admin_email)
    cli = build(*host_platform(), f"issuer-run{run_number}")
    build("linux", "arm64", f"issuer-run{run_number}")
    workdir = Path(tempfile.mkdtemp(prefix="device-access-issuer-"))
    t = Transcript.for_run(f"issuer-run{run_number}", owner_environment(workdir / "owner", setup), cli)
    t.note(f"issuer run {run_number}; replay: {RUN_COMMAND.format(run=run_number)}; project {setup.url}")
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(write_transcript, t, scrub, run_number)
        cleanup.callback(shutil.rmtree, workdir, ignore_errors=True)
        cleanup.callback(t.host, "limactl", "stop", VM)
        download = DownloadServer()
        cleanup.callback(download.close)
        tunnel = Tunnel(t, [download.port])
        cleanup.callback(tunnel.stop)
        run = prepare(t, scrub, setup, download, workdir, cleanup)
        start_device(t)
        cleanup.callback(purge_device, t)
        tunnel.start()
        for step in (i1_add, i2_rule_grant, i3_outside_rule, i4_no_rule, i5_owner_only, i6_revoke, i9_import, i7_audit):
            step(run)
    failed = {name: c.detail for name, c in t.criteria.items() if not c.passed}
    assert not failed and len(t.criteria) == 9, f"failed {failed}; recorded {sorted(t.criteria)}"


def owner_environment(config_dir: Path, setup: IssuerSetup) -> dict[str, str]:
    config_dir.mkdir()
    return {
        "HOME": str(Path.home()),
        "PATH": os.environ["PATH"],
        "XDG_CONFIG_HOME": str(config_dir),
        "DEVICE_ACCESS_STORE": "file",
        "DEVICE_ACCESS_ISSUER": setup.url,
        "DEVICE_ACCESS_ISSUER_KEY": setup.publishable_key,
    }


def prepare(
    t: Transcript,
    scrub: Scrubber,
    setup: IssuerSetup,
    download: DownloadServer,
    workdir: Path,
    cleanup: contextlib.ExitStack,
) -> IssuerRun:
    """The stand's setup, before the VM starts so that a broken stand fails in a minute."""
    project = Project(t, scrub, setup)
    admin = project.password_grant(setup.admin_email, setup.admin_password, "admin")
    project.delete_factors(admin.user_id)
    cleanup.callback(project.delete_factors, admin.user_id)
    last = project.select("audit", "select=id&order=id.desc&limit=1")
    audit_after: int = last[0]["id"] if last else 0
    i8_owner_login(t, scrub, setup, project, admin)
    tag = secrets.token_hex(4)
    a = new_user(project, scrub, cleanup, workdir, "a", tag)
    b = new_user(project, scrub, cleanup, workdir, "b", tag)
    rule_sub = f"issuer-test-{tag}"
    add_rule(project, cleanup, a, rule_sub)
    t.note(f"A {a.email} ({a.user_id}), rule sub {rule_sub}; B {b.email} ({b.user_id}); audit ids above {audit_after}")
    return IssuerRun(t, project, scrub, download, workdir, admin.user_id, audit_after, a, b, rule_sub)


def new_user(
    project: Project, scrub: Scrubber, cleanup: contextlib.ExitStack, workdir: Path, name: str, tag: str
) -> User:
    email = f"device-access-{name}-{tag}@example.com"
    password = scrub.hide_secret(f"password of {name.upper()}", secrets.token_urlsafe(24))
    user_id = project.create_user(email, password)
    cleanup.callback(project.delete_user, user_id)
    session = project.password_grant(email, password, name.upper())
    config_dir = workdir / name
    config_dir.mkdir()
    return User(email=email, user_id=user_id, access_token=session.access_token, config_dir=config_dir)


def add_rule(project: Project, cleanup: contextlib.ExitStack, user: User, sub: str) -> None:
    wanted = {
        "user_id": user.user_id,
        "sub": sub,
        "devices": [DEVICE],
        "kinds": RULE_KINDS,
        "max_days": RULE_MAX_DAYS,
        "note": "tests/flow/test_issuer.py",
    }
    stored = project.insert("rules", wanted)
    cleanup.callback(remove_rule, project, user.user_id)
    if any(stored[key] != value for key, value in wanted.items()):
        raise RuntimeError(f"the rules row reads back as {stored}, not {wanted}")


def remove_rule(project: Project, user_id: str) -> None:
    project.delete("rules", f"user_id=eq.{user_id}")
    if project.select("rules", f"select=user_id&user_id=eq.{user_id}"):
        raise RuntimeError(f"the rules row of {user_id} is still there after its delete")


def i8_owner_login(t: Transcript, scrub: Scrubber, setup: IssuerSetup, project: Project, admin: Session) -> None:
    """Once a factor is verified Auth ends the admin's aal1 sessions, so the refusal takes a new one."""
    no_factor = t.device_access(
        "member", "list", timeout_s=ISSUER_CALL_TIMEOUT_S, env={"DEVICE_ACCESS_ISSUER_TOKEN": admin.access_token}
    )
    first = owner_login(t, setup, f"{setup.admin_password}\n")
    first_session = stored_session(t, scrub) if first.returncode == 0 else "-"
    enrolled = enroll_factor(t, scrub)
    with_factor = project.password_grant(setup.admin_email, setup.admin_password, "admin with a factor")
    aal1 = t.device_access(
        "member", "list", timeout_s=ISSUER_CALL_TIMEOUT_S, env={"DEVICE_ACCESS_ISSUER_TOKEN": with_factor.access_token}
    )
    refused = aal1.returncode == 1 and f"the issuer answered 403 to GET /members: {SECOND_FACTOR}" in aal1.stderr
    code_time = typing_step(enrolled.step) * TOTP_STEP_S
    code = scrub.hide_code("code typed into the second login", totp(enrolled.key, code_time))
    second = owner_login(t, setup, f"{setup.admin_password}\n{code}\n")
    second_session = stored_session(t, scrub) if second.returncode == 0 else "-"
    refresh = refresh_expired_session(t, scrub, setup)
    ok = no_factor.returncode == 0 and first.returncode == 0 and first_session == f"aal1 of {admin.user_id}"
    ok = ok and enrolled.done.returncode == 0 and enrolled.uri_names_the_secret and refused
    ok = ok and second.returncode == 0 and second_session == f"aal2 of {admin.user_id}"
    ok = ok and refresh.listed.returncode == 0 and refresh.refreshes == [RelayedCall("POST", REFRESH_PATH, 200)]
    ok = ok and refresh.session == f"aal2 of {admin.user_id}" and refresh.renewed
    t.record(
        "I8",
        ok,
        f"member list with the aal1 session and no factor exit {no_factor.returncode}; login exit {first.returncode}, "
        f"stored session {first_session}; mfa enroll exit {enrolled.done.returncode}, otpauth URI of SHA1, 6 digits, "
        f"30 s naming the printed secret: {enrolled.uri_names_the_secret}; member list with a new aal1 session exit "
        f"{aal1.returncode}, refused 403 second factor: {refused}; login with a code of a "
        f"later step exit {second.returncode}, stored session {second_session}; member list with the stored session "
        f"made to look expired exit {refresh.listed.returncode}, refresh grants relayed {refresh.refreshes}, stored "
        f"session {refresh.session}, another access token and expires_at in the future: {refresh.renewed}",
    )
    assert ok, "I8 failed; no owner call can run: is the admin in ISSUER_ADMINS, is TOTP on?"


def owner_login(t: Transcript, setup: IssuerSetup, stdin: str) -> subprocess.CompletedProcess[str]:
    args = ("login", "--password", "--email", setup.admin_email)
    try:
        return t.device_access(*args, timeout_s=ISSUER_CALL_TIMEOUT_S, stdin=stdin)
    except subprocess.TimeoutExpired:
        # Its message names the command and so the admin's email.
        raise RuntimeError(f"login ran over {ISSUER_CALL_TIMEOUT_S:.0f} s; the transcript has the call") from None


def stored_session(t: Transcript, scrub: Scrubber) -> str:
    session = json.loads(unb64(store_item(owner_config_dir(t), SESSION_ACCOUNT)))
    scrub.hide_secret("access token of the owner's CLI", session["access_token"])
    scrub.hide_secret("refresh token of the owner's CLI", session["refresh_token"])
    claims = json.loads(unb64(session["access_token"].split(".")[1]))
    return f"{claims['aal']} of {claims['sub']}"


def owner_config_dir(t: Transcript) -> Path:
    return Path(t.env["XDG_CONFIG_HOME"])


@dataclass(frozen=True)
class Refresh:
    listed: subprocess.CompletedProcess[str]
    refreshes: list[RelayedCall]
    session: str
    renewed: bool


def refresh_expired_session(t: Transcript, scrub: Scrubber, setup: IssuerSetup) -> Refresh:
    config_dir = owner_config_dir(t)
    before = json.loads(unb64(store_item(config_dir, SESSION_ACCOUNT)))
    expired_at = int(time.time()) - EXPIRED_AGO_S
    # As writeJSON (cli/owner.go) writes an item: b64 of the compact JSON.
    expired = json.dumps({**before, "expires_at": expired_at}, separators=(",", ":"))
    write_store_item(config_dir, SESSION_ACCOUNT, b64(expired.encode()))
    t.note(f"I8: the stored session's expires_at set to {expired_at}, {EXPIRED_AGO_S} s ago")
    with ProjectRelay(t, scrub, setup) as relay:
        listed = t.device_access(
            "member", "list", timeout_s=ISSUER_CALL_TIMEOUT_S, env={"DEVICE_ACCESS_ISSUER": relay.url}
        )
    refreshes = [call for call in relay.calls if call.path == REFRESH_PATH]
    session = stored_session(t, scrub) if listed.returncode == 0 else "-"
    after = json.loads(unb64(store_item(config_dir, SESSION_ACCOUNT)))
    renewed = after["access_token"] != before["access_token"] and after["expires_at"] > time.time()
    return Refresh(listed, refreshes, session, renewed)


@dataclass(frozen=True)
class EnrolledFactor:
    done: subprocess.CompletedProcess[str]
    key: bytes
    step: int
    uri_names_the_secret: bool


def enroll_factor(t: Transcript, scrub: Scrubber) -> EnrolledFactor:
    args = ["mfa", "enroll"]
    started_at, started = time.strftime("%H:%M:%S"), time.monotonic()
    with subprocess.Popen(
        [str(t.cli), *args],
        env=t.env,
        cwd=REPO,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        printed = printed_lines(process, 2, ISSUER_CALL_TIMEOUT_S)
        lines = printed.splitlines()
        for line in lines:  # the otpauth URI or the secret: hide it before any check
            if line.strip():
                scrub.hide_secret("mfa enroll output line", line)
        if len(lines) != 2:
            process.kill()
            rest, errors = process.communicate()
            ended = f"killed after {time.monotonic() - started:.2f} s: it printed {len(lines)} lines, not 2"
            t.write_call(started_at, ["device-access", *args], None, ended, printed + rest, errors)
            pytest.fail(scrub(f"mfa enroll printed no otpauth URI and secret: {errors.strip()}"))
        uri = scrub.hide_secret("otpauth URI", lines[0])
        secret = scrub.hide_secret("TOTP secret", lines[1])
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
        step = typing_step(NO_CODE_YET)
        code = scrub.hide_code("code typed into mfa enroll", totp(key, step * TOTP_STEP_S))
        try:
            rest, errors = process.communicate(f"{code}\n", timeout=ISSUER_CALL_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            process.kill()
            rest, errors = process.communicate()
            ended = f"killed: no end within {ISSUER_CALL_TIMEOUT_S:.0f} s after the code"
            t.write_call(started_at, ["device-access", *args], f"{code}\n", ended, printed + rest, errors)
            pytest.fail(scrub(f"mfa enroll did not end after the code: {errors.strip()}"))
    ended = f"exit {process.returncode} in {time.monotonic() - started:.2f} s"
    t.write_call(started_at, ["device-access", *args], f"{code}\n", ended, printed + rest, errors)
    done = subprocess.CompletedProcess(process.args, process.returncode, printed + rest, errors)
    return EnrolledFactor(done, key, step, is_totp_uri_of(uri, secret))


def printed_lines(process: subprocess.Popen[str], count: int, timeout_s: float) -> str:
    """Reads the pipe's descriptor, not the stream: communicate() would miss what a readline buffered."""
    assert process.stdout is not None
    deadline = time.monotonic() + timeout_s
    printed = b""
    while printed.count(b"\n") < count:
        left_s = deadline - time.monotonic()
        if left_s <= 0 or not select.select([process.stdout], [], [], left_s)[0]:
            break
        chunk = os.read(process.stdout.fileno(), 4096)
        if chunk == b"":
            break
        printed += chunk
    return printed.decode()


def is_totp_uri_of(uri: str, secret: str) -> bool:
    parts = urllib.parse.urlsplit(uri)
    query = dict(urllib.parse.parse_qsl(parts.query))
    wanted = {"secret": secret, **TOTP_URI_PARAMETERS}
    return parts.scheme == "otpauth" and parts.netloc == "totp" and {key: query.get(key) for key in wanted} == wanted


def totp(key: bytes, unix_time: int, digits: int = TOTP_DIGITS) -> str:
    """RFC 6238 TOTP: HMAC-SHA-1, T0 = 0, 30 s steps, dynamically truncated to `digits` digits."""
    digest = hmac.new(key, struct.pack(">Q", unix_time // TOTP_STEP_S), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number: int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def typing_step(last_step: int) -> int:
    while True:
        now = time.time()
        step = int(now // TOTP_STEP_S)
        left_s = (step + 1) * TOTP_STEP_S - now
        if step > last_step and left_s > TOTP_MARGIN_S:
            return step
        time.sleep(left_s)


def write_transcript(t: Transcript, scrub: Scrubber, run_number: int) -> None:
    t.lines = [scrub(line) for line in t.lines]
    for criterion in t.criteria.values():
        criterion.detail = scrub(criterion.detail)
    t.write(run_number)


def i1_add(run: IssuerRun) -> None:
    t = run.t
    started = time.monotonic()
    typed, _, added = run_add(t, ["add", DEVICE, "--download-url", run.download.url(LINUX_BINARY), "--wait", "10m"])
    t.measured["add_wall_s"] = round(time.monotonic() - started, 2)
    t.device("rm -f ~/d")
    joined = re.search(r"node key (\S+);", typed[1].stdout)
    key = joined[1] if joined else ""
    registered = f"registered {DEVICE} in the issuer: node key {key}" in added
    ready = added.startswith("exit 0") and f"{DEVICE} is ready: node key {key}" in added
    devices = run.project.select("devices", f"select=name,node_key&name=eq.{DEVICE}")
    audit = run.audit_rows()
    invite_row = any(row["action"] == "sign_invite" and is_admin_on_device(run, row) for row in audit)
    device_row = any(
        row["action"] == "device" and is_admin_on_device(run, row) and row["detail"]["key"] == key for row in audit
    )
    ok = all(line.returncode == 0 for line in typed) and joined is not None and registered and ready
    ok = ok and devices == [{"name": DEVICE, "node_key": key}] and invite_row and device_row
    t.record(
        "I1",
        ok,
        f"lines exit {[line.returncode for line in typed]}; node key {key}; registered: {registered}; ready: {ready}; "
        f"devices row {devices}; audit sign_invite {invite_row}, device {device_row}",
    )
    assert ok, "I1 failed; nothing after it can run"
    run.node_key = key


def is_admin_on_device(run: IssuerRun, row: dict[str, Any]) -> bool:
    by_admin: bool = row["user_id"] == run.admin_id and row["detail"]["name"] == DEVICE
    return by_admin


def i2_rule_grant(run: IssuerRun) -> None:
    t, a = run.t, run.a
    made = run.as_user(a, "request", DEVICE, "--kinds", "info,exec", "--days", "1")
    jti = granted_jti(run, made)
    run.jtis["I2"] = jti
    seed = run.scrub.hide_secret("seed of A", store_item(a.config_dir, "request-key"))
    shutil.copytree(a.config_dir, run.a_with_i2_pass().config_dir)
    rows = run.pass_rows(f"jti=eq.{jti}")
    grants = [row for row in run.grant_rows() if row["detail"]["jti"] == jti]
    row_ok = len(rows) == 1 and rows[0]["sender_key"] == public_key_of(seed) and rows[0]["user_id"] == a.user_id
    row_ok = row_ok and rows[0]["sub"] == run.rule_sub and rows[0]["hosts"] == [{"name": DEVICE, "key": run.node_key}]
    via = [row["detail"]["via"] for row in grants]
    traces = [finding for row in rows + grants for finding in leaks(row, {seed: "seed of A"})]
    answers = [run.order(a, "exec", DEVICE, "--", f"echo ok-{i}") for i in range(1, EXECS + 1)]
    worked = [i for i, done in enumerate(answers, 1) if done.returncode == 0 and done.stdout.strip() == f"ok-{i}"]
    ok = made.returncode == 0 and jti != "" and row_ok and via == ["rule"] and traces == [] and len(worked) == EXECS
    t.record(
        "I2",
        ok,
        f"request exit {made.returncode}, jti {jti!r}; passes row has A's key, sub and K: {row_ok}; grant via {via}; "
        f"seed traces {traces}; exec printed ok-<i> {len(worked)} of {EXECS}",
    )


def granted_jti(run: IssuerRun, made: subprocess.CompletedProcess[str]) -> str:
    line = re.search(rf"^pass of {re.escape(run.rule_sub)}: jti ([0-9a-f]{{32}}), expires ", made.stdout, re.MULTILINE)
    return line[1] if line else ""


def store_path(config_dir: Path, account: str) -> Path:
    """cli/store.go fileStore's path of an item, ':' written as '_'."""
    return config_dir / "device-access" / "secrets" / account.replace(":", "_")


def store_item(config_dir: Path, account: str) -> str:
    return store_path(config_dir, account).read_text().strip()


def write_store_item(config_dir: Path, account: str, value: str) -> None:
    path = store_path(config_dir, account)
    path.write_text(value + "\n")
    path.chmod(0o600)


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def public_key_of(seed: str) -> str:
    return b64(Ed25519PrivateKey.from_private_bytes(unb64(seed)).public_key().public_bytes_raw())


def i3_outside_rule(run: IssuerRun) -> None:
    t, a = run.t, run.a
    asked = run.as_user(a, "request", DEVICE, "--kinds", "info,exec", "--days", str(OVER_RULE_DAYS))
    refused = asked.returncode == 1 and asked.stdout == ""
    refused = refused and f"the issuer answered 403 to POST /pass: {OUTSIDE_RULE}" in asked.stderr
    a_jtis = {row["jti"] for row in run.pass_rows(f"user_id=eq.{a.user_id}")}
    ok = refused and a_jtis == {run.jtis["I2"]}
    t.record(
        "I3",
        ok,
        f"request over max_days exit {asked.returncode}, stdout {asked.stdout!r}, refused 403 naming the member add "
        f"that widens the rule: {refused}; A's passes are I2's only: {a_jtis == {run.jtis['I2']}}",
    )


def i4_no_rule(run: IssuerRun) -> None:
    b = run.b
    asked = run.as_user(b, "request", DEVICE, "--kinds", "info", "--days", "1")
    run.scrub.hide_secret("seed of B", store_item(b.config_dir, "request-key"))
    refused = asked.returncode == 1 and f"the issuer answered 403 to POST /pass: {NO_RULE}" in asked.stderr
    b_passes = run.pass_rows(f"user_id=eq.{b.user_id}")
    ok = refused and b_passes == []
    run.t.record(
        "I4",
        ok,
        f"request exit {asked.returncode}, refused 403 no rule: {refused}; B's passes {len(b_passes)}",
    )


def i5_owner_only(run: IssuerRun) -> None:
    made = run.owner("pass", CI_AGENT, "--devices", DEVICE, "--kinds", "info", "--days", "1")
    revoke_line = JTI_TO_REVOKE.search(made.stderr)
    jti = revoke_line[1] if revoke_line else ""
    run.jtis[CI_AGENT] = jti
    if made.returncode == 0:
        hide_bundle(run.scrub, CI_AGENT, made.stdout)
    attempt = run.as_user(run.a, "revoke", jti)
    refused = attempt.returncode == 1 and MEMBER_REVOKE_REFUSED in attempt.stderr
    rows = run.pass_rows(f"jti=eq.{jti}")
    untouched = len(rows) == 1 and rows[0]["revoked_at"] is None
    untouched = untouched and rows[0]["user_id"] == run.admin_id and rows[0]["sub"] == CI_AGENT
    revocations = [row for row in run.audit_rows() if row["action"] in ("revoke", "publish")]
    named = [row["action"] for row in revocations if row["detail"].get("jti") == jti]
    ok = made.returncode == 0 and jti != "" and refused and untouched and named == []
    run.t.record(
        "I5",
        ok,
        f"owner's pass exit {made.returncode}, jti {jti!r}; A's revoke exit {attempt.returncode}, refused 403 owner "
        f"only: {refused}; the pass is the owner's and not revoked: {untouched}; revoke or publish rows naming it "
        f"{named}",
    )


def hide_bundle(scrub: Scrubber, user: str, bundle: str) -> None:
    content: dict[str, Any] = json.loads(unb64(bundle.strip()))
    scrub.hide_secret(f"seed of {user}", content["seed"])
    scrub.hide_secret(f"pass of {user}", content["pass"])


def i6_revoke(run: IssuerRun) -> None:
    t, a = run.t, run.a
    jti = run.jtis["I2"]
    revoked = run.owner("revoke", jti)
    said = revoked.returncode == 0 and f"revoked {jti}; the issuer published owner record rev_seq" in revoked.stderr
    rows = run.pass_rows(f"jti=eq.{jti}")
    marked = len(rows) == 1 and rows[0]["revoked_at"] is not None and rows[0]["revoked_by"] == run.admin_id
    old_pass = run.a_with_i2_pass()

    def refused_as_revoked() -> bool:
        done = run.order_without_issuer(old_pass, "exec", DEVICE, "--", "true")
        return done.returncode == EXEC_FAILED and "token revoked" in done.stderr

    refused_s = until(refused_as_revoked, REVOCATION_LIMIT_S, REVOCATION_POLL_S) if revoked.returncode == 0 else None
    t.measured["revoked_pass_refused_after_s"] = refused_s
    t.note(f"exec with the revoked pass of I2 refused 'token revoked' {refused_s} s after the revoke returned")
    t.device("journalctl -u device-access-node --no-pager -o short-iso | grep 'board: owner record'; true")
    still = run.order(a, "exec", DEVICE, "--", "echo still-ok")
    replaced = (
        f"got a pass of {run.rule_sub} by your rule through the issuer (the issuer no longer lists it as live: it was "
        "revoked)" in still.stderr
    )
    still_ok = still.returncode == 0 and still.stdout.strip() == "still-ok" and replaced
    fresh = [row["jti"] for row in run.pass_rows(f"user_id=eq.{a.user_id}&revoked_at=is.null")]
    run.jtis["I6"] = fresh[0] if len(fresh) == 1 else ""
    in_time = refused_s is not None and refused_s <= REVOCATION_LIMIT_S
    read_back = read_back_gateways(run, run.admin_id, jti)
    ok = said and marked and in_time and still_ok and len(fresh) == 1 and read_back != []
    t.record(
        "I6",
        ok,
        f"the owner's revoke exit {revoked.returncode}, said the published rev_seq: {said}; passes row revoked by the "
        f"admin: {marked}; "
        f"refused 'token revoked' after {refused_s} s (limit {REVOCATION_LIMIT_S:.0f}); A's exec exit "
        f"{still.returncode}, still-ok after a fresh pass by the rule: {still_ok}; A's live passes now {len(fresh)}; "
        f"gateways that read back the published timestamp (audit) {read_back}",
    )


def read_back_gateways(run: IssuerRun, user_id: str, jti: str) -> list[str]:
    """The gateways whose read-back in the audit's publish row matches its timestamp_us (handlers.ts revokeRoute)."""
    published = [
        row["detail"]
        for row in run.audit_rows()
        if row["action"] == "publish" and row["user_id"] == user_id and row["detail"]["jti"] == jti
    ]
    return [
        read["gateway"]
        for detail in published
        for read in detail["read_back"]
        if read["timestampUs"] == detail["timestamp_us"]
    ]


def i9_import(run: IssuerRun) -> None:
    t, owner_dir = run.t, owner_config_dir(run.t)
    jti = secrets.token_hex(16)
    run.jtis["I9"] = jti
    exp = int(time.time()) + DAY_S
    mac_record = {"rev_seq": 0, "timestamp_us": 1, "revoked": {}}
    write_store_item(owner_dir, "passes", b64(json.dumps({jti: exp}).encode()))
    write_store_item(owner_dir, "revocations", b64(json.dumps(mac_record).encode()))
    imported = run.owner("import")
    answer: dict[str, Any] = json.loads(imported.stdout) if imported.returncode == 0 else {}
    stored = {key: answer.get(key) for key in IMPORT_ANSWER}
    before = run.project.select("imported_passes", f"select=*&jti=eq.{jti}")
    kept = len(before) == 1 and before[0]["exp"] == exp and before[0]["revoked_at"] is None
    attempt = run.as_user(run.a, "revoke", jti)
    refused = attempt.returncode == 1 and MEMBER_REVOKE_REFUSED in attempt.stderr
    revoked = run.owner("revoke", jti)
    answered = [(gateway, int(status)) for gateway, status in GATEWAY_LINE.findall(revoked.stdout)]
    after = run.project.select("imported_passes", f"select=*&jti=eq.{jti}")
    marked = len(after) == 1 and after[0]["revoked_at"] is not None and after[0]["revoked_by"] == run.admin_id
    read_back = read_back_gateways(run, run.admin_id, jti)
    ok = imported.returncode == 0 and stored == IMPORT_ANSWER and kept and refused
    ok = ok and revoked.returncode == 0 and marked and read_back != []
    t.record(
        "I9",
        ok,
        f"import exit {imported.returncode}, answer {stored}; imported_passes row of {jti} with its exp, not revoked: "
        f"{kept}; A's revoke exit {attempt.returncode}, refused 403 owner only: {refused}; the owner's revoke exit "
        f"{revoked.returncode}, gateways {answered}; the row revoked by the admin: {marked}; gateways that read back "
        f"the published timestamp (audit) {read_back}",
    )


@dataclass(frozen=True)
class ExpectedRow:
    label: str
    action: str
    user_id: str
    detail: dict[str, Any]

    def matches(self, row: dict[str, Any]) -> bool:
        detail = row["detail"]
        return (
            row["action"] == self.action
            and row["user_id"] == self.user_id
            and all(key in detail and detail[key] == value for key, value in self.detail.items())
        )


def i7_audit(run: IssuerRun) -> None:
    rows = run.audit_rows()
    admin, a, b = run.admin_id, run.a.user_id, run.b.user_id
    jti2, jti6, ci_jti, imported_jti = run.jtis["I2"], run.jtis["I6"], run.jtis[CI_AGENT], run.jtis["I9"]
    imported = {"rev_seq": 0, "timestamp_us": 1, **IMPORT_ANSWER}
    a_revoke_refused = ExpectedRow(
        "refuse of A's revokes (I5, I9)", "refuse", a, {"route": "/revoke", "status": 403, "reason": OWNER_ONLY_REVOKE}
    )
    expected = [
        ExpectedRow("grant via rule (I2)", "grant", a, {"jti": jti2, "via": "rule"}),
        ExpectedRow("grant via rule of the fresh pass (I6)", "grant", a, {"jti": jti6, "via": "rule"}),
        ExpectedRow("grant via owner (I5)", "grant", admin, {"jti": ci_jti, "via": "owner", "sub": CI_AGENT}),
        ExpectedRow("revoke (I6)", "revoke", admin, {"jti": jti2, "by_owner": True}),
        ExpectedRow("publish (I6)", "publish", admin, {"jti": jti2, "by_owner": True}),
        ExpectedRow("sign_invite (I1)", "sign_invite", admin, {"name": DEVICE}),
        ExpectedRow("device (I1)", "device", admin, {"name": DEVICE, "key": run.node_key}),
        # The audit keeps a refusal's reason cut to 200 characters (handlers.ts shortText); OUTSIDE_RULE is longer.
        ExpectedRow(
            "refuse outside the rule (I3)",
            "refuse",
            a,
            {"route": "/pass", "status": 403, "reason": OUTSIDE_RULE[:AUDIT_REASON_CHARS] + "..."},
        ),
        ExpectedRow("refuse without a rule (I4)", "refuse", b, {"route": "/pass", "status": 403, "reason": NO_RULE}),
        a_revoke_refused,
        ExpectedRow(
            "refuse without a second factor (I8)",
            "refuse",
            admin,
            {"route": "/members", "status": 403, "reason": SECOND_FACTOR},
        ),
        ExpectedRow("import (I9)", "import", admin, imported),
        ExpectedRow("revoke (I9)", "revoke", admin, {"jti": imported_jti, "by_owner": True}),
        ExpectedRow("publish (I9)", "publish", admin, {"jti": imported_jti, "by_owner": True}),
    ]
    missing = [row.label for row in expected if not any(row.matches(audit) for audit in rows)]
    a_revokes_refused = sum(1 for row in rows if a_revoke_refused.matches(row))
    leaked = [(row["id"], finding) for row in rows for finding in leaks(row, run.scrub.secret_values)]
    run.t.record(
        "I7",
        missing == [] and a_revokes_refused == 2 and leaked == [],
        f"{len(rows)} audit rows of this run, actions {sorted({row['action'] for row in rows})}; missing {missing}; "
        f"A's revokes refused (I5, I9) {a_revokes_refused} of 2; seeds, tokens or passes in rows {leaked}",
    )


def leaks(row: dict[str, Any], secret_values: dict[str, str]) -> list[str]:
    """What of a seed, a token or a pass a JSON row holds: a field named like one, a signed blob or a secret's text."""
    text = json.dumps(row)
    found = [
        f"field {name}"
        for name in sorted(field_names(row) - NOT_SECRET_FIELDS)
        if any(word in name for word in FORBIDDEN_FIELD_WORDS)
    ]
    found += [f"the {label}" for value, label in secret_values.items() if value in text]
    if SIGNED_BLOB.search(text):
        found.append("a signed blob")
    return found


def field_names(value: object) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {name for item in value.values() for name in field_names(item)}
    if isinstance(value, list):
        return {name for item in value for name in field_names(item)}
    return set()
