"""The pass issuer on Supabase, live (docs/design/supabase-issuer.md): the owner's commands work without a second factor
and need it once he enrolled one, the owner adds a device through the issuer, users make their own keys and get passes
by the owner's rule or his approval, a user revokes his own pass and the device refuses it, the owner imports the Mac's
ledger and revokes a pass of it, and the issuer's audit holds every step and no secret.

Stand: the Supabase test project set up by supabase/README.md, or a local stack of supabase/ (CONTRIBUTING.md, "The
issuer test on a local Supabase") (the migrations, the function `issuer` with a test OWNER_SEED, ISSUER_ADMINS naming
the admin below, PKARR_GATEWAYS the public gateways of wire/public.go, TOTP on as supabase/config.toml
[auth.mfa.totp] has it); the public gateways and relays; the Lima VM `device-access-test` of
tests/flow/test_flow.py, fresh (no device-access path), which the test starts, purges and stops. `ssh -R` forwards only
the download of the binary (a file server on dist/).

Configuration, all required; a missing one fails the test with its name:
  DEVICE_ACCESS_ISSUER                     the project URL https://<ref>.supabase.co, or http:// on the loopback for a
                                           local stack (http://127.0.0.1:54321)
  DEVICE_ACCESS_ISSUER_KEY                 its publishable key (public)
  DEVICE_ACCESS_TEST_SUPABASE_SECRET_FILE  a 0600 file with the project's secret key sb_secret_...; only the test uses
                                           it, as the apikey header: the Auth admin API for its users and the admin's
                                           factors, PostgREST for the rules row and the reads of devices, passes,
                                           imported passes, requests and audit
  DEVICE_ACCESS_TEST_ADMIN_EMAIL           the admin user, listed in ISSUER_ADMINS
  DEVICE_ACCESS_TEST_ADMIN_PASSWORD_FILE   a 0600 file with the admin's password: piped into the owner CLI's `login
                                           --password` (I8); the test's own password grant gives the admin's aal1
                                           session only for the refusal of I8
The owner's CLI logs in itself (I8), and every owner call after it uses the aal2 session its file store keeps: the
owner's environment has no DEVICE_ACCESS_ISSUER_TOKEN. The test deletes every MFA factor of the admin (Auth admin API)
at the start and at the end, also on failure, so each run enrolls a factor of its own. The test creates users A (with a
rule) and B (no rule) with random example.com emails and passwords, logs them in with the password grant and gives
their CLI the access token in DEVICE_ACCESS_ISSUER_TOKEN (aal1: a user's own routes take it), and deletes A's rule and
both users at the end, also on failure; passes, imported passes and audit rows stay: they are the audit. The owner, A
and B each have a CLI file store of their own (DEVICE_ACCESS_STORE=file, a config dir each). Order: I8 before the VM
starts, then I1 to I6, I9, I7.

Declared before the first run (2026-11-28); I6 and I7 extended before run 3 (2026-11-29):
  I1  The owner's `add device-access-test --download-url <dist> --wait 10m`: its two lines typed in the VM exit 0, join
      prints its node key K, add says "registered device-access-test in the issuer: node key K" and "is ready: node
      key K"; the issuer's devices row is (device-access-test, K); the audit has the admin's sign_invite and device
      (key K) rows.
  I2  A, rule {devices [device-access-test], kinds [info, exec], max_days 2}: `request device-access-test --kinds
      info,exec --days 1` exits 0 with a pass (the CLI takes a pass only from a 200); its passes row has sender_key =
      the public key of A's store item request-key, A's user id, the rule's sub and K; neither that row nor its grant
      row (via rule) has a field named like a seed or holds A's seed; then 10 of 10 `exec device-access-test --
      echo ok-<i>` exit 0 and print ok-<i>.
  I3  A's `request --kinds info,exec --days 5` (over max_days) exits 1 (from 2026-12-01; 0 before) with a pending
      request id on stdout; the owner's `approve`
      lists it with A's email; `approve <id>` exits 0; the same request again exits 0 with a pass whose exp is now +
      5 days (120 s either way) and whose grant row says via approval of that id; the approval is then used up: the
      same request a third time gets no pass (exit 1, a new pending id), A holds only the passes of I2 and I3, one
      grant row names the id, the request is `used`, and the owner's `approve <id>` again is refused 404 "no pending
      request".
  I4  B (no rule): `request device-access-test` exits 1 (from 2026-12-01; 0 before) with a pending request id on
      stdout; the owner's `approve <id>` exits 1
      with the issuer's 409 "the requester has no rule"; the request stays pending and B holds no pass.
  I5  The owner's `pass ci-agent --devices device-access-test --kinds info --days 1` exits 0 with a jti; A's `revoke
      <that jti>` exits 1 with the issuer's 404 "<jti> is not a pass of yours"; the pass is not revoked and no revoke
      or publish row names it.
  I6  A's `revoke <jti of I2>` exits 0 and lists at least one gateway that answered 2xx; the passes row is revoked by
      A; `exec` with the I2 pass (a copy of A's store made right after I2) is refused "token revoked" within 360 s
      after the revoke (OWNER_RECORD_EVERY_S is 300); the seconds measured are in the transcript; then `exec` with
      the I3 pass (another jti, A's store) prints still-ok; (run 3 on) the audit's publish row of that revoke has a
      read_back entry whose timestampUs equals the row's timestamp_us for at least one gateway (handlers.ts
      revokeRoute keeps each gateway's read {gateway, status, timestampUs, detail} as it is).
  I7  The audit rows of this run (ids above the largest before it, users admin, A and B) hold grant (I2 via rule, I3
      via approval, ci-agent via owner), pending (I3, I4), approve (I3), revoke and publish (I6; I9 with by_owner
      true), import (I9: applied false, rev_seq 0, timestamp_us 1, revoked_stored 0, passes_stored 1), sign_invite and
      device (I1) and refuse (I8 403 second factor on /requests after the factor, I3's second approval 404, I4 409, I5
      404, I9 A's 404); no row has a field named like a seed, a token or a pass (except passes_stored,
      issuer_import's count), a signed blob (a pass or an access token), or the text of any secret the test holds (a
      TOTP code aside: the issuer never receives one, and six digits match inside timestamps by chance).

Declared before run 3 (2026-11-29); I8 extended before run 5 (2026-11-29); its two approves with an aal1 session
changed on 2026-12-01 with the factor rule of design §3.11 (optional, enforced once enrolled), before any run of it:
  I8  The admin's aal1 session (the test's password grant, the admin without any factor) as
      DEVICE_ACCESS_ISSUER_TOKEN: `approve` exits 0 (until 2026-12-01 it was refused 403); the
      owner's `login --password --email <admin>`, the password on stdin, exits 0 and stores an aal1 session (no
      factor yet); `mfa enroll` exits 0: it printed an otpauth URI of SHA1, 6 digits and 30 s naming the secret it
      printed next, and took the RFC 6238 code of that secret; a new aal1 session of the admin (the test's password
      grant again: Auth ended the first one at the verification) as DEVICE_ACCESS_ISSUER_TOKEN: `approve` exits 1 with
      the issuer's 403 "the owner's commands need a second factor: run device-access mfa enroll, then log in again";
      `login --password --email <admin>` again, with the
      password and the code of a later 30 s step on stdin, exits 0 and stores a session whose access token's payload
      has aal "aal2" and sub the admin's id; (run 5 on) that stored session is made to look expired (its expires_at
      in the owner's file store rewritten to an hour ago) and the owner's `approve`, sent through a loopback relay
      that forwards the CLI's own calls to the project and writes them to the transcript, refreshes it with exactly
      one POST /auth/v1/token?grant_type=refresh_token answered 200 and exits 0, and the session it stored has
      another access token, an expires_at in the future, aal "aal2" and sub the admin's id. Every later owner call
      uses that refreshed session.
  I9  The owner's file store given the items the Mac's local mode keeps, passes {J: now + 1 day} (J a random jti) and
      revocations (rev_seq 0, timestamp_us 1, nothing revoked): `import` exits 0 and prints the issuer's answer with
      passes_stored 1, revoked_stored 0 and applied false (the stored owner record, published in I6, is newer than
      timestamp 1); the imported_passes row of J exists, not revoked; A's `revoke J` exits 1 with the issuer's 404 "J
      is not a pass of yours"; the owner's `revoke J` exits 0; the row's revoked_at is set, revoked_by the admin; the
      audit's publish row of that revoke has a read_back entry whose timestampUs equals the row's timestamp_us for at
      least one gateway.

Run (one command, from the repository root; transcript tests/flow/transcripts/<UTC date>/issuer-run<N>.txt and .json):
  uv run pytest -m issuer tests/flow --flow-run 1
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
import shlex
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
DAY_S = 24 * 60 * 60
EXP_SLACK_S = 120  # the Mac's clock against the Edge Function's
EXECS = 10
REVOCATION_LIMIT_S = 360.0  # OWNER_RECORD_EVERY_S=300 as join installs the node (node/install.go), plus a minute
REVOCATION_POLL_S = 5.0  # between exec polls, on top of LIVE_PACE_S and the order's own round trip
ISSUER_CALL_TIMEOUT_S = 180.0  # over the CLI's issuerTimeout of 160 s (cli/issuer.go), so the CLI's own error shows
HTTP_TIMEOUT_S = 30.0
FORBIDDEN_FIELD_WORDS = ("seed", "token", "pass")
# Field names that hold a forbidden word and no secret: issuer_import's audit row counts the passes it stored.
NOT_SECRET_FIELDS = frozenset({"passes_stored"})
NO_RULE = "the requester has no rule, so a pass would have no sub: add a rules row for the user first"
SECOND_FACTOR = "the owner's commands need a second factor: run device-access mfa enroll, then log in again"
SESSION_ACCOUNT = "issuer-session"  # cli/store.go issuerSessionAccount: b64 of JSON {access_token, refresh_token, ..}
REFRESH_PATH = "/auth/v1/token?grant_type=refresh_token"  # cli/issuer.go accessToken, authGrant("refresh_token")
EXPIRED_AGO_S = 3600  # I8 sets the stored session's expires_at this far in the past
RELAYED_HEADERS = ("apikey", "Authorization", "Content-Type")  # every header the CLI sets (cli/issuer.go send)
# RFC 6238 with the parameters Supabase Auth checks (internal/api/mfa.go verifyTOTPFactor: Period 30, Skew 1, Digits
# six, SHA1) and pquerna/otp v1.4.0 totp.Generate writes into the otpauth URI.
TOTP_STEP_S = 30
TOTP_DIGITS = 6
TOTP_URI_PARAMETERS = {"algorithm": "SHA1", "digits": str(TOTP_DIGITS), "period": str(TOTP_STEP_S)}
TOTP_MARGIN_S = 5  # a step with less left is not typed in: the code may be stale when Auth checks it
NO_CODE_YET = 0  # the step of 1970-01-01T00:00:00Z: every step now is after it
# I9; the answer's rev_seq and timestamp_us are the stored owner record's (issuer_import), not the Mac's.
IMPORT_ANSWER = {"applied": False, "revoked_stored": 0, "passes_stored": 1}
GATEWAY_LINE = re.compile(r"^(\S+)  (\d+)  ", re.MULTILINE)  # cli/owner_issuer.go revoke: gateway, status, detail
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
JTI_TO_REVOKE = re.compile(r"device-access revoke ([0-9a-f]{32})")


@dataclass(frozen=True)
class IssuerSetup:
    """What the stand provides, read from the environment (the module docstring lists it)."""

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
    """http:// on the loopback, a local Supabase (`supabase start`): the CLI takes it as cli/lab.go checkIssuerURL
    does."""
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1")


def required(variable: str) -> str:
    value = os.environ.get(variable, "")
    if value == "":
        pytest.fail(f"set {variable}: the docstring of tests/flow/test_issuer.py says what it holds")
    return value


def owner_only_file_text(variable: str) -> str:
    """The text of the file the variable names; the file holds a credential, so only its owner may read it (0600)."""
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
    """Exact values that never reach the transcript, the results file or an assertion message: secrets (the secret
    key, passwords, access and refresh tokens, seeds, passes, the TOTP secret and its otpauth URI), TOTP codes and
    personal data (the admin's email). The transcript's `mask` runs after them: signed blobs, bundles, short codes and
    home paths."""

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
        """Six digits also stand inside timestamps and ids by chance, so a code is replaced only as a whole word and is
        not among the secret_values the audit's leak check looks for."""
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
    """An empty value would replace nothing and hide nothing: it is a broken input, not a secret."""
    if value == "":
        raise ValueError(f"the {label} is empty")
    return value


@dataclass(frozen=True)
class Session:
    access_token: str
    user_id: str


class Project:
    """The test project's own HTTP APIs as the test calls them: the Auth admin API (users and their MFA factors) and the
    password grant, PostgREST. The secret key goes only in the apikey header: as Authorization: Bearer the admin API
    answers 401 "Invalid API key" ("Send publishable and secret keys on the apikey header",
    https://supabase.com/docs/guides/api/api-keys). Every call is written to the transcript with its status and
    scrubbed bodies."""

    def __init__(self, t: Transcript, scrub: Scrubber, setup: IssuerSetup) -> None:
        self.t, self.scrub, self.setup = t, scrub, setup

    def create_user(self, email: str, password: str) -> str:
        """A confirmed email-and-password user (public sign-up is off: the admin API is the only way in)."""
        body = {"email": email, "password": password, "email_confirm": True}
        user = self._call("POST", "/auth/v1/admin/users", self._secret_header(), body, expected=200)
        user_id: str = user["id"]
        return user_id

    def delete_user(self, user_id: str) -> None:
        """Deletes the user (his rules and requests rows go with him, on delete cascade) and reads back he is gone."""
        self._call("DELETE", f"/auth/v1/admin/users/{user_id}", self._secret_header(), None, expected=200)
        self._call("GET", f"/auth/v1/admin/users/{user_id}", self._secret_header(), None, expected=404)

    def factor_ids(self, user_id: str) -> list[str]:
        """Every MFA factor of the user, verified or not: GET /admin/users/{user_id}/factors (supabase/auth at 0725a1d
        internal/api/api.go; admin.go adminUserGetFactors answers user.Factors, which models/factor.go marshals
        without the secret). A user without factors may answer null: Go marshals a nil slice so."""
        path = f"/auth/v1/admin/users/{user_id}/factors"
        factors: list[dict[str, Any]] | None = self._call("GET", path, self._secret_header(), None, expected=200)
        return [factor["id"] for factor in factors or []]

    def delete_factors(self, user_id: str) -> None:
        """Deletes every MFA factor of the user, DELETE /admin/users/{user_id}/factors/{factor_id} (admin.go
        adminUserDeleteFactor: it downgrades the factor's sessions to aal1 and ends none), and reads back that none is
        left."""
        for factor_id in self.factor_ids(user_id):
            path = f"/auth/v1/admin/users/{user_id}/factors/{factor_id}"
            self._call("DELETE", path, self._secret_header(), None, expected=200)
        left = self.factor_ids(user_id)
        if left:
            raise RuntimeError(f"the factors {left} of {user_id} are still there after their delete")

    def password_grant(self, email: str, password: str, who: str) -> Session:
        """POST /auth/v1/token?grant_type=password with the publishable key, as a client logs in."""
        path, body = "/auth/v1/token?grant_type=password", {"email": email, "password": password}
        status, answer, elapsed = self._send("POST", path, {"apikey": self.setup.publishable_key}, body)
        shown: Any = token_answer_shown(self.scrub, answer, who) if status == 200 else answer
        self._write("POST", path, body, status, elapsed, shown)
        if status != 200:
            raise RuntimeError(f"the password grant of {who} answered {status}: {self.scrub(json.dumps(answer))}")
        return Session(access_token=answer["access_token"], user_id=answer["user"]["id"])

    def select(self, table: str, query: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = self._call(
            "GET", f"/rest/v1/{table}?{query}", self._secret_header(), None, expected=200
        )
        return rows

    def insert(self, table: str, row: dict[str, Any]) -> dict[str, Any]:
        """The row as stored (Prefer: return=representation): the read-back of the insert."""
        headers = {**self._secret_header(), "Prefer": "return=representation"}
        stored: list[dict[str, Any]] = self._call("POST", f"/rest/v1/{table}", headers, row, expected=201)
        return stored[0]

    def delete(self, table: str, query: str) -> list[dict[str, Any]]:
        headers = {**self._secret_header(), "Prefer": "return=representation"}
        deleted: list[dict[str, Any]] = self._call("DELETE", f"/rest/v1/{table}?{query}", headers, None, expected=200)
        return deleted

    def _secret_header(self) -> dict[str, str]:
        return {"apikey": self.setup.secret_key}

    def _call(self, method: str, path: str, headers: dict[str, str], body: object, *, expected: int) -> Any:
        status, answer, elapsed = self._send(method, path, headers, body)
        self._write(method, path, body, status, elapsed, answer)
        if status != expected:
            raise RuntimeError(f"{method} {path} answered {status}, not {expected}: {self.scrub(json.dumps(answer))}")
        return answer

    def _send(self, method: str, path: str, headers: dict[str, str], body: object) -> tuple[int, Any, float]:
        """One call, not written yet; any status comes back with its JSON body and the seconds it took."""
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
    """One HTTP call in the transcript: the method and URL, the JSON body sent, the status, the answer shown."""
    t.lines.append(f"[{time.strftime('%H:%M:%S')}] HTTP {call}")
    if body is not None:
        t.lines.append(f"  request: {scrub(json.dumps(body, sort_keys=True))}")
    t.lines.append(f"  status {status} in {elapsed:.2f} s")
    if shown is None:
        return
    t.lines.append("  response:")
    t.lines.extend(f"    {scrub(json.dumps(item, sort_keys=True))}" for item in as_list(shown))


def token_answer_shown(scrub: Scrubber, answer: dict[str, Any], who: str) -> dict[str, Any]:
    """An Auth token answer as the transcript shows it: its tokens hidden from then on, and of the user only the id: the
    rest of the user object (identities, metadata) may carry the admin's personal data."""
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
    """The project behind a loopback URL, for one CLI call: the CLI takes http:// on the loopback as
    DEVICE_ACCESS_ISSUER (cli/issuer.go openIssuer), so each call it makes itself, a refresh grant too, goes through
    here to the project and into the transcript as Project writes the test's own calls. Only RELAYED_HEADERS go on, a
    3xx comes back as the answer (the CLI follows no redirect, wire.NoRedirectHTTP), a token answer is shown as
    token_answer_shown shows it, and a body that is not JSON only by its size."""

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
        """The project's status, Content-Type and body for one call, which is written to the transcript."""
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
    """Hands each request to the relay and answers with the project's status, Content-Type and body."""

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
    """A JSON list as it is, any other JSON value as a list of one: a response is written one element per line."""
    return value if isinstance(value, list) else [value]


@dataclass(frozen=True)
class User:
    """A user the test created in the project's Auth, with a CLI file store of its own under config_dir."""

    email: str
    user_id: str
    access_token: str
    config_dir: Path

    def env(self) -> dict[str, str]:
        """What replaces the owner's variables for this user's CLI calls: his store and his access token."""
        return {"XDG_CONFIG_HOME": str(self.config_dir), "DEVICE_ACCESS_ISSUER_TOKEN": self.access_token}


@dataclass
class IssuerRun:
    """One run: the transcript, the project, the people, and what the steps learn."""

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
    jtis: dict[str, str] = field(default_factory=dict)  # by the step that made the pass ("I2", "I3", "I9") or CI_AGENT
    request_ids: dict[str, str] = field(default_factory=dict)  # by step: "I3", "I4"

    def owner(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self.t.device_access(*args, timeout_s=ISSUER_CALL_TIMEOUT_S)

    def as_user(self, user: User, *args: str) -> subprocess.CompletedProcess[str]:
        return self.t.device_access(*args, timeout_s=ISSUER_CALL_TIMEOUT_S, env=user.env())

    def order(self, user: User, *args: str) -> subprocess.CompletedProcess[str]:
        """An order over the public relays, paced as the live test paces them."""
        time.sleep(LIVE_PACE_S)
        return self.as_user(user, *args)

    def a_with_i2_pass(self) -> User:
        """A with the copy of his store made right after I2: its default user still holds the pass of I2."""
        return dataclasses.replace(self.a, config_dir=self.workdir / "a-with-i2-pass")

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
    # Each cleanup is registered once its thing exists and runs, last in first out, also when a step fails.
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
        for step in (i1_add, i2_rule_grant, i3_approval, i4_no_rule, i5_not_yours, i6_revoke, i9_import, i7_audit):
            step(run)
    failed = {name: c.detail for name, c in t.criteria.items() if not c.passed}
    assert not failed and len(t.criteria) == 9, f"failed {failed}; recorded {sorted(t.criteria)}"


def owner_environment(config_dir: Path, setup: IssuerSetup) -> dict[str, str]:
    """The owner CLI's whole environment: this Mac's PATH and home, a file store in a config dir of its own, the issuer
    mode. No access token: the owner's CLI uses the session its `login` stored (I8)."""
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
    """The admin's factors deleted, the audit's last id, the owner's login with a second factor (I8), users A and B,
    A's rule; before the VM starts, so a broken stand fails in a minute."""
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
    """The admin's aal1 session works while he has no factor. Once his factor is verified, Auth ends his aal1 sessions
    (internal/api/mfa.go verifyTOTPFactor, InvalidateSessionsWithAALLessThan), so the refusal takes a new one."""
    no_factor = t.device_access(
        "approve", timeout_s=ISSUER_CALL_TIMEOUT_S, env={"DEVICE_ACCESS_ISSUER_TOKEN": admin.access_token}
    )
    first = owner_login(t, setup, f"{setup.admin_password}\n")
    first_session = stored_session(t, scrub) if first.returncode == 0 else "-"
    enrolled = enroll_factor(t, scrub)
    with_factor = project.password_grant(setup.admin_email, setup.admin_password, "admin with a factor")
    aal1 = t.device_access(
        "approve", timeout_s=ISSUER_CALL_TIMEOUT_S, env={"DEVICE_ACCESS_ISSUER_TOKEN": with_factor.access_token}
    )
    refused = aal1.returncode == 1 and f"the issuer answered 403 to GET /requests: {SECOND_FACTOR}" in aal1.stderr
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
        f"approve with the aal1 session and no factor exit {no_factor.returncode}; login exit {first.returncode}, "
        f"stored session {first_session}; mfa enroll exit {enrolled.done.returncode}, otpauth URI of SHA1, 6 digits, "
        f"30 s naming the printed secret: {enrolled.uri_names_the_secret}; approve with a new aal1 session exit "
        f"{aal1.returncode}, refused 403 second factor: {refused}; login with a code of a "
        f"later step exit {second.returncode}, stored session {second_session}; approve with the stored session "
        f"made to look expired exit {refresh.listed.returncode}, refresh grants relayed {refresh.refreshes}, stored "
        f"session {refresh.session}, another access token and expires_at in the future: {refresh.renewed}",
    )
    assert ok, "I8 failed; no owner call can run: is the admin in ISSUER_ADMINS, is TOTP on?"


def owner_login(t: Transcript, setup: IssuerSetup, stdin: str) -> subprocess.CompletedProcess[str]:
    """The owner's `login --password --email <admin>`: stdin holds the password, then the code once the admin has a
    verified factor, one line each (cli/login.go loginPassword, then secondFactor in cli/mfa.go)."""
    args = ("login", "--password", "--email", setup.admin_email)
    try:
        return t.device_access(*args, timeout_s=ISSUER_CALL_TIMEOUT_S, stdin=stdin)
    except subprocess.TimeoutExpired:
        # Its message names the command and so the admin's email.
        raise RuntimeError(f"login ran over {ISSUER_CALL_TIMEOUT_S:.0f} s; the transcript has the call") from None


def stored_session(t: Transcript, scrub: Scrubber) -> str:
    """The session the owner's CLI stored, as "<aal> of <sub>" from its access token's payload, read without the
    signature as cli/mfa.go tokenAAL reads it; its tokens are hidden from then on."""
    session = json.loads(unb64(store_item(owner_config_dir(t), SESSION_ACCOUNT)))
    scrub.hide_secret("access token of the owner's CLI", session["access_token"])
    scrub.hide_secret("refresh token of the owner's CLI", session["refresh_token"])
    claims = json.loads(unb64(session["access_token"].split(".")[1]))
    return f"{claims['aal']} of {claims['sub']}"


def owner_config_dir(t: Transcript) -> Path:
    return Path(t.env["XDG_CONFIG_HOME"])


@dataclass(frozen=True)
class Refresh:
    """I8's refresh: the owner's `approve` with the stored session made to look expired, through a ProjectRelay."""

    listed: subprocess.CompletedProcess[str]
    refreshes: list[RelayedCall]  # the relayed calls to REFRESH_PATH
    session: str  # the stored session after the call, as stored_session gives it
    renewed: bool  # the stored session has another access token and an expires_at in the future


def refresh_expired_session(t: Transcript, scrub: Scrubber, setup: IssuerSetup) -> Refresh:
    """The stored session's expires_at rewritten EXPIRED_AGO_S into the past makes the next owner call refresh it first
    (cli/issuer.go accessToken); that call goes through a ProjectRelay, so the refresh grant is in the transcript."""
    config_dir = owner_config_dir(t)
    before = json.loads(unb64(store_item(config_dir, SESSION_ACCOUNT)))
    expired_at = int(time.time()) - EXPIRED_AGO_S
    # As writeJSON (cli/owner.go) writes an item: b64 of the compact JSON.
    expired = json.dumps({**before, "expires_at": expired_at}, separators=(",", ":"))
    write_store_item(config_dir, SESSION_ACCOUNT, b64(expired.encode()))
    t.note(f"I8: the stored session's expires_at set to {expired_at}, {EXPIRED_AGO_S} s ago")
    with ProjectRelay(t, scrub, setup) as relay:
        listed = t.device_access("approve", timeout_s=ISSUER_CALL_TIMEOUT_S, env={"DEVICE_ACCESS_ISSUER": relay.url})
    refreshes = [call for call in relay.calls if call.path == REFRESH_PATH]
    session = stored_session(t, scrub) if listed.returncode == 0 else "-"
    after = json.loads(unb64(store_item(config_dir, SESSION_ACCOUNT)))
    renewed = after["access_token"] != before["access_token"] and after["expires_at"] > time.time()
    return Refresh(listed, refreshes, session, renewed)


@dataclass(frozen=True)
class EnrolledFactor:
    done: subprocess.CompletedProcess[str]
    key: bytes  # the TOTP secret, base32-decoded
    step: int  # the 30 s step of the code mfa enroll was given
    uri_names_the_secret: bool  # an otpauth://totp/ URI of TOTP_URI_PARAMETERS whose secret is the one printed


def enroll_factor(t: Transcript, scrub: Scrubber) -> EnrolledFactor:
    """`mfa enroll` with the session the owner's CLI stored: it prints the otpauth URI and the secret, then reads one
    code from stdin (cli/mfa.go mfaEnroll); the test reads both lines, computes the code as an authenticator app does
    and types it. A CLI that prints less within ISSUER_CALL_TIMEOUT_S, or does not end within it after the code, is
    killed and fails the test."""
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
        if len(lines) != 2:
            process.kill()
            rest, errors = process.communicate()
            ended = f"killed after {time.monotonic() - started:.2f} s: it printed {len(lines)} lines, not 2"
            write_cli_call(t, started_at, args, None, ended, printed + rest, errors)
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
            write_cli_call(t, started_at, args, f"{code}\n", ended, printed + rest, errors)
            pytest.fail(scrub(f"mfa enroll did not end after the code: {errors.strip()}"))
    ended = f"exit {process.returncode} in {time.monotonic() - started:.2f} s"
    write_cli_call(t, started_at, args, f"{code}\n", ended, printed + rest, errors)
    done = subprocess.CompletedProcess(process.args, process.returncode, printed + rest, errors)
    return EnrolledFactor(done, key, step, is_totp_uri_of(uri, secret))


def printed_lines(process: subprocess.Popen[str], count: int, timeout_s: float) -> str:
    """What the process wrote to stdout until `count` lines were there, its stdout ended or timeout_s ran out. Read
    from the pipe's descriptor, not the stream: what a readline buffered past the lines, communicate() would miss."""
    assert process.stdout is not None  # Popen(stdout=PIPE)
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


def write_cli_call(
    t: Transcript, started_at: str, args: list[str], stdin: str | None, ended: str, stdout: str, stderr: str
) -> None:
    """A CLI call the test drove itself, written as Transcript._run writes one: the command, its stdin, how it ended,
    its output; masked now and scrubbed with the rest when the transcript is written."""
    t.lines.append(f"[{started_at}] $ {mask(shlex.join(['device-access', *args]))}")
    if stdin is not None:
        t.lines.append("  stdin:")
        t.lines.extend(f"    {line}" for line in mask(stdin).splitlines())
    t.lines.append(f"  {ended}")
    for stream, text in (("stdout", stdout), ("stderr", stderr)):
        if text:
            t.lines.append(f"  {stream}:")
            t.lines.extend(f"    {line}" for line in mask(text).splitlines())


def is_totp_uri_of(uri: str, secret: str) -> bool:
    parts = urllib.parse.urlsplit(uri)
    query = dict(urllib.parse.parse_qsl(parts.query))
    wanted = {"secret": secret, **TOTP_URI_PARAMETERS}
    return parts.scheme == "otpauth" and parts.netloc == "totp" and {key: query.get(key) for key in wanted} == wanted


def totp(key: bytes, unix_time: int, digits: int = TOTP_DIGITS) -> str:
    """RFC 6238 TOTP with HMAC-SHA-1, T0 = 0 and 30 s steps: the RFC 4226 HOTP of the step count, dynamically
    truncated to `digits` decimal digits."""
    digest = hmac.new(key, struct.pack(">Q", unix_time // TOTP_STEP_S), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number: int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def typing_step(last_step: int) -> int:
    """The 30 s step whose code is typed next: after last_step, so no code is typed twice, and with more than
    TOTP_MARGIN_S of it left; it waits for that step."""
    while True:
        now = time.time()
        step = int(now // TOTP_STEP_S)
        left_s = (step + 1) * TOTP_STEP_S - now
        if step > last_step and left_s > TOTP_MARGIN_S:
            return step
        time.sleep(left_s)


def write_transcript(t: Transcript, scrub: Scrubber, run_number: int) -> None:
    """The transcript and its results file, every value the scrubber holds replaced by its label."""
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
    """The jti `request` printed for a pass of the rule's sub (cli/request.go), or "" when it printed none."""
    line = re.search(rf"^pass of {re.escape(run.rule_sub)}: jti ([0-9a-f]{{32}}), expires ", made.stdout, re.MULTILINE)
    return line[1] if line else ""


def store_path(config_dir: Path, account: str) -> Path:
    """An item of a CLI file store: cli/store.go fileStore keeps <config dir>/device-access/secrets/<account>, with ':'
    written as '_'."""
    return config_dir / "device-access" / "secrets" / account.replace(":", "_")


def store_item(config_dir: Path, account: str) -> str:
    return store_path(config_dir, account).read_text().strip()


def write_store_item(config_dir: Path, account: str, value: str) -> None:
    """As fileStore.Write writes it: the value and a newline, in a file of mode 0600."""
    path = store_path(config_dir, account)
    path.write_text(value + "\n")
    path.chmod(0o600)


def unb64(text: str) -> bytes:
    """wire.Unb64: base64url without padding."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64(raw: bytes) -> str:
    """wire.B64: base64url without padding."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def public_key_of(seed: str) -> str:
    """wire.B64 of the Ed25519 public key of a b64 seed."""
    return b64(Ed25519PrivateKey.from_private_bytes(unb64(seed)).public_key().public_bytes_raw())


def i3_approval(run: IssuerRun) -> None:
    t, a = run.t, run.a
    ask = ("request", DEVICE, "--kinds", "info,exec", "--days", str(OVER_RULE_DAYS))
    asked = run.as_user(a, *ask)
    request_id = asked.stdout.strip()
    run.request_ids["I3"] = request_id
    pending = asked.returncode == 1 and is_request_id(request_id) and "waiting for the owner's approval" in asked.stderr
    listed = run.owner("approve")
    shown = f"{request_id}  {a.email}  devices {DEVICE}  kinds exec,info  days {OVER_RULE_DAYS}  agent -  since "
    in_list = listed.returncode == 0 and any(line.startswith(shown) for line in listed.stdout.splitlines())
    approved = run.owner("approve", request_id)
    approved_ok = approved.returncode == 0 and f"approved {request_id}" in approved.stderr
    sent_at = time.time()
    again = run.as_user(a, *ask)
    jti = granted_jti(run, again)
    run.jtis["I3"] = jti
    rows = run.pass_rows(f"jti=eq.{jti}")
    exp_ok = len(rows) == 1 and abs(rows[0]["exp"] - (sent_at + OVER_RULE_DAYS * DAY_S)) <= EXP_SLACK_S
    third = run.as_user(a, *ask)
    new_id = third.stdout.strip()
    no_second_pass = third.returncode == 1 and is_request_id(new_id) and new_id != request_id
    re_approved = run.owner("approve", request_id)
    not_pending = f"the issuer answered 404 to POST /approve: no pending request {request_id}"
    refused = re_approved.returncode == 1 and not_pending in re_approved.stderr
    a_jtis = {row["jti"] for row in run.pass_rows(f"user_id=eq.{a.user_id}")}
    status = run.project.select("requests", f"select=status&id=eq.{request_id}")
    grants = [row["detail"] for row in run.grant_rows()]
    uses = [(grant["jti"], grant["via"]) for grant in grants if grant["request_id"] == request_id]
    ok = pending and in_list and approved_ok and again.returncode == 0 and jti != "" and exp_ok
    ok = ok and no_second_pass and refused and a_jtis == {run.jtis["I2"], jti} and status == [{"status": "used"}]
    ok = ok and uses == [(jti, "approval")]
    t.record(
        "I3",
        ok,
        f"pending {request_id!r}: {pending}; listed with A's email: {in_list}; approve exit {approved.returncode}; "
        f"the same request again: exit {again.returncode}, jti {jti!r}, exp now + {OVER_RULE_DAYS} days: {exp_ok}; "
        f"a third time: exit {third.returncode}, a new pending id instead of a pass: {no_second_pass}; approve again "
        f"refused 404: {refused}; A's passes are those of I2 and I3: {a_jtis == {run.jtis['I2'], jti}}; request "
        f"{status}; grants of the approval {uses}",
    )


def is_request_id(text: str) -> bool:
    return UUID.fullmatch(text) is not None


def i4_no_rule(run: IssuerRun) -> None:
    b = run.b
    asked = run.as_user(b, "request", DEVICE, "--kinds", "info", "--days", "1")
    request_id = asked.stdout.strip()
    run.request_ids["I4"] = request_id
    run.scrub.hide_secret("seed of B", store_item(b.config_dir, "request-key"))
    approved = run.owner("approve", request_id)
    refused = approved.returncode == 1 and f"the issuer answered 409 to POST /approve: {NO_RULE}" in approved.stderr
    status = run.project.select("requests", f"select=status&id=eq.{request_id}")
    b_passes = run.pass_rows(f"user_id=eq.{b.user_id}")
    ok = asked.returncode == 1 and is_request_id(request_id) and refused
    ok = ok and status == [{"status": "pending"}] and b_passes == []
    run.t.record(
        "I4",
        ok,
        f"request exit {asked.returncode}, pending {request_id!r}; approve exit {approved.returncode}, refused 409 "
        f"no rule: {refused}; request {status}; B's passes {len(b_passes)}",
    )


def i5_not_yours(run: IssuerRun) -> None:
    made = run.owner("pass", CI_AGENT, "--devices", DEVICE, "--kinds", "info", "--days", "1")
    revoke_line = JTI_TO_REVOKE.search(made.stderr)
    jti = revoke_line[1] if revoke_line else ""
    run.jtis[CI_AGENT] = jti
    if made.returncode == 0:
        hide_bundle(run.scrub, CI_AGENT, made.stdout)
    attempt = run.as_user(run.a, "revoke", jti)
    not_yours = f"the issuer answered 404 to POST /revoke: {jti} is not a pass of yours"
    refused = attempt.returncode == 1 and not_yours in attempt.stderr
    rows = run.pass_rows(f"jti=eq.{jti}")
    untouched = len(rows) == 1 and rows[0]["revoked_at"] is None
    untouched = untouched and rows[0]["user_id"] == run.admin_id and rows[0]["sub"] == CI_AGENT
    revocations = [row for row in run.audit_rows() if row["action"] in ("revoke", "publish")]
    named = [row["action"] for row in revocations if row["detail"]["jti"] == jti]
    ok = made.returncode == 0 and jti != "" and refused and untouched and named == []
    run.t.record(
        "I5",
        ok,
        f"owner's pass exit {made.returncode}, jti {jti!r}; A's revoke exit {attempt.returncode}, refused 404 not "
        f"yours: {refused}; the pass is the owner's and not revoked: {untouched}; revoke or publish rows naming it "
        f"{named}",
    )


def hide_bundle(scrub: Scrubber, user: str, bundle: str) -> None:
    """A bundle (cli/user.go bundleText: b64 of JSON {"v","typ","sender","seed","pass"}) holds a seed and a pass."""
    content: dict[str, Any] = json.loads(unb64(bundle.strip()))
    scrub.hide_secret(f"seed of {user}", content["seed"])
    scrub.hide_secret(f"pass of {user}", content["pass"])


def i6_revoke(run: IssuerRun) -> None:
    t, a = run.t, run.a
    jti = run.jtis["I2"]
    revoked = run.as_user(a, "revoke", jti)
    answered = [(gateway, int(status)) for gateway, status in GATEWAY_LINE.findall(revoked.stdout)]
    taken = [gateway for gateway, status in answered if 200 <= status < 300]
    rows = run.pass_rows(f"jti=eq.{jti}")
    marked = len(rows) == 1 and rows[0]["revoked_at"] is not None and rows[0]["revoked_by"] == a.user_id
    old_pass = run.a_with_i2_pass()

    def refused_as_revoked() -> bool:
        done = run.order(old_pass, "exec", DEVICE, "--", "true")
        return done.returncode == EXEC_FAILED and "token revoked" in done.stderr

    refused_s = until(refused_as_revoked, REVOCATION_LIMIT_S, REVOCATION_POLL_S) if revoked.returncode == 0 else None
    t.measured["revoked_pass_refused_after_s"] = refused_s
    t.note(f"exec with the revoked pass of I2 refused 'token revoked' {refused_s} s after the revoke returned")
    t.device("journalctl -u device-access-node --no-pager -o short-iso | grep 'board: owner record'; true")
    still = run.order(a, "exec", DEVICE, "--", "echo still-ok")
    still_ok = still.returncode == 0 and still.stdout.strip() == "still-ok"
    in_time = refused_s is not None and refused_s <= REVOCATION_LIMIT_S
    read_back = read_back_gateways(run, a.user_id, jti)
    ok = revoked.returncode == 0 and taken != [] and marked and in_time and still_ok and read_back != []
    t.record(
        "I6",
        ok,
        f"revoke exit {revoked.returncode}; gateways {answered}; passes row revoked by A: {marked}; refused 'token "
        f"revoked' after {refused_s} s (limit {REVOCATION_LIMIT_S:.0f}); the I3 pass exec exit {still.returncode}, "
        f"still-ok: {still_ok}; gateways that read back the published timestamp (audit) {read_back}",
    )


def read_back_gateways(run: IssuerRun, user_id: str, jti: str) -> list[str]:
    """The gateways that served the published record in the read-back after the PUT, by the audit's publish row of the
    user's revoke of jti: handlers.ts revokeRoute keeps each read whole there, {gateway, status, timestampUs, detail},
    next to the row's timestamp_us."""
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
    mac_record = {"rev_seq": 0, "timestamp_us": 1, "revoked": {}}  # cli/owner.go revocations: the record last published
    write_store_item(owner_dir, "passes", b64(json.dumps({jti: exp}).encode()))
    write_store_item(owner_dir, "revocations", b64(json.dumps(mac_record).encode()))
    imported = run.owner("import")
    answer: dict[str, Any] = json.loads(imported.stdout) if imported.returncode == 0 else {}
    stored = {key: answer.get(key) for key in IMPORT_ANSWER}
    before = run.project.select("imported_passes", f"select=*&jti=eq.{jti}")
    kept = len(before) == 1 and before[0]["exp"] == exp and before[0]["revoked_at"] is None
    attempt = run.as_user(run.a, "revoke", jti)
    not_yours = f"the issuer answered 404 to POST /revoke: {jti} is not a pass of yours"
    refused = attempt.returncode == 1 and not_yours in attempt.stderr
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
        f"{kept}; A's revoke exit {attempt.returncode}, refused 404 not yours: {refused}; the owner's revoke exit "
        f"{revoked.returncode}, gateways {answered}; the row revoked by the admin: {marked}; gateways that read back "
        f"the published timestamp (audit) {read_back}",
    )


@dataclass(frozen=True)
class ExpectedRow:
    label: str
    action: str
    user_id: str
    detail: dict[str, Any]  # fields the row's detail must hold with these values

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
    jti2, jti3, ci_jti, imported_jti = run.jtis["I2"], run.jtis["I3"], run.jtis[CI_AGENT], run.jtis["I9"]
    approved_id, no_rule_id = run.request_ids["I3"], run.request_ids["I4"]
    imported = {"rev_seq": 0, "timestamp_us": 1, **IMPORT_ANSWER}
    expected = [
        ExpectedRow("grant via rule (I2)", "grant", a, {"jti": jti2, "via": "rule"}),
        ExpectedRow("grant via approval (I3)", "grant", a, {"jti": jti3, "via": "approval", "request_id": approved_id}),
        ExpectedRow("grant via owner (I5)", "grant", admin, {"jti": ci_jti, "via": "owner", "sub": CI_AGENT}),
        ExpectedRow("pending (I3)", "pending", a, {"request_id": approved_id}),
        ExpectedRow("pending (I4)", "pending", b, {"request_id": no_rule_id}),
        ExpectedRow("approve (I3)", "approve", admin, {"request_id": approved_id, "user_id": a}),
        ExpectedRow("revoke (I6)", "revoke", a, {"jti": jti2}),
        ExpectedRow("publish (I6)", "publish", a, {"jti": jti2}),
        ExpectedRow("sign_invite (I1)", "sign_invite", admin, {"name": DEVICE}),
        ExpectedRow("device (I1)", "device", admin, {"name": DEVICE, "key": run.node_key}),
        ExpectedRow(
            "refuse of the second approval (I3)",
            "refuse",
            admin,
            {"route": "/approve", "status": 404, "reason": f"no pending request {approved_id}"},
        ),
        ExpectedRow(
            "refuse without a rule (I4)", "refuse", admin, {"route": "/approve", "status": 409, "reason": NO_RULE}
        ),
        ExpectedRow(
            "refuse of another's pass (I5)",
            "refuse",
            a,
            {"route": "/revoke", "status": 404, "reason": f"{ci_jti} is not a pass of yours"},
        ),
        ExpectedRow(
            "refuse without a second factor (I8)",
            "refuse",
            admin,
            {"route": "/requests", "status": 403, "reason": SECOND_FACTOR},
        ),
        ExpectedRow("import (I9)", "import", admin, imported),
        ExpectedRow(
            "refuse of an imported pass (I9)",
            "refuse",
            a,
            {"route": "/revoke", "status": 404, "reason": f"{imported_jti} is not a pass of yours"},
        ),
        ExpectedRow("revoke (I9)", "revoke", admin, {"jti": imported_jti, "by_owner": True}),
        ExpectedRow("publish (I9)", "publish", admin, {"jti": imported_jti, "by_owner": True}),
    ]
    missing = [row.label for row in expected if not any(row.matches(audit) for audit in rows)]
    leaked = [(row["id"], finding) for row in rows for finding in leaks(row, run.scrub.secret_values)]
    run.t.record(
        "I7",
        missing == [] and leaked == [],
        f"{len(rows)} audit rows of this run, actions {sorted({row['action'] for row in rows})}; missing {missing}; "
        f"seeds, tokens or passes in rows {leaked}",
    )


def leaks(row: dict[str, Any], secret_values: dict[str, str]) -> list[str]:
    """What of a seed, a token or a pass a JSON row holds: a field named like one, a signed blob (a pass, or an access
    token, which is a JWT), or the exact text of a secret the test holds."""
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
    """Every key of a JSON value, at any depth."""
    if isinstance(value, dict):
        return set(value) | {name for item in value.values() for name in field_names(item)}
    if isinstance(value, list):
        return {name for item in value for name in field_names(item)}
    return set()
