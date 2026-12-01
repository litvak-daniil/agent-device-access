"""I8's refresh step (tests/flow/test_issuer.py refresh_expired_session) against a fake project on the loopback: the
CLI built from this tree, the rewrite of its stored session and the relay that writes the CLI's own calls to the
transcript. Runs by default, no VM and no Supabase project."""

import functools
import http.server
import json
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from tests.flow.build import REPO
from tests.flow.test_issuer import (
    REFRESH_PATH,
    SESSION_ACCOUNT,
    IssuerSetup,
    RelayedCall,
    Scrubber,
    b64,
    owner_environment,
    refresh_expired_session,
    store_path,
    stored_session,
    write_store_item,
)
from tests.flow.transcript import Transcript

ADMIN_ID = "00000000-0000-4000-8000-00000000000a"
ADMIN_EMAIL = "admin@example.test"
PUBLISHABLE_KEY = "sb_publishable_fake-key"


def fake_jwt(name: str, aal: str) -> str:
    """An access token in the shape of Auth's: the CLI and the test read its payload without the signature."""
    header, payload = {"alg": "ES256"}, {"sub": ADMIN_ID, "aal": aal, "session_id": name}
    return f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}.signature-of-{name}"


class FakeProject:
    """Supabase Auth's refresh grant (supabase/auth internal/api/token_refresh.go: {refresh_token} in, the
    AccessTokenResponse of internal/tokens/service.go out, at the session's level) and the issuer's GET /requests, for
    the tokens it issued; every call that reached it is listed. A unit double: it proves the CLI's refresh and the
    transcript relay against the shapes read in those sources, not against Supabase. The real refresh is proven only by
    `-m issuer` (tests/flow/test_issuer.py i8_owner_login, which calls refresh_expired_session against the project)."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.refresh_token, self.access_token = "refresh-1", fake_jwt("access-1", "aal2")
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(FakeProjectHandler, self))
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def __enter__(self) -> "FakeProject":
        return self

    def __exit__(self, *_: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    def answer(self, method: str, path: str, headers: dict[str, str], body: Any) -> tuple[int, Any]:
        """headers: by lowercase name, as HTTP names are case-insensitive."""
        self.calls.append(f"{method} {path}")
        if headers.get("apikey") != PUBLISHABLE_KEY:
            return 401, {"message": "Invalid API key"}
        if method == "POST" and path == REFRESH_PATH and "authorization" not in headers:
            if body != {"refresh_token": self.refresh_token}:
                return 400, {"error": "invalid_grant", "error_description": "Invalid Refresh Token"}
            self.refresh_token, self.access_token = "refresh-2", fake_jwt("access-2", "aal2")
            user = {"id": ADMIN_ID, "email": ADMIN_EMAIL, "identities": [{"identity_data": {"email": ADMIN_EMAIL}}]}
            expires_at = int(time.time()) + 3600
            token = {"access_token": self.access_token, "token_type": "bearer", "expires_in": 3600}
            return 200, {**token, "expires_at": expires_at, "refresh_token": self.refresh_token, "user": user}
        if method == "GET" and path == "/functions/v1/issuer/requests":
            if headers.get("authorization") != f"Bearer {self.access_token}":
                return 401, {"error": "the access token is not valid or has expired: log in again"}
            return 200, {"requests": []}
        return 404, {"error": f"no route {path}"}


class FakeProjectHandler(http.server.BaseHTTPRequestHandler):
    def __init__(self, project: FakeProject, *args: Any) -> None:
        self.project = project
        super().__init__(*args)

    def do_GET(self) -> None:
        self._answer()

    def do_POST(self) -> None:
        self._answer()

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length)) if length > 0 else None
        headers = {name.lower(): value for name, value in self.headers.items()}
        status, answer = self.project.answer(self.command, self.path, headers, body)
        raw = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_a_stored_session_made_to_look_expired_is_refreshed_once_through_the_relay(tmp_path: Path) -> None:
    cli = tmp_path / "device-access"
    subprocess.run(["go", "build", "-o", str(cli), "./cmd/device-access"], cwd=REPO, check=True, capture_output=True)
    with FakeProject() as project:
        setup = IssuerSetup(project.url, PUBLISHABLE_KEY, "sb_secret_fake-key", ADMIN_EMAIL, "not-sent")
        t = Transcript(tmp_path / "transcript", owner_environment(tmp_path / "owner", setup), cli)
        scrub = Scrubber()
        scrub.hide_personal("admin email", ADMIN_EMAIL)
        config_dir = tmp_path / "owner"
        store_path(config_dir, SESSION_ACCOUNT).parent.mkdir(parents=True)
        session = {"access_token": project.access_token, "refresh_token": project.refresh_token, "user_id": ADMIN_ID}
        stored = json.dumps({**session, "expires_at": int(time.time()) + 3600, "email": ADMIN_EMAIL})
        write_store_item(config_dir, SESSION_ACCOUNT, b64(stored.encode()))  # as login stores the aal2 session
        assert stored_session(t, scrub) == f"aal2 of {ADMIN_ID}"

        refresh = refresh_expired_session(t, scrub, setup)

    assert refresh.listed.returncode == 0, refresh.listed.stderr
    assert refresh.refreshes == [RelayedCall("POST", REFRESH_PATH, 200)]
    assert refresh.session == f"aal2 of {ADMIN_ID}"
    assert refresh.renewed
    assert project.calls == [f"POST {REFRESH_PATH}", "GET /functions/v1/issuer/requests"]
    written = "\n".join(scrub(line) for line in t.lines)
    assert written.count("grant_type=refresh_token") == 1
    for value in ("refresh-1", "refresh-2", fake_jwt("access-1", "aal2"), fake_jwt("access-2", "aal2"), ADMIN_EMAIL):
        assert value not in written
    assert "<refresh token of the owner's CLI>" in written
