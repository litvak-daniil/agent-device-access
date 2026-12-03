"""The hub on a local Supabase stack, live: the function's routes, the RPCs and the Realtime doorbell, each through the
real HTTP or WebSocket API, as the owner, a member and a device.

Run, from the repository root, with the stack started (supabase start) and the database reset (supabase db reset):

    uv run python supabase/tests/hub_live.py <state dir outside the repository>

The state dir keeps what a second run, or the next program, reuses: owner.json (the owner's id, email and password,
0600), functions.env (OWNER_SEED and HUB_OWNERS, 0600) and serve.log. When the function does not answer the owner as
the owner, the script starts `supabase functions serve --env-file <state dir>/functions.env` in the background and
leaves it running. Each run writes transcript-<UTC time>.jsonl there: every request and answer, secrets masked.
Exit 0 when every check passed; the first failed check stops the run with exit 1.
"""

import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from websockets.sync.client import ClientConnection, connect

REPO = Path(__file__).resolve().parents[2]
HTTP_TIMEOUT_S = 30.0
SERVE_START_S = 120.0
REALTIME_WAIT_S = 15.0
# config.toml reads the Google client from the environment; any value serves a local stack.
CLI_ENV = {"SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID": "local", "SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET": "local"}
SECRET_FIELDS = {
    "password",
    "access_token",
    "refresh_token",
    "token",
    "invite",
    "apikey",
    "authorization",
    "signed",
    "p_signed",
}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_key_b64(key: Ed25519PrivateKey) -> str:
    return b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def sign_blob(key: Ed25519PrivateKey, payload: dict[str, Any]) -> str:
    p = b64(json.dumps(payload, separators=(",", ":")).encode())
    return p + "." + b64(key.sign(p.encode()))


def open_blob(blob: str, public_key: str) -> dict[str, Any]:
    """The payload of a signed blob, after its signature checked (raises InvalidSignature otherwise)."""
    p, signature = blob.split(".")
    Ed25519PublicKey.from_public_bytes(unb64(public_key)).verify(unb64(signature), p.encode())
    payload: dict[str, Any] = json.loads(unb64(p))
    return payload


def masked(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: "<masked>" if key.lower() in SECRET_FIELDS else masked(item) for key, item in value.items()}
    if isinstance(value, list):
        return [masked(item) for item in value]
    return value


class CheckFailed(Exception):
    pass


@dataclass
class Run:
    api: str
    publishable: str
    secret: str
    transcript: Path
    requests: int = 0
    checks: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def record(self, entry: dict[str, Any]) -> None:
        with self.lock, self.transcript.open("a") as out:
            out.write(json.dumps(masked(entry)) + "\n")

    def check(self, condition: bool, what: str, detail: Any = None) -> None:
        self.record({"check": what, "passed": condition})
        if not condition:
            raise CheckFailed(f"{what}: {json.dumps(masked(detail))[:600]}")
        self.checks += 1

    def http(
        self, method: str, path: str, body: Any = None, token: str | None = None, apikey: str | None = None
    ) -> tuple[int, Any]:
        headers = {"apikey": apikey or self.publishable, "Accept": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.api + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_S) as response:
                status, text = response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read().decode()
        answer = json.loads(text) if text else None
        with self.lock:
            self.requests += 1
        self.record({"at": time.time(), "request": [method, path, body], "status": status, "answer": answer})
        return status, answer

    def hub(self, method: str, route: str, token: str | None, body: Any = None) -> tuple[int, Any]:
        return self.http(method, f"/functions/v1/hub{route}", body, token)

    def login(self, email: str, password: str) -> tuple[str, str]:
        """The access token and user id of a password login."""
        status, answer = self.http("POST", "/auth/v1/token?grant_type=password", {"email": email, "password": password})
        self.check(status == 200, f"{email.split('@')[0]} logs in with the password", answer)
        return answer["access_token"], answer["user"]["id"]

    def rpc(self, name: str, token: str, args: dict[str, Any]) -> tuple[int, Any]:
        return self.http("POST", f"/rest/v1/rpc/{name}", args, token)

    def order_row(self, token: str, order_id: str) -> list[dict[str, Any]]:
        status, rows = self.http("GET", f"/rest/v1/hub_orders?order_id=eq.{order_id}", token=token)
        self.check(status == 200, "PostgREST reads hub_orders", rows)
        return list(rows)


def cli(*args: str, stdout: Any = subprocess.PIPE) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["supabase", *args], cwd=REPO, env={**os.environ, **CLI_ENV}, stdout=stdout, text=True, check=True
    )


def write_secret(path: Path, text: str) -> None:
    path.touch(mode=0o600)
    path.write_text(text)


def owner_and_function(run: Run, state: Path) -> tuple[dict[str, str], Ed25519PrivateKey]:
    """The owner of owner.json (made with a fresh owner key on the first run) and the function serving with his key."""
    owner_file, env_file = state / "owner.json", state / "functions.env"
    if not owner_file.exists():
        email = f"owner-{secrets.token_hex(4)}@example.invalid"
        password = secrets.token_urlsafe(24)
        status, user = run.http(
            "POST",
            "/auth/v1/admin/users",
            {"email": email, "password": password, "email_confirm": True},
            apikey=run.secret,
        )
        run.check(status == 200, "the admin API creates the owner", user)
        write_secret(owner_file, json.dumps({"id": user["id"], "email": email, "password": password}))
        write_secret(env_file, f"OWNER_SEED={b64(os.urandom(32))}\nHUB_OWNERS={user['id']}\n")
    owner = json.loads(owner_file.read_text())
    seed = next(line.split("=", 1)[1] for line in env_file.read_text().splitlines() if line.startswith("OWNER_SEED="))
    token, _ = run.login(owner["email"], owner["password"])
    if run.hub("GET", "/me", token)[1].get("owner") is not True:
        log = (state / "serve.log").open("a")
        subprocess.Popen(
            ["supabase", "functions", "serve", "--env-file", str(env_file)],
            cwd=REPO,
            env={**os.environ, **CLI_ENV},
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.monotonic() + SERVE_START_S
        while True:
            try:
                answer = run.hub("GET", "/me", token)[1]
            except (OSError, json.JSONDecodeError):
                answer = None
            if isinstance(answer, dict) and answer.get("owner") is True:
                break
            run.check(time.monotonic() < deadline, "functions serve answers the owner in time", answer)
            time.sleep(2)
    return owner, Ed25519PrivateKey.from_private_bytes(unb64(seed))


class Doorbell:
    """A Realtime channel with one postgres_changes binding on hub_orders, as CONTRACT.md "Realtime" joins it."""

    def __init__(self, socket: ClientConnection, token: str, event: str, filter_text: str) -> None:
        self.socket = socket
        binding = {"event": event, "schema": "public", "table": "hub_orders", "filter": filter_text}
        join = {"config": {"postgres_changes": [binding]}, "access_token": token}
        self.socket.send(json.dumps({"topic": "realtime:hub", "event": "phx_join", "payload": join, "ref": "1"}))
        self.wait(lambda frame: frame["event"] == "system" and frame["payload"].get("status") == "ok")

    def wait(self, wanted: Any) -> dict[str, Any] | None:
        """The first frame wanted takes, or None after REALTIME_WAIT_S."""
        deadline = time.monotonic() + REALTIME_WAIT_S
        while (left := deadline - time.monotonic()) > 0:
            try:
                frame: dict[str, Any] = json.loads(self.socket.recv(timeout=left))
            except TimeoutError:
                return None
            if wanted(frame):
                return frame
        return None

    def change(self, kind: str, order_id: str, status: str) -> dict[str, Any] | None:
        """The first change of that kind that leaves the order in that status, or None."""
        return self.wait(
            lambda frame: (
                frame["event"] == "postgres_changes"
                and frame["payload"]["data"]["type"] == kind
                and frame["payload"]["data"]["record"].get("order_id") == order_id
                and frame["payload"]["data"]["record"].get("status") == status
            )
        )


def change_login_email(run: Run, user_id: str, email: str) -> None:
    """The member changes his login's email in Auth, as a confirmed change through the admin API does it."""
    status, user = run.http(
        "PUT", f"/auth/v1/admin/users/{user_id}", {"email": email, "email_confirm": True}, apikey=run.secret
    )
    run.check(status == 200 and user["email"] == email, "the admin API changes the member's login email", user)


def ring_audit_rows(run: Run, order_id: str) -> int:
    """How many ring rows hub_audit holds for the order, read with the secret key."""
    status, rows = run.http(
        "GET", f"/rest/v1/hub_audit?select=id&action=eq.ring&detail->>order_id=eq.{order_id}", apikey=run.secret
    )
    run.check(status == 200, "the secret key reads hub_audit", rows)
    return len(rows)


def check_invites_voided(run: Run, owner_token: str, owner_id: str, owner_pub: str, name: str) -> None:
    """A new invite of a name voids the earlier unused one; removing the device voids the unused ones of its name."""
    invite_body = {"name": name, "kinds": ["echo"], "hub": run.api, "hub_key": run.publishable}
    invites = []
    for _ in range(2):
        status, added = run.hub("POST", "/devices/add", owner_token, invite_body)
        run.check(status == 200, f"/devices/add {name}", added)
        invites.append(open_blob(added["invite"], owner_pub))
    node_key = public_key_b64(Ed25519PrivateKey.generate())
    status, refused = run.hub("POST", "/join", None, {"token": invites[0]["token"], "node_key": node_key})
    run.check(status == 401, "the first invite of a name, voided by the second, does not join", refused)
    status, joined = run.hub("POST", "/join", None, {"token": invites[1]["token"], "node_key": node_key})
    run.check(status == 200 and joined["name"] == name, "the second invite joins", joined)

    # An unused invite of the name, as one left from before the review fixes (or from two adds at once).
    left_token = b64(os.urandom(32))
    left_row = {
        "token_sha256": hashlib.sha256(left_token.encode()).hexdigest(),
        "name": name,
        "kinds": ["echo"],
        "created_by": owner_id,
        "exp": datetime.fromtimestamp(time.time() + 3600, UTC).isoformat(),
    }
    status, stored = run.http("POST", "/rest/v1/hub_invites", left_row, apikey=run.secret)
    run.check(status == 201, "the secret key stores an unused invite of the device's name", stored)
    status, removed = run.hub("POST", "/devices/remove", owner_token, {"name": name})
    run.check(status == 200 and removed == {"removed": name}, f"/devices/remove {name}", removed)
    intruder_key = public_key_b64(Ed25519PrivateKey.generate())
    status, refused = run.hub("POST", "/join", None, {"token": left_token, "node_key": intruder_key})
    run.check(status == 401, "an invite from before the removal does not join under the removed name", refused)


def realtime(run: Run) -> ClientConnection:
    url = run.api.replace("http", "ws", 1) + f"/realtime/v1/websocket?apikey={run.publishable}&vsn=1.0.0"
    return connect(url, open_timeout=HTTP_TIMEOUT_S)


def scenario(run: Run, state: Path) -> None:
    owner, owner_key = owner_and_function(run, state)
    owner_pub = public_key_b64(owner_key)
    owner_token, owner_id = run.login(owner["email"], owner["password"])
    status, me = run.hub("GET", "/me", owner_token)
    run.check(status == 200 and me["owner"] and me["name"] == "owner" and me["aal"] == "aal1", "owner /me", me)

    tag = secrets.token_hex(3)
    device_name, member_name = f"live-dev-{tag}", f"live-member-{tag}"
    member_email = f"member-{tag}@example.invalid"

    # Members: one created with a random password returned once.
    body = {"email": member_email, "name": member_name, "devices": [device_name], "kinds": ["echo", "exec"]}
    status, added = run.hub("POST", "/members/add", owner_token, body)
    run.check(status == 200 and isinstance(added.get("password"), str), "/members/add returns a new password", added)
    status, again = run.hub("POST", "/members/add", owner_token, body)
    run.check(status == 200 and "password" not in again, "/members/add again keeps the user", again)
    member_token, member_id = run.login(member_email, added["password"])
    status, members = run.hub("GET", "/members", owner_token)
    run.check(status == 200 and any(m["name"] == member_name for m in members), "GET /members lists him", members)
    status, refused = run.hub("GET", "/members", member_token)
    run.check(status == 403, "a member is refused an owner's route", refused)

    # A device: invite, join, login.
    invite_body = {"name": device_name, "kinds": ["echo", "exec"], "hub": run.api, "hub_key": run.publishable}
    status, added_device = run.hub("POST", "/devices/add", owner_token, invite_body)
    run.check(status == 200, "/devices/add signs an invite", added_device)
    invite = open_blob(added_device["invite"], owner_pub)
    run.check(
        list(invite) == ["v", "typ", "name", "owner_key", "hub", "hub_key", "token", "kinds", "exp"]
        and invite["owner_key"] == owner_pub
        and invite["hub"] == run.api
        and invite["exp"] == added_device["exp"],
        "the invite is signed by the owner key, its fields in order",
        invite,
    )
    node_key = Ed25519PrivateKey.generate()
    join_body = {"token": invite["token"], "node_key": public_key_b64(node_key)}
    status, joined = run.hub("POST", "/join", None, join_body)
    run.check(status == 200 and joined["name"] == device_name, "/join answers the device's login", joined)
    run.check(joined["email"].startswith(f"device-{device_name}-"), "the device's email", joined["email"])
    status, again = run.hub("POST", "/join", None, join_body)
    run.check(status == 401, "a used invite is refused", again)
    status, taken = run.hub("POST", "/devices/add", owner_token, invite_body)
    run.check(status == 409, "/devices/add refuses a name in use", taken)
    device_token, device_id = run.login(joined["email"], joined["password"])

    status, me = run.hub("GET", "/me", member_token)
    run.check(status == 200 and [d["name"] for d in me["devices"]] == [device_name], "member /me shows his device", me)

    # Access: anon reads nothing, authenticated no device or member row.
    status, answer = run.http("GET", "/rest/v1/hub_orders?select=order_id")
    run.check(status in (401, 403) and answer["code"] == "42501", "anon cannot read hub_orders", answer)
    status, answer = run.http("GET", "/rest/v1/hub_devices?select=name", token=device_token)
    run.check(status in (401, 403) and answer["code"] == "42501", "a device cannot read hub_devices", answer)
    status, answer = run.http("GET", "/rest/v1/hub_members?select=name", token=member_token)
    run.check(status in (401, 403) and answer["code"] == "42501", "a member cannot read hub_members", answer)

    # An order rings the device's doorbell; the take rings the member's.
    with realtime(run) as device_socket, realtime(run) as member_socket:
        device_bell = Doorbell(device_socket, device_token, "*", f"device=eq.{device_id}")
        member_bell = Doorbell(member_socket, member_token, "UPDATE", f"asked_by=eq.{member_id}")
        order_body = {"device": device_name, "kind": "echo", "args": {"text": "hi & bye"}, "agent": "claude"}
        status, order = run.hub("POST", "/order", member_token, order_body)
        run.check(status == 200 and order["host_key"] == public_key_b64(node_key), "/order signs an order", order)
        first = order["order_id"]
        frame = device_bell.change("INSERT", first, "new")
        run.check(frame is not None, "the device's channel gets the INSERT of the order", frame)
        rows = run.order_row(member_token, first)
        run.check(len(rows) == 1 and rows[0]["status"] == "new", "the member reads his order: new", rows)
        run.check(run.order_row(owner_token, first) == [], "the owner, who did not ask, does not see it")
        status, rung = run.rpc("order_ring", member_token, {"p_order_id": first})
        run.check(status == 200 and rung == "new", "order_ring answers new", rung)
        frame = device_bell.change("UPDATE", first, "new")
        run.check(frame is not None, "the ring is an UPDATE on the device's channel", frame)
        rung_at = run.order_row(member_token, first)[0]["rung_at"]
        status, rung = run.rpc("order_ring", member_token, {"p_order_id": first})
        run.check(status == 200 and rung == "new", "a ring within 5 s of the last answers new", rung)
        rows = run.order_row(member_token, first)
        run.check(rows[0]["rung_at"] == rung_at, "a ring within 5 s of the last leaves rung_at", rows)
        run.check(ring_audit_rows(run, first) == 1, "a ring within 5 s of the last writes no audit row")
        status, rung = run.rpc("order_ring", device_token, {"p_order_id": first})
        run.check(status == 400 and rung["message"] == "not your order", "a device cannot ring", rung)

        status, refused = run.hub("POST", "/order", member_token, {**order_body, "kind": "info"})
        run.check(status == 403, "an order outside the rule is refused", refused)
        unknown = f"live-none-{tag}"
        status, refused = run.hub("POST", "/order", member_token, {**order_body, "device": unknown})
        run.check(
            status == 403 and refused == {"error": f"your rule does not name the device {unknown}"},
            "a member's order on a device outside his rule is refused alike whether it exists or not",
            refused,
        )

        # Six more orders, then two takers at once, each taking until none is left: one order per take, the oldest
        # first, each order exactly once.
        ids = [first]
        for n in range(6):
            status, more = run.hub("POST", "/order", member_token, {**order_body, "args": {"text": f"n{n}"}})
            run.check(status == 200, f"order {n + 2}", more)
            ids.append(more["order_id"])
        takes: list[list[Any]] = [[], []]

        def take_all(slot: int) -> None:
            while True:
                status, answer = run.rpc("node_take", device_token, {"p_version": "live-test"})
                takes[slot].append(answer)
                if status != 200 or answer["orders"] == []:
                    return

        threads = [threading.Thread(target=take_all, args=(slot,)) for slot in (0, 1)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        take_answers = takes[0] + takes[1]
        run.check(
            all("orders" in a and len(a["orders"]) <= 1 for a in take_answers), "one order per take at most", takes
        )
        taken = [o["order_id"] for a in take_answers for o in a["orders"]]
        run.check(sorted(taken) == sorted(ids), "two concurrent takers get each order exactly once", taken)
        for slot in takes:
            positions = [ids.index(o["order_id"]) for a in slot for o in a["orders"]]
            run.check(positions == sorted(positions), "each taker gets the orders oldest first", takes)
        run.check(
            all(isinstance(a["now"], float | int) for a in take_answers), "node_take returns the hub's time", takes
        )
        frame = member_bell.change("UPDATE", first, "taken")
        run.check(frame is not None, "the take is an UPDATE on the member's channel", frame)

    signed = next(o["signed"] for a in take_answers for o in a["orders"] if o["order_id"] == first)
    payload = open_blob(signed, owner_pub)
    run.check(
        list(payload) == ["v", "typ", "order_id", "sub", "host", "host_key", "kind", "args", "issued_at", "exp"]
        and payload["sub"] == f"{member_name}/claude"
        and payload["host_key"] == public_key_b64(node_key)
        and payload["exp"] == payload["issued_at"] + 300,
        "the device opens the order with the owner key",
        payload,
    )

    # The answer, signed by the node key, read back by the member.
    answer_payload = {
        "v": 4,
        "typ": "answer",
        "order_id": first,
        "host": device_name,
        "decision": "accepted",
        "reason": "",
        "sender": payload["sub"],
        "output": "hi & bye",
        "exit_code": None,
    }
    answer_blob = sign_blob(node_key, answer_payload)
    status, answered = run.rpc("node_answer", device_token, {"p_order_id": first, "p_signed": answer_blob})
    run.check(status in (200, 204), "node_answer stores the answer", answered)
    status, again = run.rpc("node_answer", device_token, {"p_order_id": first, "p_signed": answer_blob})
    run.check(status == 400 and again["message"] == "not a taken order of this device", "no second answer", again)
    rows = run.order_row(member_token, first)
    run.check(rows[0]["status"] == "answered", "the member sees answered", rows)
    status, answers = run.http("GET", f"/rest/v1/hub_answers?order_id=eq.{first}", token=member_token)
    run.check(status == 200 and len(answers) == 1, "the member reads the answer", answers)
    run.check(open_blob(answers[0]["signed"], public_key_b64(node_key)) == answer_payload, "the node key signed it")

    # The member's login changes its email: the owner still narrows and removes him by the email he added.
    new_email = f"member-{tag}-new@example.invalid"
    change_login_email(run, member_id, new_email)
    status, members = run.hub("GET", "/members", owner_token)
    listed = next((m for m in members if m["name"] == member_name), None) if status == 200 else None
    run.check(
        listed is not None and listed["email"] == new_email and listed["added_email"] == member_email,
        "GET /members shows the login's email now and the one he was added with",
        members,
    )
    narrow = {"email": member_email, "name": member_name, "devices": [device_name], "kinds": ["echo"]}
    status, narrowed = run.hub("POST", "/members/add", owner_token, narrow)
    run.check(
        status == 200 and narrowed == {"user_id": member_id, "email": member_email, "name": member_name},
        "/members/add with the email he was added with narrows his rule, without a new login",
        narrowed,
    )
    status, refused = run.hub("POST", "/order", member_token, {**order_body, "kind": "exec", "args": {"cmd": "id"}})
    narrowed_refusal = {"error": "your rule does not allow exec"}
    run.check(status == 403 and refused == narrowed_refusal, "the narrowed rule holds", refused)

    # Removing the member takes his orders; removing the device ends its login.
    status, removed = run.hub("POST", "/members/remove", owner_token, {"email": member_email})
    run.check(status == 200 and removed == {"removed": member_email}, "/members/remove by the email added", removed)
    run.check(run.order_row(device_token, ids[1]) == [], "the removed member's orders are gone")
    status, login = run.http(
        "POST", "/auth/v1/token?grant_type=password", {"email": new_email, "password": added["password"]}
    )
    run.check(status == 400, "the removed member cannot log in", login)
    status, removed = run.hub("POST", "/devices/remove", owner_token, {"name": device_name})
    run.check(status == 200 and removed == {"removed": device_name}, "/devices/remove", removed)
    status, login = run.http(
        "POST", "/auth/v1/token?grant_type=password", {"email": joined["email"], "password": joined["password"]}
    )
    run.check(status == 400, "the removed device cannot log in", login)
    status, me = run.hub("GET", "/me", owner_token)
    run.check(device_name not in [d["name"] for d in me["devices"]], "the device is gone from /me", me)
    check_invites_voided(run, owner_token, owner_id, owner_pub, f"live-void-{tag}")
    run.record({"owner_id": owner_id})


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write(__doc__ or "")
        return 2
    state = Path(sys.argv[1]).resolve()
    if state.is_relative_to(REPO):
        sys.stderr.write("the state dir must be outside the repository: it holds the owner's password\n")
        return 2
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    status = json.loads(cli("status", "-o", "json").stdout)
    transcript = state / f"transcript-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.jsonl"
    run = Run(status["API_URL"], status["PUBLISHABLE_KEY"], status["SECRET_KEY"], transcript)
    try:
        scenario(run, state)
    except CheckFailed as failed:
        sys.stderr.write(f"FAIL {failed}\n{run.checks} checks passed, {run.requests} requests, {transcript}\n")
        return 1
    sys.stdout.write(f"PASS {run.checks} checks, {run.requests} requests, transcript {transcript}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
