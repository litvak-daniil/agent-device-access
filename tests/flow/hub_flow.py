"""One run of the flow tests against one hub: the owner's CLI, and the devices and members the run adds through it,
removed again when the run ends."""

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from tests.flow.actors import CliUser, Device, invite_of, login_of
from tests.flow.build import sha256_of
from tests.flow.transcript import Transcript

HUB_ENV = "DEVICE_ACCESS_TEST_HUB"
OWNER_FILE_ENV = "DEVICE_ACCESS_TEST_OWNER_FILE"
# The one line add prints is not run here: join gets the invite in it straight. Nothing listens on port 9.
STAND_IN_DOWNLOAD = "http://127.0.0.1:9/device-access"


@dataclass(frozen=True)
class HubSettings:
    """The hub link and the owner's login, which an Auth user whose id is in the function's HUB_OWNERS holds."""

    link: str
    owner_email: str
    owner_password: str

    @property
    def url(self) -> str:
        return self.link.split("#", 1)[0]

    @classmethod
    def from_env(cls) -> "HubSettings":
        link, owner_file = os.environ.get(HUB_ENV, ""), os.environ.get(OWNER_FILE_ENV, "")
        if link == "" or owner_file == "":
            raise RuntimeError(
                f"set {HUB_ENV} to the hub link (http://127.0.0.1:54321#<publishable key> for the local stack) and "
                f"{OWNER_FILE_ENV} to a JSON file with the owner's email and password (supabase/tests/hub_live.py "
                "writes <state dir>/owner.json); tests/flow/conftest.py says how to run"
            )
        owner = json.loads(Path(owner_file).read_text())
        return cls(link=link, owner_email=owner["email"], owner_password=owner["password"])


@dataclass
class HubFlow:
    settings: HubSettings
    binary: Path
    root: Path
    transcript: Transcript
    tag: str = field(default_factory=lambda: secrets.token_hex(3))
    devices: list[Device] = field(default_factory=list)
    removed_devices: set[str] = field(default_factory=set)
    member_emails: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.transcript.hide(self.settings.owner_password)
        self.owner = self.user("owner")

    def user(self, label: str, extra_env: dict[str, str] | None = None) -> CliUser:
        config_dir = self.root / "users" / label
        config_dir.mkdir(parents=True, exist_ok=True)
        return CliUser(label, self.binary, config_dir, self.transcript, extra_env or {})

    def name(self, short: str) -> str:
        """A device's or member's name of this run: reruns against one hub do not collide."""
        return f"e2e-{self.tag}-{short}"

    def log_in_owner(self) -> None:
        stdin = f"{self.settings.owner_email}\n{self.settings.owner_password}\n"
        done = self.owner.run("login", "--password", self.settings.link, stdin=stdin)
        assert done.returncode == 0, done.stderr

    def add_device(self, short: str, kinds: list[str], *, start: bool = True) -> Device:
        """The owner's add, the device's join with the invite of the line add printed, and its node started."""
        name = self.name(short)
        args = ["add", name, "--kinds", ",".join(kinds), "--download-url", STAND_IN_DOWNLOAD]
        added = self.owner.run(*args, "--sha256", sha256_of(self.binary))
        assert added.returncode == 0, added.stderr
        device = Device(name, self.binary, self.root / "devices" / name, self.transcript)
        self.devices.append(device)
        joined = device.join(self.transcript.hide(invite_of(added.stdout)))
        assert joined.returncode == 0, joined.stderr
        assert f"joined {self.settings.url} as {name} " in joined.stdout
        if start:
            device.start()
            device.wait_until_up()
        return device

    def remove_device(self, device: Device) -> None:
        done = self.owner.run("remove", device.name)
        assert done.returncode == 0, done.stderr
        self.removed_devices.add(device.name)

    def add_person(self, short: str, devices: list[Device], kinds: list[str]) -> CliUser:
        """A member with a password the owner sets, who logs in with login --password."""
        email = f"{self.name(short)}@example.invalid"
        password = self.transcript.hide(secrets.token_urlsafe(18))
        added = self._add_member(email, short, devices, kinds, password)
        assert added == "", "member add printed a login for an email that got the owner's password"
        person = self.user(self.name(short))
        logged_in = person.run("login", "--password", self.settings.link, stdin=f"{email}\n{password}\n")
        assert logged_in.returncode == 0, logged_in.stderr
        return person

    def add_agent(self, short: str, devices: list[Device], kinds: list[str]) -> CliUser:
        """A member whose login the hub makes; it acts with the hub link and that login in its environment."""
        email = f"{self.name(short)}@example.invalid"
        login = login_of(self._add_member(email, short, devices, kinds, None))
        self.transcript.hide(login["DEVICE_ACCESS_PASSWORD"])
        assert login["DEVICE_ACCESS_EMAIL"] == email
        return self.user(self.name(short), {"DEVICE_ACCESS_HUB": self.settings.link, **login})

    def remove_member(self, user: CliUser) -> None:
        email = f"{user.label}@example.invalid"
        done = self.owner.run("member", "remove", email)
        assert done.returncode == 0, done.stderr
        self.member_emails.remove(email)

    def _add_member(self, email: str, short: str, devices: list[Device], kinds: list[str], password: str | None) -> str:
        args = ["member", "add", email, "--devices", ",".join(d.name for d in devices), "--kinds", ",".join(kinds)]
        args += ["--name", self.name(short)]
        if password is None:
            added = self.owner.run(*args)
        else:
            added = self.owner.run(*args, "--password-stdin", stdin=password + "\n")
        assert added.returncode == 0, added.stderr
        self.member_emails.append(email)
        return added.stdout

    def close(self) -> list[str]:
        """Stops the nodes, removes what the run added, attaches the node logs; returns what failed."""
        failures = []
        for device in self.devices:
            if device.running:
                device.stop()
            if device.name in self.removed_devices:
                continue
            done = self.owner.run("remove", device.name)
            if done.returncode != 0:
                failures.append(f"remove {device.name}: {done.stderr.strip()}")
        for email in self.member_emails:
            done = self.owner.run("member", "remove", email)
            if done.returncode != 0:
                failures.append(f"member remove {email}: {done.stderr.strip()}")
        for log in sorted((self.root / "devices").glob("*.log")):
            self.transcript.attach(f"the log of {log.stem}", log.read_text())
        return failures
