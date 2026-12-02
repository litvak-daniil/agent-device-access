"""What tests/smoke/device_smoke.py reads from the CLI, checked without a device."""

import base64
import os
import subprocess
import time
from pathlib import Path

import pytest

from tests.flow.build import REPO
from tests.smoke.device_smoke import DAY_S, token_of

NODE_KEY = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode()
# Nothing listens there: an add makes the owner key, then waits for a join that no gateway can show.
NO_GATEWAY = "http://127.0.0.1:9"


@pytest.fixture(scope="module")
def cli_binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    binary = tmp_path_factory.mktemp("cli") / ("device-access.exe" if os.name == "nt" else "device-access")
    subprocess.run(["go", "build", "-o", str(binary), "./cmd/device-access"], cwd=REPO, check=True, capture_output=True)
    return binary


class Owner:
    def __init__(self, binary: Path, config: Path) -> None:
        self.binary = binary
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("DEVICE_ACCESS_")}
        self.env |= {"DEVICE_ACCESS_STORE": "file", "XDG_CONFIG_HOME": str(config)}
        (config / "device-access").mkdir()
        (config / "device-access" / "known_devices").write_text(f"box {NODE_KEY}\n", encoding="utf-8")
        self.owner_key = config / "device-access" / "secrets" / "owner-key"

    def make_key(self) -> None:
        """The owner key in the file store, as the first add makes it."""
        self.owner_key.parent.mkdir(mode=0o700)
        seed = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
        self.owner_key.write_text(seed + "\n", encoding="utf-8")
        self.owner_key.chmod(0o600)

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.binary), *args], env=self.env, capture_output=True, text=True, timeout=60, check=False
        )


@pytest.fixture
def owner(cli_binary: Path, tmp_path: Path) -> Owner:
    return Owner(cli_binary, tmp_path)


def test_the_first_add_makes_the_owner_key_and_the_next_keeps_it(owner: Owner) -> None:
    owner.env["DEVICE_ACCESS_GATEWAYS"] = NO_GATEWAY
    add = ("add", "box-2", "--arch", "arm64", "--sha256", "0" * 64, "--wait", "1s")

    made = owner.run(*add)
    key = owner.owner_key.read_text(encoding="utf-8")
    again = owner.run(*add)

    assert made.returncode == 1 and "owner key created" in made.stderr
    assert again.returncode == 1 and "owner key created" not in again.stderr
    assert owner.owner_key.read_text(encoding="utf-8") == key


def test_a_pass_names_its_kinds_its_day_and_the_jti_revoke_takes(owner: Owner) -> None:
    owner.make_key()

    made = owner.run("pass", "ci", "--devices", "box", "--kinds", "info,exec", "--days", "1")

    token = token_of(made.stdout.strip())
    assert made.returncode == 0 and made.stdout.count("\n") == 1
    assert token["kinds"] == ["info", "exec"]
    assert 0 < DAY_S - (token["exp"] - time.time()) < 5 * 60
    assert f"device-access revoke {token['jti']}" in made.stderr


def test_a_removed_device_is_listed_nowhere_and_gets_no_new_pass(owner: Owner) -> None:
    owner.make_key()

    removed = owner.run("remove", "box")
    listed = owner.run("devices")
    again, no_pass = owner.run("remove", "box"), owner.run("pass", "late", "--devices", "box", "--days", "1")

    assert removed.returncode == 0 and "removed box" in removed.stderr
    assert listed.returncode == 0 and "no device enrolled" in listed.stdout
    assert again.returncode == 1
    assert no_pass.returncode == 1 and no_pass.stdout == ""
