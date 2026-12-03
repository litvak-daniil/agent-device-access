"""What a flow test's transcript must never carry, and what it keeps. Runs by default, without a hub."""

import socket
import sys
import tempfile
from pathlib import Path

import pytest

from tests.flow import transcript
from tests.flow.transcript import Transcript, mask

JWT_SAMPLE = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLW9mLXRoZS10b2tlbg"
PUBLIC_KEY = "iwnT0PYA3W-6LgjxtnETGgpX1K4OX4Bw1n5b2ZGiinQ"
SIGNED = "eyJ2Ijo0LCJ0eXAiOiJvcmRlciJ9." + "A" * 86


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        (f"Authorization: Bearer {JWT_SAMPLE}", "Authorization: Bearer <jwt>"),
        (f"printf '%s\\n' '{SIGNED}' | sudo", "printf '%s\\n' '<signed blob>' | sudo"),
        ("DEVICE_ACCESS_PASSWORD=Zk3-9_x", "DEVICE_ACCESS_PASSWORD=<password>"),
        ("https://abcdefghijklmnopqrst.supabase.co/functions/v1/hub", "https://<project>.supabase.co/functions/v1/hub"),
        ("http://127.0.0.1:54321#sb_publishable_ACJ-1_x", "http://127.0.0.1:54321#sb_publishable_<key>"),
        ("apikey sb_secret_N7x-1", "apikey <secret key>"),
        ("owner anna@example.com", "owner <email>"),
        ("member e2e-1-person@example.invalid", "member e2e-1-person@example.invalid"),
        (f"{tempfile.gettempdir()}/flow0 {Path.home()}/x", "<tmp>/flow0 ~/x"),
        (f'{{"hostname":"{socket.gethostname()}"}}', '{"hostname":"<hostname>"}'),
        (f"node key {PUBLIC_KEY}", f"node key {PUBLIC_KEY}"),
    ],
)
def test_the_mask_hides_secrets_and_names_and_keeps_public_keys_and_test_addresses(text: str, masked: str) -> None:
    assert mask(text) == masked


def test_a_run_is_written_with_its_command_stdin_exit_and_outputs_and_a_hidden_secret_never_reaches_the_file(
    tmp_path: Path,
) -> None:
    t = Transcript(tmp_path / "2026-12-03" / "120000-flow.txt")
    secret = t.hide("s3cret-pw")
    command = [sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read()); print('oops', file=sys.stderr)"]

    done = t.run(["[owner]", "device-access", "login"], command, env={}, stdin=f"anna\n{secret}\n", timeout_s=30)
    path = t.write()

    assert done.returncode == 0
    lines = path.read_text().splitlines()
    assert lines[0].endswith("] $ '[owner]' device-access login")
    assert lines[1:4] == ["  stdin:", "    anna", "    <secret>"]
    assert lines[4].startswith("  exit 0 in ")
    assert lines[5:] == ["  stdout:", "    anna", "    <secret>", "  stderr:", "    oops"]


def test_a_secret_the_placeholder_holds_fails_the_write(tmp_path: Path) -> None:
    t = Transcript(tmp_path / "flow.txt")
    t.hide("secret")
    t.note("the password is secret")

    with pytest.raises(RuntimeError, match="1 registered secret"):
        t.write()


def test_a_run_goes_under_the_utc_date_and_is_headed_by_its_replay_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(transcript, "TRANSCRIPTS", tmp_path)

    t = Transcript.for_run("flow", "uv run pytest -m hub tests/flow")

    assert t.path.parent.parent == tmp_path
    assert t.path.name.endswith("-flow.txt")
    assert t.lines[0].endswith("# replay: uv run pytest -m hub tests/flow")
