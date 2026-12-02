"""What a published transcript must never carry, and where a VM test's run writes it. Runs by default, no VM."""

import http.server
import json
import tempfile
import threading
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.flow import transcript
from tests.flow.test_issuer import REFRESH_PATH, IssuerSetup, ProjectRelay, Scrubber
from tests.flow.transcript import PROJECT_ROOT, Transcript, mask

ECHO = Path("/bin/echo")
ADMIN_EMAIL = "admin@example.test"


def test_the_mask_hides_the_temp_dir_the_home_and_a_supabase_project_host() -> None:
    temp_dir = tempfile.gettempdir()
    line = f"{temp_dir}/run.log {Path.home()}/x https://abcdefghijklmnopqrst.supabase.co/functions/v1/issuer"

    masked = mask(line)

    assert masked == "<tmp>/run.log ~/x https://<project>.supabase.co/functions/v1/issuer"


def test_the_mask_hides_the_resolved_temp_dir_too() -> None:
    resolved = str(Path(tempfile.gettempdir()).resolve())

    assert mask(f"{resolved}/a") == "<tmp>/a"


def test_a_transcript_is_written_into_a_directory_that_does_not_exist_yet(tmp_path: Path) -> None:
    directory = tmp_path / "transcripts" / "2026-12-01"
    t = Transcript(directory / "v3-quick-start-run1", {}, tmp_path / "device-access")
    t.note("quick start run 1")
    t.record("Q1", True, "1 lines")

    t.write(1)

    assert sorted(path.name for path in directory.iterdir()) == ["v3-quick-start-run1.json", "v3-quick-start-run1.txt"]
    text = (directory / "v3-quick-start-run1.txt").read_text()
    assert [line.split("] ", 1)[1] for line in text.splitlines()] == ["# quick start run 1", "# Q1 PASS: 1 lines"]
    results = json.loads((directory / "v3-quick-start-run1.json").read_text())
    criteria = {"Q1": {"passed": True, "detail": "1 lines"}}
    assert results == {"run": 1, "criteria": criteria, "measured": {}, "polls_not_written": 0}


def test_a_run_s_transcript_goes_to_tests_flow_transcripts_under_the_utc_date_the_run_started(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(transcript, "TRANSCRIPTS", tmp_path)
    before = datetime.now(UTC).date().isoformat()
    t = Transcript.for_run("v3-flow-run1", {}, PROJECT_ROOT / "bin" / "device-access")
    after = datetime.now(UTC).date().isoformat()

    assert t.path in {tmp_path / before / "v3-flow-run1", tmp_path / after / "v3-flow-run1"}


def test_a_second_run_with_the_same_number_is_refused_and_keeps_the_first_transcript(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(transcript, "TRANSCRIPTS", tmp_path)
    first = Transcript.for_run("v3-flow-run1", {}, ECHO)
    first.note("the failed run")
    first.write(1)

    with pytest.raises(FileExistsError, match="another --flow-run number"):
        Transcript.for_run("v3-flow-run1", {}, ECHO)

    assert "the failed run" in first.txt_path.read_text()


def test_a_registered_bundle_is_masked_in_the_calls_before_and_after_its_registration_and_on_disk(
    tmp_path: Path,
) -> None:
    bundle = "not-a-v3-prefix-" + "A1b2C3d4" * 6
    t = Transcript(tmp_path / "run", {}, ECHO)
    t.device_access(bundle)
    t.hide_bundle(f"{bundle}\n")
    t.device_access("again", bundle)
    t.record("X1", True, f"bundle {bundle}")

    t.write(1)

    on_disk = t.txt_path.read_text() + t.json_path.read_text()
    assert bundle not in on_disk
    assert on_disk.count("<bundle>") == 6


def test_a_quiet_call_is_counted_and_not_written_and_a_timeout_is_a_failed_poll(tmp_path: Path) -> None:
    t = Transcript(tmp_path / "run", {}, Path("/bin/sleep"))

    done = t.device_access("5", timeout_s=0.1, quiet=True)

    assert (done.returncode, done.stderr, t.polls, t.lines) == (-1, "timed out", 1, [])


def test_calls_from_several_threads_are_written_whole(tmp_path: Path) -> None:
    t = Transcript(tmp_path / "run", {}, ECHO)
    threads = [threading.Thread(target=t.device_access, args=(f"call{n}",)) for n in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    exits = [line for line in t.lines if line.startswith("  exit 0")]
    printed = sorted(line.strip() for line in t.lines if line.startswith("    call"))
    assert len(exits) == 20
    assert printed == sorted(f"call{n}" for n in range(20))


class RefreshGrantAnswer(http.server.BaseHTTPRequestHandler):
    """Supabase Auth's answer to a refresh grant, in the shape of its source; every POST gets it."""

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        user = {"id": "user-1", "email": ADMIN_EMAIL, "identities": [{"identity_data": {"email": ADMIN_EMAIL}}]}
        tokens = {"access_token": "access-2", "token_type": "bearer", "expires_in": 3600, "refresh_token": "refresh-2"}
        raw = json.dumps({**tokens, "user": user}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_the_issuer_relay_writes_a_refresh_grant_without_its_tokens_or_the_admin_email(tmp_path: Path) -> None:
    project = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RefreshGrantAnswer)
    threading.Thread(target=project.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{project.server_port}"
    setup = IssuerSetup(url, "sb_publishable_fake-key", "sb_secret_fake-key", ADMIN_EMAIL, "not-sent")
    t = Transcript(tmp_path / "run", {}, ECHO)
    scrub = Scrubber()
    scrub.hide_personal("admin email", ADMIN_EMAIL)
    grant = json.dumps({"refresh_token": "refresh-1"}).encode()
    try:
        with ProjectRelay(t, scrub, setup) as relay:
            urllib.request.urlopen(urllib.request.Request(relay.url + REFRESH_PATH, data=grant, method="POST")).close()
    finally:
        project.shutdown()
        project.server_close()

    written = "\n".join(scrub(line) for line in t.lines)
    for value in ("refresh-1", "refresh-2", "access-2", ADMIN_EMAIL):
        assert value not in written
    assert "<refresh token of the owner's CLI>" in written
