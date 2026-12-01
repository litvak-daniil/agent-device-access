"""The transcript: what a published transcript must never carry, and where a VM test's run writes it. Runs by default,
no VM."""

import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from tests.flow.transcript import PROJECT_ROOT, Transcript, mask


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


def test_a_run_s_transcript_goes_to_tests_flow_transcripts_under_the_utc_date_the_run_started() -> None:
    before = datetime.now(UTC).date().isoformat()
    t = Transcript.for_run("v3-flow-run1", {}, PROJECT_ROOT / "bin" / "device-access")
    after = datetime.now(UTC).date().isoformat()

    transcripts = PROJECT_ROOT / "tests" / "flow" / "transcripts"
    assert t.path in {transcripts / before / "v3-flow-run1", transcripts / after / "v3-flow-run1"}
