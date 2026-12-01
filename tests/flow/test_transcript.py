"""The transcript's mask: what a published transcript must never carry. Runs by default, no VM."""

import tempfile
from pathlib import Path

from tests.flow.transcript import mask


def test_the_mask_hides_the_temp_dir_the_home_and_a_supabase_project_host() -> None:
    temp_dir = tempfile.gettempdir()
    line = f"{temp_dir}/run.log {Path.home()}/x https://abcdefghijklmnopqrst.supabase.co/functions/v1/issuer"

    masked = mask(line)

    assert masked == "<tmp>/run.log ~/x https://<project>.supabase.co/functions/v1/issuer"


def test_the_mask_hides_the_resolved_temp_dir_too() -> None:
    resolved = str(Path(tempfile.gettempdir()).resolve())

    assert mask(f"{resolved}/a") == "<tmp>/a"
