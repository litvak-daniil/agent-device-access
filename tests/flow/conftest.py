"""The flow tests of contract v4: the real binary as the owner, the members and the devices, against a real hub.

Against the local stack (supabase start, supabase db reset, then once supabase/tests/hub_live.py <state dir>, which
makes the owner and starts `supabase functions serve` with his key), from the repository root:

    key=$(supabase status -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["PUBLISHABLE_KEY"])')
    export DEVICE_ACCESS_TEST_HUB="http://127.0.0.1:54321#$key"
    export DEVICE_ACCESS_TEST_OWNER_FILE=<state dir>/owner.json
    uv run pytest -m hub tests/flow        # the flow on this machine, a couple of minutes
    uv run pytest -m slow tests/flow       # an order nobody takes expires: 5 minutes
    uv run pytest -m refresh tests/flow    # needs the stack started with short sessions: test_refresh.py says how
    uv run pytest -m vm tests/flow         # a Linux device with the service in the Lima VM: test_vm.py says how
    uv run pytest -m cut tests/flow        # the local stack only: a relay cuts the node's link to the hub

Each run writes its transcript to tests/flow/transcripts/<UTC date>/, headed by the command that replays it; the
summary at the end names the file.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.flow.actors import CliUser, Device
from tests.flow.build import build, host_platform
from tests.flow.hub_flow import HUB_ENV, OWNER_FILE_ENV, HubFlow, HubSettings
from tests.flow.transcript import Transcript, replay_command

TEST_VERSION = "e2e"
ALL_KINDS = ["echo", "sleep", "info", "exec"]
WRITTEN = pytest.StashKey[list[Path]]()


@pytest.fixture(scope="session")
def binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build(*host_platform(), TEST_VERSION, tmp_path_factory.mktemp("bin"))


@pytest.fixture(scope="session")
def flow(request: pytest.FixtureRequest, binary: Path, tmp_path_factory: pytest.TempPathFactory) -> Iterator[HubFlow]:
    settings = HubSettings.from_env()
    transcript = Transcript.for_run("flow", replay_command([HUB_ENV, OWNER_FILE_ENV]))
    run = HubFlow(settings, binary, tmp_path_factory.mktemp("flow"), transcript)
    try:
        run.log_in_owner()
        yield run
    finally:
        failures = run.close()
        request.config.stash.setdefault(WRITTEN, []).append(transcript.write())
    assert failures == [], failures


@dataclass
class World:
    """What most tests share: three devices and two members, each with a rule of its own."""

    every_kind: Device  # echo, sleep, info, exec
    info_exec: Device
    info_only: Device
    person: CliUser  # every_kind and info_exec; info and exec
    agent: CliUser  # every_kind; info


@pytest.fixture(scope="session")
def world(flow: HubFlow) -> World:
    every_kind = flow.add_device("a", ALL_KINDS)
    info_exec = flow.add_device("b", ["info", "exec"])
    info_only = flow.add_device("c", ["info"])
    person = flow.add_person("person", [every_kind, info_exec], ["info", "exec"])
    agent = flow.add_agent("agent", [every_kind], ["info"])
    return World(every_kind, info_exec, info_only, person, agent)


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter, config: pytest.Config) -> None:
    for path in config.stash.get(WRITTEN, []):
        terminalreporter.write_line(f"transcript: {path}")
