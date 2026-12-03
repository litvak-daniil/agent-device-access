"""The flow of CONTRACT.md on this machine: the owner, a person and an agent order through the hub to devices that
joined with the line `add` prints and run as `device-access run` processes. conftest.py says how to run it."""

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.flow.actors import CliUser, Device, until
from tests.flow.conftest import TEST_VERSION, World
from tests.flow.contract import (
    ANSWER_GRACE_S,
    EXEC_FAILED,
    EXEC_OUTPUT_LIMIT,
    INFO_FACTS,
    KIND_NOT_ALLOWED,
    NOT_TAKEN_YET,
    RING_AFTER_S,
)
from tests.flow.hub_flow import HubFlow

pytestmark = pytest.mark.hub

RESTART_ANSWER_S = 30.0


def test_the_owner_sees_the_hub_its_devices_and_its_members(flow: HubFlow, world: World) -> None:
    status = flow.owner.run("status")
    link = flow.owner.run("link")
    devices = flow.owner.run("devices")
    members = flow.owner.run("member", "list")

    assert status.returncode == 0, status.stderr
    assert status.stdout.splitlines()[:2] == [
        f"hub {flow.settings.url}",
        f"{flow.settings.owner_email.lower()}: the owner (aal1)",
    ]
    assert (link.returncode, link.stdout) == (0, flow.settings.link + "\n")
    shown = {line.split("  ")[0]: line for line in devices.stdout.splitlines()}
    for device in (world.every_kind, world.info_exec, world.info_only):
        health = device.health()
        assert f"node {TEST_VERSION}  kinds {','.join(device.config()['kinds'])}" in shown[device.name]
        assert shown[device.name].endswith(f"node key {health['node_key']}")
        assert shown[device.name].startswith(f"{device.name}  last order taken 20")
    listed = {line.split("  ")[0]: line for line in members.stdout.splitlines()}
    assert listed[world.person.label].startswith(
        f"{world.person.label}  {world.person.label}@example.invalid  devices {world.every_kind.name},"
        f"{world.info_exec.name}  kinds info,exec  added "
    )
    assert f"devices {world.every_kind.name}  kinds info  added " in listed[world.agent.label]


def test_a_member_sees_only_the_devices_of_its_rule(world: World) -> None:
    person = world.person.run("status")
    agent = world.agent.run("status")

    assert person.returncode == 0, person.stderr
    assert f"{world.person.label}@example.invalid: the member {world.person.label}, kinds info,exec" in person.stdout
    assert shown_devices(person.stdout) == {world.every_kind.name, world.info_exec.name}
    assert agent.returncode == 0, agent.stderr
    assert shown_devices(agent.stdout) == {world.every_kind.name}


def test_exec_prints_the_devices_output_and_exits_with_its_code(flow: HubFlow, world: World) -> None:
    owner = flow.owner.run("exec", world.every_kind.name, "--", "printf out; printf err >&2; exit 3")
    person = world.person.run("exec", world.info_exec.name, "--timeout-s", "20", "--", "echo", "from", "the person")

    assert (owner.returncode, owner.stdout) == (3, "outerr")
    assert (person.returncode, person.stdout) == (0, "from the person\n")
    assert last_order(world.info_exec)["sender"] == world.person.label


def test_info_returns_the_devices_facts_and_the_agent_signs_as_member_slash_agent(world: World) -> None:
    info = world.agent.run("info", world.every_kind.name, "--agent", "claude")

    assert info.returncode == 0, info.stderr
    facts = json.loads(info.stdout)
    assert set(facts) == INFO_FACTS
    assert facts["node_version"] == TEST_VERSION
    entry = last_order(world.every_kind)
    assert (entry["sender"], entry["kind"], entry["decision"]) == (f"{world.agent.label}/claude", "info", "accepted")
    assert f'"info" from {world.agent.label}/claude: accepted' in world.every_kind.log()


@dataclass(frozen=True)
class Refusal:
    who: str
    args: list[str]
    says: str


def refusals(world: World) -> list[Refusal]:
    unknown = f"{world.every_kind.name}-none"
    return [
        Refusal("agent", ["info", world.info_exec.name], f"your rule does not name the device {world.info_exec.name}"),
        Refusal("agent", ["exec", world.every_kind.name, "--", "id"], "your rule does not allow exec"),
        Refusal(
            "owner",
            ["exec", world.info_only.name, "--", "id"],
            f"the device {world.info_only.name} does not allow exec",
        ),
        Refusal("person", ["info", unknown], f"your rule does not name the device {unknown}"),
    ]


def test_the_hub_refuses_what_a_rule_or_a_device_does_not_allow_and_no_order_reaches_a_device(
    flow: HubFlow, world: World
) -> None:
    users = {"owner": flow.owner, "person": world.person, "agent": world.agent}
    devices = (world.every_kind, world.info_exec, world.info_only)
    journals_before = {device.name: len(device.journal()) for device in devices}

    for refusal in refusals(world):
        done = users[refusal.who].run(*refusal.args)
        exit_code = EXEC_FAILED if refusal.args[0] == "exec" else 1
        assert (done.returncode, done.stdout) == (exit_code, ""), refusal
        assert refusal.says in done.stderr, refusal

    assert {device.name: len(device.journal()) for device in devices} == journals_before


def test_a_device_refuses_a_kind_its_own_configuration_does_not_allow(flow: HubFlow) -> None:
    device = flow.add_device("narrowed", ["info", "exec"], start=False)
    device.write_config(device.config() | {"kinds": ["info"]})
    device.start()
    device.wait_until_up()

    done = flow.owner.run("exec", device.name, "--", "id")

    assert (done.returncode, done.stdout) == (EXEC_FAILED, "")
    assert f"device-access: {device.name} refused the order: {KIND_NOT_ALLOWED}" in done.stderr
    entry = last_order(device)
    assert (entry["decision"], entry["reason"], entry["sender"]) == ("refused", KIND_NOT_ALLOWED, "owner")


def test_an_exec_past_its_timeout_is_interrupted_with_the_output_so_far(flow: HubFlow, world: World) -> None:
    done = flow.owner.run("exec", world.every_kind.name, "--timeout-s", "1", "--", "echo before; sleep 5; echo after")

    assert (done.returncode, done.stdout) == (EXEC_FAILED, "before\n")
    assert f"device-access: {world.every_kind.name} interrupted the order: timed out" in done.stderr


def test_an_output_that_json_escapes_six_fold_comes_back_cut_to_the_limit(flow: HubFlow, world: World) -> None:
    """JSON writes "<" as 6 bytes; the signed answer of the longest output still fits node_answer's 256 KiB."""
    done = flow.owner.run("exec", world.every_kind.name, "--", "head -c 70000 /dev/zero | tr '\\000' '<'")

    assert done.returncode == 0, done.stderr
    header = f"[device-access: output cut to its last {EXEC_OUTPUT_LIMIT} of 70000 bytes]\n"
    assert done.stdout == header + "<" * EXEC_OUTPUT_LIMIT


def test_a_removed_member_is_refused_at_once(flow: HubFlow, world: World) -> None:
    member = flow.add_agent("leaving", [world.every_kind], ["info"])
    assert member.run("info", world.every_kind.name).returncode == 0
    orders_before = len(world.every_kind.journal())

    flow.remove_member(member)
    after = member.run("info", world.every_kind.name)

    assert (after.returncode, after.stdout) == (1, "")
    assert "the hub refused the session (" in after.stderr
    assert member.label not in flow.owner.run("member", "list").stdout
    assert len(world.every_kind.journal()) == orders_before


def test_a_removed_device_gets_no_order_and_its_login_is_refused(flow: HubFlow) -> None:
    device = flow.add_device("removed", ["info"])
    assert flow.owner.run("info", device.name).returncode == 0

    flow.remove_device(device)
    order = flow.owner.run("info", device.name)
    device.stop()
    device.start()

    assert (order.returncode, order.stdout) == (1, "")
    assert f"the hub answered 404: no device {device.name}" in order.stderr
    until(
        lambda: "the hub refused this device's login (removed?)" in device.log(),
        f"the restarted node of the removed {device.name} logs that the hub refused its login",
        RESTART_ANSWER_S,
    )
    assert device.health()["hub_up"] is False
    assert device.name not in flow.owner.run("devices").stdout


def test_a_device_back_after_a_stop_takes_the_orders_it_missed_and_runs_them_one_by_one(flow: HubFlow) -> None:
    """The second order waits for the first, longer than the 30 s of grace a taken order's answer gets."""
    device = flow.add_device("missed", ["info", "exec"])
    device.stop()

    long = flow.owner.start(
        "exec", device.name, "--timeout-s", "60", "--", f"sleep {ANSWER_GRACE_S + 3:.0f}; echo first"
    )
    ring = long.wait_for_stderr(NOT_TAKEN_YET, RING_AFTER_S + 10)
    short = flow.owner.start("info", device.name)
    short.wait_for_stderr(NOT_TAKEN_YET, RING_AFTER_S + 10)
    device.start()
    restarted = time.monotonic()
    long_done = long.finish()
    short_done = short.finish()
    short_waited_s = time.monotonic() - restarted

    assert ring.startswith(f"{device.name} {NOT_TAKEN_YET}") and "; waiting until " in ring
    assert (long_done.returncode, long_done.stdout) == (0, "first\n")
    assert short_done.returncode == 0, short_done.stderr
    assert json.loads(short_done.stdout)["node_version"] == TEST_VERSION
    assert short_waited_s > ANSWER_GRACE_S
    kinds = [entry["kind"] for entry in device.journal()]
    assert kinds == ["exec", "info"]


def test_two_members_exec_on_one_device_at_once_and_the_runs_do_not_overlap(flow: HubFlow, world: World) -> None:
    """A device runs one command at a time: each run prints the second it started and the second it ended."""
    timed = "date +%s; sleep 2; date +%s"
    calls = [flow.owner.start("exec", world.every_kind.name, "--", timed)]
    calls.append(world.person.start("exec", world.every_kind.name, "--", timed))
    done = [call.finish() for call in calls]

    assert [(run.returncode, run.stderr) for run in done] == [(0, ""), (0, "")]
    first, second = ([int(at) for at in run.stdout.split()] for run in done)
    assert first[1] <= second[0] or second[1] <= first[0], done


def test_a_node_killed_during_an_exec_answers_it_interrupted_when_it_restarts(flow: HubFlow) -> None:
    device = flow.add_device("killed", ["exec"])
    running = flow.owner.start("exec", device.name, "--", "echo started; sleep 20")
    until(lambda: (device.directory / "running.json").exists(), "the node writes running.json", RESTART_ANSWER_S)

    device.kill()
    device.start()
    done = running.finish()
    after = flow.owner.run("exec", device.name, "--", "echo back")

    assert (done.returncode, done.stdout) == (EXEC_FAILED, "")
    assert f"device-access: {device.name} interrupted the order: node restarted while running" in done.stderr
    entry = device.journal()[0]
    assert (entry["decision"], entry["reason"]) == ("interrupted", "node restarted while running")
    assert not (device.directory / "running.json").exists()
    assert (after.returncode, after.stdout) == (0, "back\n")


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_a_node_stopped_during_an_exec_kills_the_command_and_answers_it_interrupted(
    flow: HubFlow, tmp_path: Path
) -> None:
    device = flow.add_device("stopped", ["exec"])
    child = tmp_path / "child.pid"
    running = flow.owner.start("exec", device.name, "--", f"sleep 30 & echo $! > {child}; wait")
    until(lambda: child.exists() and child.read_text().strip() != "", "the command starts its child", RESTART_ANSWER_S)
    pid = int(child.read_text())

    device.stop()
    done = running.finish()

    assert (done.returncode, done.stdout) == (EXEC_FAILED, "")
    assert f"device-access: {device.name} interrupted the order: node stopped while running" in done.stderr
    assert not (device.directory / "running.json").exists()
    until(lambda: not alive(pid), f"the command's child {pid} ends with the node", 5.0)


def test_orders_in_parallel_from_several_members_reach_the_right_devices(flow: HubFlow, world: World) -> None:
    calls: list[tuple[CliUser, Device, str]] = [
        (flow.owner, world.every_kind, "exec"),
        (flow.owner, world.info_exec, "exec"),
        (flow.owner, world.info_only, "info"),
        (world.person, world.every_kind, "exec"),
        (world.person, world.info_exec, "exec"),
        (world.person, world.info_exec, "info"),
        (world.agent, world.every_kind, "info"),
        (world.agent, world.every_kind, "info"),
    ]
    tokens = [secrets.token_hex(4) for _ in calls]
    results: dict[int, tuple[int, str]] = {}

    def order(index: int) -> None:
        user, device, kind = calls[index]
        args = ["exec", device.name, "--", f"echo {tokens[index]}"] if kind == "exec" else ["info", device.name]
        done = user.run(*args)
        results[index] = (done.returncode, done.stdout)

    threads = [threading.Thread(target=order, args=(index,)) for index in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    for index, (user, device, kind) in enumerate(calls):
        code, stdout = results[index]
        assert code == 0, (user.label, device.name, kind)
        if kind == "exec":
            assert stdout == f"{tokens[index]}\n"
        else:
            assert json.loads(stdout)["node_version"] == TEST_VERSION


def shown_devices(status: str) -> set[str]:
    return {
        line.split("  ")[0]
        for line in status.splitlines()
        if "  last order taken " in line or "  no order taken yet  " in line
    }


def last_order(device: Device) -> dict[str, str]:
    journal = device.journal()
    assert journal, f"{device.name} answered no order"
    return journal[-1]
