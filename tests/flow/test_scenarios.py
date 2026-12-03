"""Orders that wait on the board for a device that is away, busy or removed, and a node cut off from the hub or killed
with an answer in hand. conftest.py says how to run them; the one that waits out an order's 300 s is marked slow."""

import contextlib
import json
import shlex
import socket
import threading
import urllib.parse
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.flow.actors import POLL_EVERY_S, until
from tests.flow.conftest import TEST_VERSION, World
from tests.flow.contract import NOT_TAKEN_IN_TIME, NOT_TAKEN_YET, ORDER_LIFE_S, RING_AFTER_S
from tests.flow.hub_flow import HubFlow
from tests.flow.test_hub import RESTART_ANSWER_S

RING_EVERY_S = 30.0  # CONTRACT.md "An order's life" 5: while the order stays new, the CLI rings every 30 s
TOLD_WITHIN_S = RING_AFTER_S + RING_EVERY_S + 10  # the CLI's next ring finds its order gone
REMOVED_MEANWHILE = "any more: the device or your login was removed, or your rule narrowed, meanwhile"
LOGIN_REFUSED = "the hub refused this device's login (removed?)"
UNKNOWN_REFRESH = "ended-while-the-device-was-away"  # a refresh token the hub does not know
BUSY_S = 15
RELAY_CHUNK = 65536


def exclusive_run(directory: Path, mark: str) -> str:
    """The command of one run that holds directory/inside for a second: it appends mark to directory/runs and prints
    mark, or prints overlapped when another run held it."""
    inside, runs = shlex.quote(str(directory / "inside")), shlex.quote(str(directory / "runs"))
    return f"mkdir {inside} && echo {mark} >> {runs} && sleep 1 && rmdir {inside} && echo {mark} || echo overlapped"


@pytest.mark.hub
def test_a_device_back_with_a_session_the_hub_ended_logs_in_with_its_password_and_runs_what_waited(
    flow: HubFlow,
) -> None:
    device = flow.add_device("away", ["info"])
    device.stop()
    stale = device.login() | {"refresh_token": UNKNOWN_REFRESH, "expires_at": 0}
    (device.directory / "login.json").write_text(json.dumps(stale))
    device.transcript.note(f"[device {device.name}] login.json now holds an expired session the hub does not know")

    waiting = flow.owner.start("info", device.name)
    waiting.wait_for_stderr(NOT_TAKEN_YET, RING_AFTER_S + 10)
    device.start()
    done = waiting.finish()
    after = flow.owner.run("info", device.name)

    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["node_version"] == TEST_VERSION
    assert after.returncode == 0, after.stderr
    assert device.login()["refresh_token"] != UNKNOWN_REFRESH
    assert [entry["kind"] for entry in device.journal()] == ["info", "info"]
    assert LOGIN_REFUSED not in device.log()


@pytest.mark.hub
def test_orders_that_waited_for_a_device_back_before_their_exp_run_one_by_one_oldest_first(
    flow: HubFlow, tmp_path: Path
) -> None:
    device = flow.add_device("queue", ["exec"])
    device.stop()
    marks = ["first", "second", "third"]
    calls = []
    for mark in marks:
        call = flow.owner.start("exec", device.name, "--", exclusive_run(tmp_path, mark))
        call.wait_for_stderr(NOT_TAKEN_YET, RING_AFTER_S + 10)
        calls.append(call)

    device.start()
    done = [call.finish() for call in calls]

    assert [(run.returncode, run.stdout) for run in done] == [(0, f"{mark}\n") for mark in marks]
    assert (tmp_path / "runs").read_text().split() == marks


@pytest.mark.hub
def test_three_members_exec_on_one_device_at_once_and_no_two_runs_overlap(
    flow: HubFlow, world: World, tmp_path: Path
) -> None:
    third = flow.add_agent("third", [world.every_kind], ["exec"])
    users = [flow.owner, world.person, third]

    calls = [user.start("exec", world.every_kind.name, "--", exclusive_run(tmp_path, user.label)) for user in users]
    done = [call.finish() for call in calls]

    assert [(run.returncode, run.stdout) for run in done] == [(0, f"{user.label}\n") for user in users]
    assert sorted((tmp_path / "runs").read_text().split()) == sorted(user.label for user in users)
    senders = {entry["sender"] for entry in world.every_kind.journal()[-len(users) :]}
    assert senders == {"owner", world.person.label, third.label}


@pytest.mark.hub
def test_an_order_to_a_busy_device_stays_untaken_until_the_running_command_ends_then_runs(flow: HubFlow) -> None:
    device = flow.add_device("busy", ["info", "exec"])
    long = flow.owner.start("exec", device.name, "--", f"sleep {BUSY_S}; echo long")
    until(lambda: (device.directory / "running.json").exists(), "the node runs the long exec", RESTART_ANSWER_S)

    short = flow.owner.start("info", device.name)
    ring = short.wait_for_stderr(NOT_TAKEN_YET, RING_AFTER_S + 10)
    long_done = long.finish()
    short_done = short.finish()

    assert ring.startswith(f"{device.name} {NOT_TAKEN_YET}20")
    assert (long_done.returncode, long_done.stdout) == (0, "long\n")
    assert short_done.returncode == 0, short_done.stderr
    assert json.loads(short_done.stdout)["node_version"] == TEST_VERSION
    assert [entry["kind"] for entry in device.journal()] == ["exec", "info"]


@pytest.mark.slow
def test_an_order_to_a_device_busy_past_its_exp_expires_as_away_or_busy_and_never_runs(flow: HubFlow) -> None:
    device = flow.add_device("long-busy", ["info", "exec"])
    busy_s = ORDER_LIFE_S + 20
    long = flow.owner.start("exec", device.name, "--timeout-s", str(busy_s + 60), "--", f"sleep {busy_s}; echo long")
    until(lambda: (device.directory / "running.json").exists(), "the node runs the long exec", RESTART_ANSWER_S)

    short = flow.owner.run("info", device.name, timeout_s=ORDER_LIFE_S + 60)
    long_done = long.finish(busy_s)
    after = flow.owner.run("info", device.name)

    assert (short.returncode, short.stdout) == (1, "")
    ring, expired = short.stderr.splitlines()
    assert ring.startswith(f"{device.name} {NOT_TAKEN_YET}20")
    assert expired == f"device-access: expired: {device.name} {NOT_TAKEN_IN_TIME}"
    assert (long_done.returncode, long_done.stdout) == (0, "long\n")
    assert after.returncode == 0, after.stderr
    assert [entry["kind"] for entry in device.journal()] == ["exec", "info"]


@pytest.mark.hub
def test_a_member_removed_while_its_order_waits_is_told_so_and_the_device_back_does_not_run_it(
    flow: HubFlow,
) -> None:
    device = flow.add_device("member-gone", ["info"])
    device.stop()
    member = flow.add_agent("gone", [device], ["info"])
    waiting = member.start("info", device.name)
    waiting.wait_for_stderr(NOT_TAKEN_YET, RING_AFTER_S + 10)

    flow.remove_member(member)
    done = waiting.finish(TOLD_WITHIN_S)
    device.start()
    device.wait_until_up()
    after = flow.owner.run("info", device.name)

    assert (done.returncode, done.stdout) == (1, "")
    assert after.returncode == 0, after.stderr
    assert [entry["sender"] for entry in device.journal()] == ["owner"]
    assert done.stderr.splitlines()[-1].endswith(REMOVED_MEANWHILE), done.stderr


@pytest.mark.hub
def test_a_device_removed_while_an_order_waits_is_told_so_and_its_node_back_runs_nothing(flow: HubFlow) -> None:
    device = flow.add_device("device-gone", ["info"])
    device.stop()
    waiting = flow.owner.start("info", device.name)
    waiting.wait_for_stderr(NOT_TAKEN_YET, RING_AFTER_S + 10)

    flow.remove_device(device)
    done = waiting.finish(TOLD_WITHIN_S)
    device.start()

    assert (done.returncode, done.stdout) == (1, "")
    until(lambda: LOGIN_REFUSED in device.log(), f"the node of the removed {device.name} logs so", RESTART_ANSWER_S)
    assert device.journal() == []
    assert done.stderr.splitlines()[-1].endswith(REMOVED_MEANWHILE), done.stderr


class CuttableLink:
    """A TCP relay from a node to a hub at http://host:port: cut() drops its connections and refuses new ones until
    mend(), as a network that goes down."""

    def __init__(self, hub_url: str) -> None:
        hub = urllib.parse.urlsplit(hub_url)
        if hub.scheme != "http" or hub.hostname is None or hub.port is None:
            raise RuntimeError(f"the relay passes plain TCP: it needs a local hub at http://host:port, not {hub_url}")
        self.hub = (hub.hostname, hub.port)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(POLL_EVERY_S)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.up, self.ended = threading.Event(), threading.Event()
        self.up.set()
        self.lock = threading.Lock()
        self.ends: list[socket.socket] = []
        self.acceptor = threading.Thread(target=self._accept, daemon=True)
        self.acceptor.start()

    def cut(self) -> None:
        self.up.clear()
        with self.lock:
            for end in self.ends:
                with contextlib.suppress(OSError):  # the other side may have closed it already
                    end.shutdown(socket.SHUT_RDWR)
                end.close()
            self.ends.clear()

    def mend(self) -> None:
        self.up.set()

    def close(self) -> None:
        self.cut()
        self.ended.set()
        self.acceptor.join()
        self.listener.close()

    def _accept(self) -> None:
        while not self.ended.is_set():
            try:
                near, _ = self.listener.accept()
            except TimeoutError:
                continue
            if not self.up.is_set():
                near.close()
                continue
            far = socket.create_connection(self.hub)
            with self.lock:
                self.ends += [near, far]
            for source, sink in ((near, far), (far, near)):
                threading.Thread(target=relay, args=(source, sink), daemon=True).start()


def relay(source: socket.socket, sink: socket.socket) -> None:
    with contextlib.suppress(OSError):  # a cut closes both ends under the copy
        while chunk := source.recv(RELAY_CHUNK):
            sink.sendall(chunk)
        sink.shutdown(socket.SHUT_WR)


@pytest.fixture
def cuttable_link(flow: HubFlow) -> Iterator[CuttableLink]:
    link = CuttableLink(flow.settings.url)
    yield link
    link.close()


@pytest.mark.cut
def test_an_answer_the_hub_did_not_get_before_the_node_was_killed_is_delivered_after_the_restart(
    flow: HubFlow, cuttable_link: CuttableLink
) -> None:
    device = flow.add_device("cut-off", ["exec"], start=False)
    device.write_config(device.config() | {"hub": cuttable_link.url})
    device.start()
    device.wait_until_up()
    running = flow.owner.start("exec", device.name, "--", "sleep 2; echo ran")
    until(lambda: (device.directory / "running.json").exists(), "the node runs the exec", RESTART_ANSWER_S)

    cuttable_link.cut()
    # The journal line is the node's last write before node_answer, after answers.jsonl.
    until(lambda: device.journal() != [], "the node keeps and records its answer", RESTART_ANSWER_S)
    undelivered = (device.directory / "running.json").exists()
    device.kill()
    cuttable_link.mend()
    device.start()
    done = running.finish()

    assert undelivered, "running.json went before the hub could take the answer"
    assert (done.returncode, done.stdout) == (0, "ran\n")
    assert [entry["decision"] for entry in device.journal()] == ["accepted"]
    until(lambda: not (device.directory / "running.json").exists(), "the node drops running.json", RESTART_ANSWER_S)
