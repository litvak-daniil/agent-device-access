"""An order nobody takes: the CLI rings, says so once, and gives up at the order's exp, 300 s after /order answered.
The device that comes back later does not run it. conftest.py says how to run it."""

import time

import pytest

from tests.flow.contract import NOT_TAKEN_IN_TIME, NOT_TAKEN_YET, ORDER_LIFE_S
from tests.flow.hub_flow import HubFlow

pytestmark = pytest.mark.slow

# The CLI starts its order after its login and the socket; it may end a few seconds after exp.
LATE_BY_AT_MOST_S = 15.0


def test_an_order_nobody_takes_is_rung_and_expires_and_the_device_back_later_does_not_run_it(flow: HubFlow) -> None:
    device = flow.add_device("asleep", ["info"])
    device.stop()

    started = time.monotonic()
    done = flow.owner.run("info", device.name, timeout_s=ORDER_LIFE_S + 60)
    took_s = time.monotonic() - started
    device.start()
    device.wait_until_up()
    after = flow.owner.run("info", device.name)

    assert (done.returncode, done.stdout) == (1, "")
    ring, expired = done.stderr.splitlines()
    assert ring.startswith(f"{device.name} {NOT_TAKEN_YET}20")
    assert expired == f"device-access: expired: {device.name} {NOT_TAKEN_IN_TIME}"
    assert ORDER_LIFE_S - 1 <= took_s <= ORDER_LIFE_S + LATE_BY_AT_MOST_S
    assert after.returncode == 0, after.stderr
    assert [entry["kind"] for entry in device.journal()] == ["info"]
