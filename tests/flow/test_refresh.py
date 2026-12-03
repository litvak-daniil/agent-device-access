"""Sessions that end while the programs run: two nodes and a CLI that waits on a long exec outlive the first access
tokens they got, by refreshing and handing the new token to their channels (CONTRACT.md "Realtime", "Node behaviour"
3).

It needs a hub whose access tokens live 6 minutes, so that the first tokens expire within the test; the CLI and the
node refresh with 5 minutes left (cli/session.go, node/session.go), so they refresh every minute. The local stack, from
the repository root (config.toml reads the Google sign-in's two variables; any value does locally):

    supabase stop
    export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID=local SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET=local
    SUPABASE_AUTH_JWT_EXPIRY=360 supabase start \\
      -x storage-api,imgproxy,mailpit,postgres-meta,studio,edge-runtime,logflare,vector,supavisor
    supabase functions serve --env-file <state dir>/functions.env    # in the background
    uv run pytest -m refresh tests/flow

and the same without SUPABASE_AUTH_JWT_EXPIRY afterwards. The CLI refuses sessions of 5 minutes or less.
"""

import time

import pytest

from tests.flow.hub_flow import HubFlow

pytestmark = pytest.mark.refresh

# A first token that lives longer than this would not expire within the test: it would prove nothing.
SHORT_SESSION_S = 600.0
# How far past the first tokens' expiry the exec runs.
PAST_EXPIRY_S = 30.0
SOCKET_DOWN = "the hub's Realtime socket: down"


def test_two_nodes_and_a_waiting_cli_keep_their_channels_past_their_first_tokens_expiry(flow: HubFlow) -> None:
    idle = flow.add_device("idle", ["info"])
    busy = flow.add_device("busy", ["exec"])
    first_token = idle.login()["access_token"]
    life_s = idle.login()["expires_at"] - time.time()
    assert life_s <= SHORT_SESSION_S, f"the hub's sessions last {life_s:.0f} s: start it as test_refresh.py says"

    sleep_s = life_s + PAST_EXPIRY_S
    long = flow.owner.start("exec", busy.name, "--timeout-s", "600", "--", f"sleep {sleep_s:.0f}; echo slept")
    done = long.finish(sleep_s + 120)
    info = flow.owner.run("info", idle.name)

    assert (done.returncode, done.stdout) == (0, "slept\n")
    assert info.returncode == 0, info.stderr
    assert idle.login()["access_token"] != first_token
    for device in (idle, busy):
        assert device.health()["hub_up"] is True
        assert SOCKET_DOWN not in device.log(), device.name
