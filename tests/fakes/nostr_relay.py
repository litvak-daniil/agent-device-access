"""A Nostr relay of the flow test's own: NIP-01 REQ, CLOSE and EVENT over a websocket, in memory. It forwards each
event to the open subscriptions whose filter matches (kinds, #p) and stores nothing, as relays do with ephemeral
events. It checks no signature: the receivers must. In forge mode it also answers every order with an answer event
that no key signed."""

import json
import os
import threading
from dataclasses import dataclass, field
from typing import Any

from websockets.exceptions import WebSocketException
from websockets.sync.server import Server, ServerConnection, serve

ORDER_KIND = 25801
ANSWER_KIND = 25802


@dataclass
class Subscriber:
    connection: ServerConnection
    lock: threading.Lock
    filters: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class FakeRelay:
    host: str = "127.0.0.1"
    port: int = 0
    forge: bool = False
    forged: int = 0

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[Subscriber] = []
        self._server: Server = serve(self._serve, self.host, self.port, max_size=1 << 21)
        self.port = self._server.socket.getsockname()[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"ws://{self.host}:{self.port}"

    def stop(self) -> None:
        self._server.shutdown()
        with self._lock:
            subscribers, self._subscribers = self._subscribers, []
        for subscriber in subscribers:
            subscriber.connection.close()

    def _serve(self, connection: ServerConnection) -> None:
        subscriber = Subscriber(connection, threading.Lock())
        with self._lock:
            self._subscribers.append(subscriber)
        try:
            for frame in connection:
                self._handle(subscriber, json.loads(frame))
        except (OSError, WebSocketException, ValueError):
            pass  # the client went away, or sent no JSON
        finally:
            with self._lock:
                if subscriber in self._subscribers:
                    self._subscribers.remove(subscriber)

    def _handle(self, subscriber: Subscriber, message: list[Any]) -> None:
        if message[0] == "REQ":
            subscriber.filters[message[1]] = message[2]
            _send(subscriber, ["EOSE", message[1]])
        elif message[0] == "CLOSE":
            subscriber.filters.pop(message[1], None)
        elif message[0] == "EVENT":
            event = message[1]
            _send(subscriber, ["OK", event["id"], True, ""])
            self._forward(event)
            if self.forge and event["kind"] == ORDER_KIND:
                self.forged += 1
                self._forward(
                    {
                        "id": os.urandom(32).hex(),
                        "pubkey": os.urandom(32).hex(),
                        "created_at": event["created_at"],
                        "kind": ANSWER_KIND,
                        "tags": [["p", event["pubkey"]], ["e", event["id"]]],
                        "content": "AQ" + "A" * 120,
                        "sig": "0" * 128,
                    }
                )

    def _forward(self, event: dict[str, Any]) -> None:
        with self._lock:
            targets = [
                (subscriber, name)
                for subscriber in self._subscribers
                for name, filter_ in subscriber.filters.items()
                if _matches(filter_, event)
            ]
        for subscriber, name in targets:
            _send(subscriber, ["EVENT", name, event])


def _matches(filter_: dict[str, Any], event: dict[str, Any]) -> bool:
    if "kinds" in filter_ and event["kind"] not in filter_["kinds"]:
        return False
    wanted = filter_.get("#p")
    return wanted is None or any(tag[:1] == ["p"] and tag[1] in wanted for tag in event["tags"])


def _send(subscriber: Subscriber, message: list[Any]) -> None:
    try:
        with subscriber.lock:
            subscriber.connection.send(json.dumps(message))
    except (OSError, WebSocketException):
        return
