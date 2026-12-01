"""A Pkarr gateway of the flow test's own: `PUT`/`GET /<z-base-32 key>` (Pkarr, design/relays.md), in memory. It keeps
the newest verified payload per key, answers 409 to an older one, and can be made to serve one it never checked."""

import http.server
import threading
from dataclasses import dataclass, field

from tests.fakes.board import MAX_PAYLOAD_BYTES, payload_checks, payload_timestamp, z_decode


@dataclass
class FakeGateway:
    host: str = "127.0.0.1"
    port: int = 0
    held: dict[str, bytes] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._server = http.server.ThreadingHTTPServer((self.host, self.port), self._handler())
        self.port = self._server.server_port
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def forget_everything(self) -> None:
        """What a gateway restarted with an empty cache, and records expired from the DHT, look like."""
        with self._lock:
            self.held.clear()

    def inject(self, name: str, payload: bytes) -> None:
        """Serve a payload this gateway never checked: a hostile gateway."""
        with self._lock:
            self.held[name] = payload

    def _put(self, name: str, body: bytes) -> int:
        if len(body) > MAX_PAYLOAD_BYTES or not payload_checks(z_decode(name), body):
            return 400
        with self._lock:
            old = self.held.get(name)
            if old is not None and payload_timestamp(old) > payload_timestamp(body):
                return 409
            self.held[name] = body
        return 204

    def _handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        gateway = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _reply(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self._reply(gateway._put(self.path.strip("/"), body), b"")

            def do_GET(self) -> None:
                name = self.path.strip("/")
                if name == "":
                    self._reply(200, b"fake Pkarr gateway")
                    return
                with gateway._lock:
                    payload = gateway.held.get(name)
                self._reply(404, b"not found") if payload is None else self._reply(200, payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        return Handler
