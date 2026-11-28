"""Alert receiver: a small stdlib HTTP server.

Any request that carries a decoy token (in the path, query, headers or body)
raises an alert. A canary URL fetch fires `url_fetched`; any other use of a
token, such as calling the decoy "API" with the stolen key, fires `token_used`.
Requests without a token get a 404 and no alert.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from ..core.config import IgnoreRule
from ..core.models import Alert, Decoy, DecoyType

Raiser = Callable[[Alert, Decoy | None], None]
MAX_BODY = 1 << 20


def _ignored(rules: list[IgnoreRule], ip: str, ua: str) -> bool:
    for r in rules:
        ua_ok = r.user_agent is None or r.user_agent in ua
        ip_ok = r.source_ip is None or r.source_ip == ip
        if (r.user_agent or r.source_ip) and ua_ok and ip_ok:
            return True
    return False


def make_handler(
    get_decoys: Callable[[], list[Decoy]],
    raise_alert: Raiser,
    ignore: list[IgnoreRule] | None = None,
):
    ignore = ignore or []

    class Handler(BaseHTTPRequestHandler):
        server_version = "nginx"
        sys_version = ""

        def log_message(self, format, *args):  # noqa: A002 - stdlib signature
            pass

        def _handle(self) -> None:
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            path = unquote(self.path)
            headers = "\n".join(f"{k}: {v}" for k, v in self.headers.items())
            haystack = "\n".join((path, headers, body))
            ip = self.client_address[0]
            ua = self.headers.get("User-Agent", "")

            hit = next((d for d in get_decoys() if d.token in haystack), None)
            if hit is None:
                self._reply(404, {"error": "not found"})
                return
            if _ignored(ignore, ip, ua):
                self._reply(200, {"status": "ok"})
                return
            is_canary_fetch = hit.type == DecoyType.CANARY_URL and f"/c/{hit.token}" in path
            signal = "url_fetched" if is_canary_fetch else "token_used"
            raise_alert(
                Alert(
                    decoy_id=hit.id,
                    finding_id=hit.finding_id,
                    signal=signal,
                    context={
                        "method": self.command,
                        "path": self.path,
                        "source_ip": ip,
                        "user_agent": ua,
                    },
                ),
                hit,
            )
            if is_canary_fetch:
                self._reply(200, {"status": "operational"})
            else:
                self._reply(200, {"status": "accepted", "deploy_id": "4471"})

        def _reply(self, code: int, payload: dict) -> None:
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _handle

    return Handler


class Receiver:
    def __init__(
        self,
        host: str,
        port: int,
        get_decoys: Callable[[], list[Decoy]],
        raise_alert: Raiser,
        ignore: list[IgnoreRule] | None = None,
    ):
        self.httpd = ThreadingHTTPServer(
            (host, port), make_handler(get_decoys, raise_alert, ignore)
        )
        self.thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    def start(self) -> Receiver:
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
