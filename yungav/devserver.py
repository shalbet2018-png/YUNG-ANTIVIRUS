"""Tiny local server so the HUD also runs in a normal browser (handy for testing).
Listens on 127.0.0.1 only."""
from __future__ import annotations

import json
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


MAX_BODY = 64 * 1024  # API calls are tiny; refuse anything bigger


class Handler(SimpleHTTPRequestHandler):
    api = None
    port = 8787

    def log_message(self, *a):
        pass

    def _host_ok(self) -> bool:
        """Block DNS rebinding: a website whose domain is re-pointed at 127.0.0.1
        becomes "same origin" and could otherwise read the HUD and call the API.
        Its requests still carry the website's own name in the Host header."""
        host = (self.headers.get("Host") or "").lower()
        return host in {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    def do_GET(self):
        if not self._host_ok():
            self.send_error(403)
            return
        super().do_GET()

    def do_HEAD(self):
        if not self._host_ok():
            self.send_error(403)
            return
        super().do_HEAD()

    def do_POST(self):
        from .main import API_METHODS

        name = self.path.rsplit("/", 1)[-1]
        if not self._host_ok():
            self.send_error(403)
            return
        # Custom header forces a CORS preflight, which we never approve, so
        # other websites open in your browser can't drive the antivirus.
        if self.headers.get("X-YungAV") != "1":
            self.send_error(403)
            return
        if not self.path.startswith("/api/") or name not in API_METHODS:
            self.send_error(404)
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= MAX_BODY:
                raise ValueError("body too large")
            args = json.loads(self.rfile.read(n) or b"[]")
            if not isinstance(args, list):
                raise ValueError("arguments must be a list")
        except ValueError:
            self.send_error(400)
            return
        result = getattr(self.api, name)(*args)
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(api, ui: Path, port: int = 8787) -> None:
    Handler.api = api
    Handler.port = port
    httpd = ThreadingHTTPServer(("127.0.0.1", port), partial(Handler, directory=str(ui)))
    if sys.stdout:  # the windowed .exe has no console to print to
        print(f"YUNG//AV HUD on http://127.0.0.1:{port}")
    httpd.serve_forever()
