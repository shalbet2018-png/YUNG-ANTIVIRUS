"""Tiny local server so the HUD also runs in a normal browser (handy for testing).
Listens on 127.0.0.1 only."""
from __future__ import annotations

import json
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(SimpleHTTPRequestHandler):
    api = None

    def log_message(self, *a):
        pass

    def do_POST(self):
        from .main import API_METHODS

        name = self.path.rsplit("/", 1)[-1]
        # Custom header forces a CORS preflight, which we never approve, so
        # other websites open in your browser can't drive the antivirus.
        if self.headers.get("X-YungAV") != "1":
            self.send_error(403)
            return
        if not self.path.startswith("/api/") or name not in API_METHODS:
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length") or 0)
        args = json.loads(self.rfile.read(n) or b"[]")
        result = getattr(self.api, name)(*args)
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(api, ui: Path, port: int = 8787) -> None:
    Handler.api = api
    httpd = ThreadingHTTPServer(("127.0.0.1", port), partial(Handler, directory=str(ui)))
    if sys.stdout:  # the windowed .exe has no console to print to
        print(f"YUNG//AV HUD on http://127.0.0.1:{port}")
    httpd.serve_forever()
