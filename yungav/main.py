"""Launch YUNG//AV as a desktop window (pywebview), or in a browser with --browser."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .app import App


def ui_dir() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / "ui"


class JsApi:
    """Only these methods are reachable from the HUD."""

    def __init__(self, app: App):
        self._app = app

    def get_state(self):
        return self._app.get_state()

    def poll_events(self):
        return self._app.poll_events()

    def start_scan(self, kind, target=None):
        return self._app.start_scan(kind, target)

    def cancel_scan(self):
        return self._app.cancel_scan()

    def pick_target(self, folder=True):
        return self._app.pick_target(folder)

    def neutralize(self, threat_id, reaction_seconds=None):
        return self._app.neutralize(threat_id, reaction_seconds)

    def neutralize_all(self):
        return self._app.neutralize_all()

    def dismiss(self, threat_id, exclude=False):
        return self._app.dismiss(threat_id, exclude)

    def vault_restore(self, vid):
        return self._app.vault_restore(vid)

    def vault_destroy(self, vid):
        return self._app.vault_destroy(vid)

    def update_settings(self, changes):
        return self._app.update_settings(changes)

    def set_shield(self, on):
        return self._app.set_shield(on)

    def set_autostart(self, on):
        return self._app.set_autostart(on)

    def update_signatures(self):
        return self._app.update_signatures()


API_METHODS = [m for m in dir(JsApi) if not m.startswith("_")]


def main() -> None:
    ap = argparse.ArgumentParser(description="YUNG//AV")
    ap.add_argument("--browser", action="store_true", help="serve the HUD at http://127.0.0.1:8787 instead of a window")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--minimized", action="store_true", help="start minimized (used at Windows login)")
    args = ap.parse_args()

    app = App()
    app.boot()
    api = JsApi(app)

    if args.browser:
        from .devserver import serve
        serve(api, ui_dir(), args.port)
        return

    import webview

    window = webview.create_window("YUNG//AV", str(ui_dir() / "index.html"), js_api=api,
                                   width=1280, height=800, min_size=(1024, 680),
                                   background_color="#05060a", minimized=args.minimized)
    app.window = window
    webview.start()


if __name__ == "__main__":
    main()
