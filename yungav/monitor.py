"""Real-time shield and USB watcher.

* Shield: watches your Downloads, Desktop, Documents, Temp and Startup folders.
  Every new or changed file is checked within about a second of landing.
* USB watcher: notices when a removable drive is plugged in and sweeps it.
"""
from __future__ import annotations

import string
import threading
import time
from pathlib import Path
from typing import Callable

from .config import IS_WINDOWS

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # watchdog missing: shield reports offline
    Observer = None
    FileSystemEventHandler = object


class _Handler(FileSystemEventHandler):
    def __init__(self, shield: "Shield"):
        self.shield = shield

    def on_created(self, event):
        if not event.is_directory:
            self.shield.queue(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.shield.queue(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.shield.queue(event.dest_path)


class Shield:
    SETTLE_SECONDS = 1.0  # wait until a file stops changing (downloads in progress)

    def __init__(self, engine, folders: list[Path], on_threat: Callable[[list], None],
                 on_scanned: Callable[[str], None] | None = None):
        self.engine = engine
        self.folders = [Path(f) for f in folders if Path(f).exists()]
        self.on_threat = on_threat
        self.on_scanned = on_scanned or (lambda p: None)
        self.pending: dict[str, float] = {}
        self.lock = threading.Lock()
        self.observer = None
        self.running = False
        self.files_checked = 0
        self.ignore: set[str] = set()  # paths we touched ourselves (quarantine/restore)

    def queue(self, path: str) -> None:
        if path in self.ignore or "\\vault\\" in path.lower() or "/vault/" in path.lower():
            return
        with self.lock:
            self.pending[path] = time.time()

    def start(self) -> bool:
        if Observer is None or self.running:
            return self.running
        self.observer = Observer()
        handler = _Handler(self)
        for f in self.folders:
            try:
                self.observer.schedule(handler, str(f), recursive=True)
            except OSError:
                pass
        self.observer.start()
        self.running = True
        threading.Thread(target=self._worker, daemon=True).start()
        return True

    def stop(self) -> None:
        self.running = False
        if self.observer:
            self.observer.stop()
            self.observer = None

    def _worker(self) -> None:
        while self.running:
            time.sleep(0.3)
            now = time.time()
            with self.lock:
                ready = [p for p, t in self.pending.items() if now - t >= self.SETTLE_SECONDS]
                for p in ready:
                    del self.pending[p]
            for p in ready:
                dets = self.engine.scan_file(Path(p), use_clamav=self.engine.clam.daemon_up())
                self.files_checked += 1
                self.on_scanned(p)
                if dets:
                    self.on_threat(dets)


def removable_drives() -> set[str]:
    if not IS_WINDOWS:
        return set()
    import ctypes

    k32 = ctypes.windll.kernel32
    mask = k32.GetLogicalDrives()
    out = set()
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i):
            root = f"{letter}:\\"
            if k32.GetDriveTypeW(root) == 2:  # DRIVE_REMOVABLE
                out.add(root)
    return out


class USBWatcher:
    def __init__(self, on_insert: Callable[[str], None], interval: float = 2.0):
        self.on_insert = on_insert
        self.interval = interval
        self.running = False
        self.known = removable_drives()

    def start(self) -> None:
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self.running = False

    def _loop(self) -> None:
        while self.running:
            time.sleep(self.interval)
            now = removable_drives()
            for d in sorted(now - self.known):
                self.on_insert(d)
            self.known = now
