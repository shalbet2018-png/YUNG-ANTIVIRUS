"""The scan engine: walks targets, runs every check, reports progress."""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Callable, Iterable

from .detection import Detection, sha256_file, worst
from .filecheck import check_lnk, check_pe
from .heuristics import check_content, check_name, check_script
from .signatures import ClamAV, HashDB
from .yara_engine import YaraEngine

SKIP_DIRS = {"$recycle.bin", "system volume information", "windowsapps", "winsxs",
             "node_modules", ".git", "__pycache__"}


class Engine:
    """Runs all built-in checks on single files. Thread-safe."""

    def __init__(self, settings, hashdb: HashDB | None = None, clam: ClamAV | None = None,
                 yara: YaraEngine | None = None):
        self.settings = settings
        self.hashdb = hashdb or HashDB()
        self.clam = clam or ClamAV()
        self.yara = yara or YaraEngine()

    def excluded(self, path: Path) -> bool:
        p = os.path.normcase(str(path))
        for e in self.settings.get("exclusions") or []:
            ex = os.path.normcase(str(e)).rstrip("\\/")
            if p == ex or p.startswith(ex + os.sep):
                return True
        return False

    def scan_file(self, path: Path, use_clamav: bool = False) -> list[Detection]:
        path = Path(path)
        if self.excluded(path):
            return []
        try:
            st = path.stat()
            if not path.is_file():
                return []
        except OSError:
            return []
        dets = check_name(path)
        max_bytes = (self.settings.get("max_file_mb") or 100) * 1024 * 1024
        sha = ""
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
            dets += check_content(path, head)
            dets += check_script(path)
            if self.settings.get("structure_checks"):
                if head[:2] == b"MZ" and st.st_size <= max_bytes:
                    dets += check_pe(path, max_bytes)
                dets += check_lnk(path)
            if st.st_size <= max_bytes:
                sha = sha256_file(path)
                hit = self.hashdb.lookup(sha, str(path))
                if hit:
                    dets.append(hit)
            if self.settings.get("yara_enabled"):
                yara_bytes = min(max_bytes, (self.settings.get("yara_max_mb") or 32) * 1024 * 1024)
                dets += self.yara.scan(path, st.st_size, yara_bytes)
        except OSError:
            pass  # locked or permission denied: skip quietly
        if use_clamav and self.clam.available:
            dets += self.clam.scan([str(path)], timeout=120)
        for d in dets:
            d.sha256 = d.sha256 or sha
        return merge_per_file(dets)


def merge_per_file(dets: list[Detection]) -> list[Detection]:
    """One file = one enemy. Keep the most severe finding and mention the rest."""
    by_path: dict[str, list[Detection]] = {}
    for d in dets:
        by_path.setdefault(d.path, []).append(d)
    out = []
    for group in by_path.values():
        top = worst(group)
        others = sorted({d.name for d in group if d is not top})
        if others:
            top.detail = (top.detail + " | also: " + ", ".join(others)).strip(" |")
        out.append(top)
    return out


def iter_files(targets: Iterable[Path]) -> Iterable[Path]:
    for t in targets:
        t = Path(t)
        if t.is_file():
            yield t
            continue
        for root, dirs, files in os.walk(t, onerror=lambda e: None):
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
            for name in files:
                yield Path(root) / name


class ScanJob:
    """One scan run ("mission"). Runs in a background thread."""

    def __init__(self, engine: Engine, kind: str, targets: list[Path],
                 emit: Callable[[str, dict], None], extra_checks: list[Callable[[], list[Detection]]] | None = None,
                 use_clamav: bool = True):
        self.engine = engine
        self.kind = kind
        self.targets = [Path(t) for t in targets]
        self.emit = emit
        self.extra_checks = extra_checks or []
        self.use_clamav = use_clamav
        self.cancelled = threading.Event()
        self.files_scanned = 0
        self.detections: dict[str, Detection] = {}
        self.started = 0.0
        self.finished = 0.0
        self._clam_proc: list = []
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "ScanJob":
        self.started = time.time()
        self.thread.start()
        return self

    def cancel(self) -> None:
        self.cancelled.set()
        for p in self._clam_proc:
            try:
                p.kill()
            except OSError:
                pass

    def _found(self, dets: list[Detection]) -> None:
        for d in dets:
            data = d.to_dict()
            if data["id"] in self.detections:
                continue
            self.detections[data["id"]] = d
            self.emit("threat", data)

    def _run(self) -> None:
        self.emit("scan_started", {"kind": self.kind, "targets": [str(t) for t in self.targets]})
        last = 0.0
        for check in self.extra_checks:
            if self.cancelled.is_set():
                break
            try:
                result = check()
                # System checks return (detections, items_checked) so the HUD
                # can show how many startup entries / programs were inspected.
                if isinstance(result, tuple):
                    result, checked = result
                    self.files_scanned += checked
                self._found(result)
            except Exception as e:  # a broken extra check must not kill the scan
                self.emit("log", {"msg": f"check failed: {e}"})
        for path in iter_files(self.targets):
            if self.cancelled.is_set():
                break
            self.files_scanned += 1
            self._found(self.engine.scan_file(path))
            now = time.time()
            if now - last > 0.15:
                last = now
                self.emit("scan_progress", {"files": self.files_scanned, "current": str(path),
                                            "threats": len(self.detections)})
        if self.use_clamav and self.engine.clam.available and not self.cancelled.is_set():
            self.emit("scan_progress", {"files": self.files_scanned, "current": "ClamAV deep scan...",
                                        "threats": len(self.detections), "phase": "clamav"})
            dirs = [str(t) for t in self.targets if t.exists()]
            self._found(self.engine.clam.scan(dirs, proc_holder=self._clam_proc))
        self.finished = time.time()
        self.emit("scan_finished", {
            "kind": self.kind,
            "files": self.files_scanned,
            "threats": len(self.detections),
            "seconds": round(self.finished - self.started, 1),
            "cancelled": self.cancelled.is_set(),
        })
