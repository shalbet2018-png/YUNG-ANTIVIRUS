"""The Vault: quarantine that makes threats harmless but reversible.

Quarantined files are moved into the vault folder and XOR-scrambled, so they
can't run and other scanners won't keep re-flagging them. Every item can be
restored to its original place or destroyed. Items older than the retention
period (default 14 days) are destroyed automatically.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from pathlib import Path

from .config import vault_dir

KEY = 0xA7
CHUNK = 1 << 20
_TABLE = bytes(i ^ KEY for i in range(256))
_VID = re.compile(r"^[0-9a-f]{12}$")


def _xor_copy(src: Path, dst: Path) -> None:
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while True:
            b = fi.read(CHUNK)
            if not b:
                break
            fo.write(b.translate(_TABLE))


class Vault:
    def __init__(self, folder: Path | None = None):
        self.folder = folder or vault_dir()
        self.folder.mkdir(parents=True, exist_ok=True)
        self.index_path = self.folder / "index.json"
        self._lock = threading.Lock()
        self.items: dict[str, dict] = {}
        if self.index_path.exists():
            try:
                self.items = json.loads(self.index_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.items = {}

    def _save(self) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.items, indent=2), encoding="utf-8")
        os.replace(tmp, self.index_path)

    def list(self) -> list[dict]:
        return sorted(self.items.values(), key=lambda i: i["time"], reverse=True)

    def quarantine(self, path: str, threat: dict) -> dict:
        src = Path(path)
        if not src.is_file():
            raise FileNotFoundError(path)
        vid = uuid.uuid4().hex[:12]
        dst = self.folder / f"{vid}.vault"
        with self._lock:
            _xor_copy(src, dst)
            try:
                src.unlink()
            except OSError:
                dst.unlink(missing_ok=True)
                raise
            item = {
                "id": vid,
                "original_path": str(src),
                "name": threat.get("name", "Unknown"),
                "severity": threat.get("severity", "medium"),
                "enemy": threat.get("enemy", ""),
                "sha256": threat.get("sha256", ""),
                "size": dst.stat().st_size,
                "time": time.time(),
            }
            self.items[vid] = item
            self._save()
        return item

    def _item_file(self, vid: str) -> Path:
        # Only ids the vault itself handed out, so a crafted id like
        # "..\\..\\x" can never point outside the vault folder.
        if vid not in self.items or not _VID.match(vid):
            raise KeyError(vid)
        return self.folder / f"{vid}.vault"

    def restore(self, vid: str, overwrite: bool = False) -> str:
        with self._lock:
            src = self._item_file(vid)
            item = self.items[vid]
            dst = Path(item["original_path"])
            if dst.exists() and not overwrite:
                dst = dst.with_name(dst.stem + ".restored" + dst.suffix)
            dst.parent.mkdir(parents=True, exist_ok=True)
            _xor_copy(src, dst)
            src.unlink(missing_ok=True)
            del self.items[vid]
            self._save()
        return str(dst)

    def destroy(self, vid: str) -> None:
        with self._lock:
            if vid not in self.items:
                return
            if _VID.match(vid):
                (self.folder / f"{vid}.vault").unlink(missing_ok=True)
            self.items.pop(vid, None)
            self._save()

    def purge_expired(self, days: int) -> int:
        if not days or days <= 0:
            return 0
        cutoff = time.time() - days * 86400
        old = [vid for vid, i in self.items.items() if i["time"] < cutoff]
        for vid in old:
            self.destroy(vid)
        return len(old)
