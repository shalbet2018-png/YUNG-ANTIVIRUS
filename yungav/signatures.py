"""Signature engines: a local SHA-256 blocklist and ClamAV.

* HashDB: a plain text file of known-bad SHA-256 hashes, one per line. It can
  be refreshed from abuse.ch MalwareBazaar's free "recent samples" feed.
* ClamAV: the open-source antivirus engine with millions of signatures. Install
  it on Windows from https://www.clamav.net/downloads; YUNG//AV finds
  clamscan.exe / clamdscan.exe / freshclam.exe automatically.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import threading
import urllib.request
from pathlib import Path

from .config import IS_WINDOWS, data_dir
from .detection import Detection

MALWAREBAZAAR_RECENT = "https://bazaar.abuse.ch/export/txt/sha256/recent/"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

# Hide console windows when we call ClamAV from the GUI on Windows.
_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


class HashDB:
    def __init__(self, path: Path | None = None):
        self.path = path or data_dir() / "bad_hashes.txt"
        self._lock = threading.Lock()
        self.hashes: set[str] = set()
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            return
        with open(self.path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                h = line.strip().lower()
                if _HEX64.match(h):
                    self.hashes.add(h)

    def __len__(self) -> int:
        return len(self.hashes)

    def lookup(self, sha256: str, path: str) -> Detection | None:
        if sha256 in self.hashes:
            return Detection(path, "Hash.KnownMalware", "critical", "hash",
                             "File matches a known malware fingerprint", sha256)
        return None

    def add(self, hashes: list[str]) -> int:
        new = {h.lower() for h in hashes if _HEX64.match(h.lower())} - self.hashes
        if new:
            with self._lock, open(self.path, "a", encoding="utf-8") as f:
                for h in sorted(new):
                    f.write(h + "\n")
            self.hashes |= new
        return len(new)

    def update_from_feed(self, url: str = MALWAREBAZAAR_RECENT, timeout: int = 30) -> int:
        req = urllib.request.Request(url, headers={"User-Agent": "yung-av/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", errors="ignore")
        lines = [ln.strip() for ln in text.splitlines() if ln and not ln.startswith("#")]
        return self.add(lines)


_FOUND = re.compile(r"^(?P<path>.+?): (?P<name>.+) FOUND$")


class ClamAV:
    SEARCH_DIRS = [
        r"C:\Program Files\ClamAV",
        r"C:\Program Files (x86)\ClamAV",
        r"C:\ClamAV",
    ]

    def __init__(self):
        self.clamscan = self._find("clamscan")
        self.clamdscan = self._find("clamdscan")
        self.freshclam = self._find("freshclam")

    def _find(self, exe: str) -> str | None:
        found = shutil.which(exe)
        if found:
            return found
        if IS_WINDOWS:
            for d in self.SEARCH_DIRS:
                p = Path(d) / f"{exe}.exe"
                if p.exists():
                    return str(p)
        return None

    @property
    def available(self) -> bool:
        return bool(self.clamscan or self.clamdscan)

    def daemon_up(self) -> bool:
        if not self.clamdscan:
            return False
        try:
            r = subprocess.run([self.clamdscan, "--ping", "1"], capture_output=True,
                               timeout=5, creationflags=_NO_WINDOW)
            return r.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    @staticmethod
    def parse(output: str) -> list[Detection]:
        dets = []
        for line in output.splitlines():
            m = _FOUND.match(line.strip())
            if m:
                name = m.group("name")
                sev = "low" if "Eicar" in name or "PUA" in name else "critical"
                dets.append(Detection(m.group("path"), name, sev, "clamav",
                                      "ClamAV signature match"))
        return dets

    def scan(self, targets: list[str], timeout: int | None = None, proc_holder: list | None = None) -> list[Detection]:
        """Scan files or folders. Uses the clamd daemon if running (fast),
        otherwise clamscan (loads the database each time, ~10-30 s)."""
        if not self.available or not targets:
            return []
        if self.daemon_up():
            cmd = [self.clamdscan, "--multiscan", "--infected", "--no-summary"]
            if not IS_WINDOWS:
                cmd.insert(2, "--fdpass")
        else:
            cmd = [self.clamscan, "--recursive", "--infected", "--no-summary",
                   "--max-filesize=200M", "--max-scansize=400M"]
        cmd += targets
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    text=True, errors="ignore", creationflags=_NO_WINDOW)
            if proc_holder is not None:
                proc_holder.append(proc)
            out, _ = proc.communicate(timeout=timeout)
        except (OSError, subprocess.SubprocessError):
            return []
        return self.parse(out)

    def update(self) -> str:
        if not self.freshclam:
            return "freshclam not found: install ClamAV first"
        try:
            r = subprocess.run([self.freshclam], capture_output=True, text=True,
                               timeout=600, creationflags=_NO_WINDOW)
            return (r.stdout or r.stderr).strip().splitlines()[-1] if (r.stdout or r.stderr) else "done"
        except (OSError, subprocess.SubprocessError) as e:
            return f"update failed: {e}"
