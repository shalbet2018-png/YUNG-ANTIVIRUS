"""Paths and persistent settings for YUNG//AV."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from pathlib import Path

IS_WINDOWS = sys.platform.startswith("win")


def data_dir() -> Path:
    """Folder where YUNG//AV keeps its state (settings, vault, hash DB, logs)."""
    override = os.environ.get("YUNGAV_HOME")
    if override:
        base = Path(override)
    elif IS_WINDOWS:
        base = Path(os.environ.get("APPDATA", Path.home())) / "YUNG-AV"
    else:
        base = Path.home() / ".yung-av"
    base.mkdir(parents=True, exist_ok=True)
    return base


def vault_dir() -> Path:
    d = data_dir() / "vault"
    d.mkdir(parents=True, exist_ok=True)
    return d


def home_folders() -> dict[str, Path]:
    home = Path.home()
    folders = {
        "Downloads": home / "Downloads",
        "Desktop": home / "Desktop",
        "Documents": home / "Documents",
        "Temp": Path(tempfile.gettempdir()),
    }
    if IS_WINDOWS:
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        folders["Startup"] = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    return {k: v for k, v in folders.items() if v.exists()}


def fixed_drives() -> list[Path]:
    if not IS_WINDOWS:
        return [Path.home()]
    import ctypes
    import string

    drives = []
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i):
            root = f"{letter}:\\"
            # 3 = DRIVE_FIXED
            if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:
                drives.append(Path(root))
    return drives


DEFAULT_SETTINGS = {
    "realtime_enabled": True,
    "watch_folders": [],  # empty = use home_folders()
    "auto_neutralize_seconds": 10,  # intrusion countdown before auto-quarantine
    "usb_autoscan": True,
    "schedule_enabled": True,
    "schedule_time": "12:00",  # daily quick scan, local time
    "vault_retention_days": 14,  # quarantined files are purged after this many days
    "max_file_mb": 100,  # skip deeper content checks for larger files
    "sound": True,
    "exclusions": [],
    "structure_checks": True,  # packed-program and malicious-shortcut checks
    "yara_enabled": True,  # YARA pattern rules (needs yara-python)
    "yara_max_mb": 32,  # YARA-check files up to this size
    "auto_update_intel": True,  # refresh hashes, YARA rules and ClamAV once a day
}


class Settings:
    def __init__(self, path: Path | None = None):
        self.path = path or data_dir() / "settings.json"
        self._lock = threading.Lock()
        self.data = dict(DEFAULT_SETTINGS)
        if self.path.exists():
            try:
                self.data.update(json.loads(self.path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                pass

    def get(self, key):
        return self.data.get(key, DEFAULT_SETTINGS.get(key))

    def update(self, changes: dict) -> dict:
        with self._lock:
            for k, v in changes.items():
                if k in DEFAULT_SETTINGS:
                    self.data[k] = v
            self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            return dict(self.data)
