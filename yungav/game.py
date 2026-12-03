"""The game layer: XP, levels, ranks, streaks and achievements.

Rewards are tied to real protection work, so leveling up means your laptop
actually got checked.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import date, timedelta
from pathlib import Path

from .config import data_dir

RANKS = ["Script Kiddie", "Street Runner", "Netrunner", "Ghost", "ICE Breaker",
         "Daemon Hunter", "Cyber Samurai", "Grid Legend"]

ACHIEVEMENTS = {
    "first_blood": ("First Blood", "Neutralize your first threat"),
    "first_mission": ("Jacked In", "Finish your first scan"),
    "full_sweep": ("Total Recall", "Finish a full scan"),
    "quick_draw": ("Quick Draw", "Neutralize an intrusion within 3 seconds"),
    "daemon_slayer": ("Daemon Slayer", "Neutralize a critical threat"),
    "usb_guard": ("Port Authority", "Sweep a USB drive"),
    "sleeper": ("Sleeper Cell", "Audit your startup programs"),
    "memory": ("Ghost in the Shell", "Sweep running processes"),
    "ten_k": ("Data Hoarder", "Scan 10,000 files in total"),
    "streak_7": ("Iron Grid", "Stay protected 7 days in a row"),
    "clean_run": ("Zero Day", "Finish a full scan with no threats"),
    "ten_kills": ("Exterminator", "Neutralize 10 threats"),
    "fresh_intel": ("Fresh Intel", "Download the latest threat signatures and YARA rules"),
}


def xp_for_level(level: int) -> int:
    """Total XP needed to reach a level. Level 2 = 200 XP, grows smoothly."""
    return int(100 * (level - 1) ** 1.6 * 2) if level > 1 else 0


def level_for_xp(xp: int) -> int:
    lvl = 1
    while xp >= xp_for_level(lvl + 1):
        lvl += 1
    return lvl


class Profile:
    def __init__(self, path: Path | None = None):
        self.path = path or data_dir() / "profile.json"
        self._lock = threading.Lock()
        self.data = {"xp": 0, "files_scanned": 0, "kills": 0, "scans": 0,
                     "streak": 0, "last_day": None, "achievements": {}, "history": []}
        if self.path.exists():
            try:
                self.data.update(json.loads(self.path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                pass

    def _save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")

    def snapshot(self) -> dict:
        xp = self.data["xp"]
        lvl = level_for_xp(xp)
        lo, hi = xp_for_level(lvl), xp_for_level(lvl + 1)
        return {
            **{k: v for k, v in self.data.items() if k != "history"},
            "level": lvl,
            "rank": RANKS[min((lvl - 1) // 3, len(RANKS) - 1)],
            "level_progress": (xp - lo) / (hi - lo) if hi > lo else 1,
            "next_level_xp": hi,
            "achievement_list": [
                {"id": k, "title": t, "desc": d, "unlocked": k in self.data["achievements"]}
                for k, (t, d) in ACHIEVEMENTS.items()
            ],
            "history": self.data["history"][-20:],
        }

    def _unlock(self, key: str, out: list) -> None:
        if key in ACHIEVEMENTS and key not in self.data["achievements"]:
            self.data["achievements"][key] = time.time()
            out.append({"id": key, "title": ACHIEVEMENTS[key][0], "desc": ACHIEVEMENTS[key][1]})
            self.data["xp"] += 150

    def _touch_streak(self, out: list) -> None:
        today = date.today().isoformat()
        last = self.data.get("last_day")
        if last == today:
            return
        yesterday = (date.today() - timedelta(days=1)).isoformat()
        self.data["streak"] = self.data["streak"] + 1 if last == yesterday else 1
        self.data["last_day"] = today
        if self.data["streak"] >= 7:
            self._unlock("streak_7", out)

    def award(self, event: str, **kw) -> dict:
        """Apply a game event. Returns xp gained, unlocked achievements, level-up info."""
        with self._lock:
            before = level_for_xp(self.data["xp"])
            unlocked: list = []
            gained = 0
            if event == "scan_finished":
                files = kw.get("files", 0)
                self.data["files_scanned"] += files
                self.data["scans"] += 1
                gained = 25 + files // 100
                self._unlock("first_mission", unlocked)
                if kw.get("kind") == "full" and not kw.get("cancelled"):
                    self._unlock("full_sweep", unlocked)
                    if kw.get("threats", 0) == 0:
                        self._unlock("clean_run", unlocked)
                if kw.get("kind") == "usb":
                    self._unlock("usb_guard", unlocked)
                if kw.get("kind") == "startup":
                    self._unlock("sleeper", unlocked)
                if kw.get("kind") == "memory":
                    self._unlock("memory", unlocked)
                if self.data["files_scanned"] >= 10000:
                    self._unlock("ten_k", unlocked)
                self._touch_streak(unlocked)
                self.data["history"].append({"t": time.time(), "kind": kw.get("kind"),
                                             "files": files, "threats": kw.get("threats", 0)})
            elif event == "kill":
                gained = kw.get("xp", 100)
                if kw.get("reaction_seconds") is not None and kw["reaction_seconds"] <= 3:
                    gained = int(gained * 1.5)  # combo bonus for fast reactions
                    self._unlock("quick_draw", unlocked)
                self.data["kills"] += 1
                self._unlock("first_blood", unlocked)
                if kw.get("severity") == "critical":
                    self._unlock("daemon_slayer", unlocked)
                if self.data["kills"] >= 10:
                    self._unlock("ten_kills", unlocked)
            elif event == "intel_update":
                gained = 20
                self._unlock("fresh_intel", unlocked)
            self.data["xp"] += gained
            after = level_for_xp(self.data["xp"])
            self._save()
            return {"xp_gained": gained, "achievements": unlocked,
                    "level_up": after > before, "level": after}
