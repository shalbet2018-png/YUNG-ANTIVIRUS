"""Shared types: what a detection looks like, and how it maps to a game enemy."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ["low", "medium", "high", "critical"]

# Each severity is an enemy class in the HUD, with the XP it pays out.
ENEMIES = {
    "low": {"enemy": "Glitch", "xp": 50},
    "medium": {"enemy": "Drone", "xp": 100},
    "high": {"enemy": "Netrunner", "xp": 200},
    "critical": {"enemy": "Daemon", "xp": 400},
}


@dataclass
class Detection:
    path: str
    name: str  # e.g. "Win.Trojan.Agent" or "Heuristic.DoubleExtension"
    severity: str  # low | medium | high | critical
    engine: str  # clamav | hash | heuristic | startup | process
    detail: str = ""
    sha256: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(ENEMIES[self.severity])
        d["id"] = hashlib.sha1(f"{self.path}|{self.name}".encode()).hexdigest()[:12]
        return d


def worst(dets: list[Detection]) -> Detection | None:
    if not dets:
        return None
    return max(dets, key=lambda d: SEVERITIES.index(d.severity))


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()
