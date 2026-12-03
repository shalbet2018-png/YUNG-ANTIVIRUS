"""YARA engine: pattern rules written by malware researchers.

YARA rules describe malware *families* (byte patterns, strings, PE structure),
so they still catch new variants whose hash has never been seen before.

* Rules come from YARA Forge's "core" package: thousands of community rules
  (Elastic, Florian Roth's signature-base, ReversingLabs, ...) that YARA Forge
  tests every week and filters for low false positives.
* Drop your own .yar files into %APPDATA%\\YUNG-AV\\yara\\custom to add rules.
* Needs the yara-python package. If it is missing, the engine switches itself
  off and everything else keeps working.
"""
from __future__ import annotations

import io
import json
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

from .config import data_dir
from .detection import Detection

try:  # optional dependency
    import yara  # type: ignore
except ImportError:  # pragma: no cover - depends on the machine
    yara = None

YARA_FORGE_CORE = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
MAX_DOWNLOAD = 64 * 1024 * 1024  # the core package is ~2 MB zipped, ~8 MB unzipped
SCAN_TIMEOUT = 20  # seconds per file

# Rule names that describe tools or "suspicious traits" rather than malware.
# These also show up in admin tools, game cheats, pentest kits and installers,
# so they get a lower severity and never trigger auto-quarantine on their own.
SOFT_MARKERS = ("HKTL", "HACKTOOL", "PUA", "SUSP", "INDICATOR", "GENERIC", "_TOOL_", "_RT_",
                "EXPL", "EXPLOIT", "OFFENSIVE", "CAPA_")


def rule_severity(rule: str, score: int) -> str:
    """Map a rule's name and YARA Forge score (0-100) to an enemy class."""
    name = "_" + rule.upper() + "_"
    if any(m in name for m in SOFT_MARKERS):
        return "medium" if score >= 80 else "low"
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    return "medium"


class YaraEngine:
    def __init__(self, folder: Path | None = None):
        self.folder = folder or data_dir() / "yara"
        self.custom = self.folder / "custom"
        self.rules_src = self.folder / "yara-forge-core.yar"
        self.compiled = self.folder / "rules.yarc"
        self.meta_path = self.folder / "meta.json"
        self._lock = threading.Lock()
        self.rules = None
        self.rule_count = 0
        self.error = ""
        self.meta: dict = {}
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            self.custom.mkdir(exist_ok=True)
        except OSError:
            pass
        self.load()

    # ------------------------------------------------------------ status
    @property
    def available(self) -> bool:
        return yara is not None

    @property
    def active(self) -> bool:
        return self.rules is not None

    def status(self) -> dict:
        return {"available": self.available, "active": self.active, "rules": self.rule_count,
                "updated": self.meta.get("updated"), "error": self.error}

    # ------------------------------------------------------------ loading
    def _sources(self) -> dict[str, str]:
        files = {}
        if self.rules_src.exists():
            files["forge"] = str(self.rules_src)
        for i, p in enumerate(sorted(self.custom.glob("*.yar*")) if self.custom.exists() else []):
            files[f"custom{i}"] = str(p)
        return files

    def _compile(self, files: dict[str, str]):
        return yara.compile(filepaths=files)

    def load(self) -> None:
        """Load the compiled cache if it is fresh, otherwise compile the .yar files."""
        if not self.available:
            self.error = "yara-python not installed"
            return
        try:
            self.meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.meta = {}
        files = self._sources()
        if not files:
            return
        newest = max(Path(p).stat().st_mtime for p in files.values())
        rules = None
        if self.compiled.exists() and self.compiled.stat().st_mtime >= newest:
            try:
                rules = yara.load(str(self.compiled))
            except yara.Error:
                rules = None  # built by another YARA version: recompile
        self.error = ""
        if rules is None:
            try:
                rules = self._compile(files)
                rules.save(str(self.compiled))
            except yara.Error as e:
                # A broken custom rule must not take the whole engine down:
                # fall back to the YARA Forge rules alone.
                self.error = f"custom rule skipped: {e}"
                forge = {k: v for k, v in files.items() if k == "forge"}
                if not forge:
                    return
                try:
                    rules = self._compile(forge)
                except yara.Error as e2:
                    self.error = f"rule compile failed: {e2}"
                    return
        with self._lock:
            self.rules = rules
            self.rule_count = sum(1 for _ in rules)

    # ------------------------------------------------------------ scanning
    def scan(self, path: Path, size: int, max_bytes: int) -> list[Detection]:
        rules = self.rules
        if rules is None or size == 0 or size > max_bytes:
            return []
        try:
            matches = rules.match(str(path), timeout=SCAN_TIMEOUT)
        except yara.TimeoutError:
            return []
        except yara.Error:
            return []  # locked, unreadable, or vanished mid-scan
        return [self._to_detection(path, m) for m in matches]

    @staticmethod
    def _to_detection(path: Path, m) -> Detection:
        meta = m.meta or {}
        try:
            score = int(meta.get("score", 75))
        except (TypeError, ValueError):
            score = 75
        desc = str(meta.get("description") or "Matches a malware pattern rule")
        author = meta.get("author")
        detail = desc + (f" (rule by {author})" if author else "")
        return Detection(str(path), f"YARA.{m.rule}", rule_severity(m.rule, score), "yara", detail,
                         extra={"rule": m.rule, "score": score, "reference": str(meta.get("reference", ""))})

    # ------------------------------------------------------------ updating
    def update(self, url: str = YARA_FORGE_CORE, timeout: int = 60) -> str:
        """Download the newest YARA Forge core package, test-compile it, swap it in."""
        if not self.available:
            return "YARA: yara-python not installed"
        req = urllib.request.Request(url, headers={"User-Agent": "yung-av"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            blob = r.read(MAX_DOWNLOAD + 1)
        if len(blob) > MAX_DOWNLOAD:
            raise ValueError("rule package is unexpectedly large")
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            member = next((i for i in z.infolist() if i.filename.endswith(".yar")), None)
            if member is None or member.file_size > MAX_DOWNLOAD:
                raise ValueError("no rule file in the package")
            text = z.read(member)
        tmp = self.rules_src.with_suffix(".new")
        tmp.write_bytes(text)
        try:
            yara.compile(filepath=str(tmp))  # never install rules that don't compile
        except yara.Error as e:
            tmp.unlink(missing_ok=True)
            raise ValueError(f"downloaded rules don't compile: {e}") from e
        same = self.rules_src.exists() and self.rules_src.read_bytes() == text
        tmp.replace(self.rules_src)
        self.meta = {"updated": time.time(), "source": url}
        self.meta_path.write_text(json.dumps(self.meta), encoding="utf-8")
        before = self.rule_count
        self.load()
        if same:
            return f"YARA: rules already current ({self.rule_count} rules)"
        return f"YARA: {self.rule_count} rules loaded ({self.rule_count - before:+d})"
