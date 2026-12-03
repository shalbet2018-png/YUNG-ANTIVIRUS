"""Fast built-in checks that don't need any signature database.

These catch common tricks: disguised executables, double extensions,
right-to-left filename spoofing, and scripts using classic malware moves
(encoded PowerShell, download-and-run, shadow copy deletion, Defender tampering).
"""
from __future__ import annotations

import re
from pathlib import Path

from .detection import Detection

# The EICAR antivirus test string, assembled at runtime so this source file
# itself never trips Windows Defender or any other scanner.
_EICAR = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    + "EICAR-STANDARD-ANTIVIRUS-"
    + "TEST-FILE!$H+H*"
).encode()

EXECUTABLE_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe",
                  ".js", ".jse", ".wsf", ".hta", ".ps1", ".msi", ".lnk", ".dll", ".cpl"}
DOCUMENT_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
                ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar"}
SCRIPT_EXT = {".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
NON_PE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".pdf", ".txt", ".mp3", ".mp4",
              ".doc", ".docx", ".xls", ".xlsx", ".csv"}

RTLO = "‮"

# (pattern, label, severity). Patterns use regex syntax so the literal
# command strings never appear in this file.
SCRIPT_PATTERNS = [
    (r"(?<![\w-])-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}", "EncodedPowerShell", "high"),
    (r"frombase64string\s*\(", "Base64Payload", "low"),
    (r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer)", "Downloader", "low"),
    (r"(\biex\b|invoke-expression)\s*[\(\$]", "DynamicExec", "low"),
    (r"vssadmin(\.exe)?\s+delete\s+shadows", "ShadowCopyWipe", "critical"),
    (r"wmic\s+shadowcopy\s+delete", "ShadowCopyWipe", "critical"),
    (r"bcdedit\s+/set\s+\{?default\}?\s+recoveryenabled\s+no", "RecoveryDisable", "critical"),
    (r"add-mppreference\s+-exclusion", "DefenderTamper", "high"),
    (r"set-mppreference\s+-disable(realtimemonitoring|behaviormonitoring)", "DefenderTamper", "critical"),
    (r"certutil(\.exe)?\s+-urlcache", "LOLBinDownload", "high"),
    (r"bitsadmin(\.exe)?\s+/transfer", "LOLBinDownload", "high"),
    (r"mshta(\.exe)?\s+(https?:|vbscript:|javascript:)", "MshtaExec", "high"),
    (r"wscript\.shell", "ShellObject", "low"),
    (r"schtasks(\.exe)?\s+/create", "Persistence", "low"),
    (r"(?<![\w-])reg(\.exe)?\s+add\s+[^\r\n]*\\currentversion\\run", "Persistence", "low"),
]
# Common in legitimate installers/dev scripts: alone they stay "low".
WEAK_LABELS = {"Base64Payload", "Downloader", "DynamicExec", "ShellObject", "Persistence"}
_COMPILED = [(re.compile(p, re.IGNORECASE), n, s) for p, n, s in SCRIPT_PATTERNS]

SCRIPT_READ_LIMIT = 2 * 1024 * 1024


def check_name(path: Path) -> list[Detection]:
    dets = []
    name = path.name
    if RTLO in name:
        dets.append(Detection(str(path), "Heuristic.RTLOSpoof", "high", "heuristic",
                              "Filename uses a hidden right-to-left character to fake its extension"))
    suffixes = [s.lower() for s in path.suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXT and suffixes[-2] in DOCUMENT_EXT:
        dets.append(Detection(str(path), "Heuristic.DoubleExtension", "high", "heuristic",
                              f"Looks like a {suffixes[-2]} but is really a {suffixes[-1]}"))
    return dets


def check_content(path: Path, head: bytes) -> list[Detection]:
    """head = first bytes of the file (at least a few KB)."""
    dets = []
    ext = path.suffix.lower()
    if _EICAR in head[:512]:
        dets.append(Detection(str(path), "EICAR-Test-File", "low", "heuristic",
                              "Harmless antivirus test file: your shields work"))
    if head[:2] == b"MZ" and ext in NON_PE_EXT:
        dets.append(Detection(str(path), "Heuristic.DisguisedExecutable", "high", "heuristic",
                              f"Windows program hiding behind a {ext} extension"))
    if ext in MACRO_EXT:
        dets.append(Detection(str(path), "Heuristic.MacroDocument", "low", "heuristic",
                              "Office file with macros enabled; only open if you trust the sender"))
    return dets


def check_script(path: Path) -> list[Detection]:
    if path.suffix.lower() not in SCRIPT_EXT:
        return []
    try:
        with open(path, "rb") as f:
            raw = f.read(SCRIPT_READ_LIMIT)
    except OSError:
        return []
    text = raw.decode("utf-8", errors="ignore")
    if "\x00" in text[:200]:  # UTF-16 scripts
        text = raw.decode("utf-16", errors="ignore")
    hits: dict[str, str] = {}
    for rx, label, sev in _COMPILED:
        if rx.search(text):
            hits[label] = sev
    if not hits:
        return []
    order = ["low", "medium", "high", "critical"]
    sev = max(hits.values(), key=order.index)
    labels = sorted(hits)
    weak = set(labels) & WEAK_LABELS
    if sev == "low" and len(weak) >= 2:
        sev = "medium"
    # Download + execute is the classic dropper pattern; three weak tricks too.
    if sev in ("low", "medium") and (len(weak) >= 3 or {"Downloader", "DynamicExec"} <= weak):
        sev = "high"
    note = " (low confidence alone: common in legitimate scripts)" if sev == "low" else ""
    return [Detection(str(path), f"Heuristic.Script.{labels[0]}", sev, "heuristic",
                      "Script uses: " + ", ".join(labels) + note)]
