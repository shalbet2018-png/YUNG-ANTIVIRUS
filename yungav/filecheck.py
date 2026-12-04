"""Structure checks for programs and shortcuts (no signature database needed).

* Programs (.exe/.dll/.scr...): reads the PE header and section table and
  looks for the traits of packed or encrypted malware: packer section names
  (UPX, MPRESS, Themida...), near-random code (high entropy), sections that
  are writable *and* executable, and an entry point hidden outside the normal
  code section. Signed programs are skipped: legit games and apps often pack
  their code, but they are almost always signed by their publisher.
* Shortcuts (.lnk): malware sent by email or on USB sticks often comes as a
  shortcut that quietly launches PowerShell, cmd or mshta with a download or
  hidden-window command.

Each trait adds points; only several together raise an alarm, so a single
odd-but-harmless trait never does.
"""
from __future__ import annotations

import math
from collections import Counter
import re
import struct
from pathlib import Path

from .detection import Detection

PE_READ_LIMIT = 64 * 1024 * 1024
PACKER_SECTIONS = {
    b"upx0": "UPX", b"upx1": "UPX", b"upx2": "UPX", b".mpress1": "MPRESS", b".mpress2": "MPRESS",
    b".aspack": "ASPack", b".adata": "ASPack", b".petite": "Petite", b".packed": "generic packer",
    b".themida": "Themida", b".winlice": "WinLicense", b".vmp0": "VMProtect", b".vmp1": "VMProtect",
    b".enigma1": "Enigma", b".enigma2": "Enigma", b"pec2": "PECompact", b".nsp0": "NsPack",
    b".nsp1": "NsPack", b"mew": "MEW", b".fsg": "FSG",
}
RISKY_DIRS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\users\\public\\",
              "\\appdata\\roaming\\", "\\programdata\\", "\\$recycle.bin\\")

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_CNT_CODE = 0x00000020


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte: ~4-6 for normal code, ~8 for encrypted."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def parse_pe(blob: bytes) -> dict | None:
    """Minimal, bounds-checked PE parser. Returns None if this isn't a PE file."""
    try:
        if blob[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
        if blob[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return None
        coff = e_lfanew + 4
        _machine, nsect, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from("<HHIIIHH", blob, coff)
        opt = coff + 20
        magic = struct.unpack_from("<H", blob, opt)[0]
        entry = struct.unpack_from("<I", blob, opt + 16)[0]
        dd = opt + (96 if magic == 0x10B else 112)  # data directories
        n_dd = struct.unpack_from("<I", blob, dd - 4)[0]
        sec_va = sec_size = 0
        if n_dd > 4:
            sec_va, sec_size = struct.unpack_from("<II", blob, dd + 4 * 8)
        sections = []
        table = opt + opt_size
        for i in range(min(nsect, 96)):
            off = table + i * 40
            name = blob[off:off + 8].rstrip(b"\0").lower()
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", blob, off + 8)
            chars = struct.unpack_from("<I", blob, off + 36)[0]
            sections.append({"name": name, "va": va, "vsize": vsize, "rptr": rptr,
                             "rsize": rsize, "chars": chars})
    except struct.error:
        return None
    return {"entry": entry, "signed": sec_va > 0 and sec_size > 0, "sections": sections}


def check_pe(path: Path, max_bytes: int = PE_READ_LIMIT) -> list[Detection]:
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return []
            f.seek(0)
            blob = f.read(min(max_bytes, PE_READ_LIMIT))
    except OSError:
        return []
    pe = parse_pe(blob)
    if not pe or pe["signed"] or not pe["sections"]:
        return []
    points = 0
    traits: list[str] = []
    packers = sorted({PACKER_SECTIONS[s["name"]] for s in pe["sections"] if s["name"] in PACKER_SECTIONS})
    if packers:
        points += 2
        traits.append("packed with " + "/".join(packers))
    exec_secs = [s for s in pe["sections"] if s["chars"] & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)]
    hot = []
    for s in exec_secs:
        data = blob[s["rptr"]:s["rptr"] + min(s["rsize"], 1024 * 1024)]
        if len(data) >= 4096 and entropy(data) > 7.2:
            hot.append(s["name"].decode(errors="replace") or "?")
    if hot:
        points += 1 if packers else 2  # a packer and high entropy are mostly the same signal
        traits.append("encrypted-looking code in " + ", ".join(hot))
    rwx = [s for s in pe["sections"] if s["chars"] & IMAGE_SCN_MEM_EXECUTE and s["chars"] & IMAGE_SCN_MEM_WRITE]
    if rwx:
        points += 1
        traits.append("self-modifying (writable + executable) section")
    ep = pe["entry"]
    home = next((s for s in pe["sections"] if s["va"] <= ep < s["va"] + max(s["vsize"], s["rsize"])), None)
    if ep and (home is None or not home["chars"] & IMAGE_SCN_MEM_EXECUTE or home is pe["sections"][-1]):
        points += 1
        traits.append("entry point outside the normal code section")
    if points < 3:
        return []
    loc = str(path).lower().replace("/", "\\")
    if any(d in loc for d in RISKY_DIRS):
        points += 1
        traits.append("unsigned program in a temp/download folder")
    sev = "high" if points >= 6 else "medium" if points >= 4 else "low"
    return [Detection(str(path), "Heuristic.PackedProgram", sev, "heuristic",
                      "Unsigned program: " + "; ".join(traits),
                      extra={"points": points})]


# ------------------------------------------------------------------ shortcuts
LNK_MAGIC = b"L\0\0\0\x01\x14\x02\0"
LAUNCHERS = re.compile(r"(powershell|pwsh|cmd(\.exe)?\s*/c|mshta|wscript|cscript|rundll32|regsvr32|"
                       r"certutil|bitsadmin|msiexec)", re.I)
LNK_BAD = [
    (re.compile(r"https?://|\\\\\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\\", re.I), "downloads from the internet"),
    (re.compile(r"(?<![\w-])-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}", re.I), "runs an encoded command"),
    (re.compile(r"-w(indowstyle)?\s+(hidden|1)\b|-nop\b|-noni\b|-ep\s+bypass|executionpolicy\s+bypass", re.I),
     "hides its window or bypasses security"),
    (re.compile(r"(\biex\b|invoke-expression|frombase64string|downloadstring|invoke-webrequest)", re.I),
     "runs downloaded code"),
]


def check_lnk(path: Path) -> list[Detection]:
    if path.suffix.lower() != ".lnk":
        return []
    try:
        with open(path, "rb") as f:
            raw = f.read(256 * 1024)
    except OSError:
        return []
    if raw[:8] != LNK_MAGIC:
        return []
    text = raw.decode("utf-16-le", errors="ignore") + "\n" + raw.decode("latin-1")
    if not LAUNCHERS.search(text):
        return []
    hits = [label for rx, label in LNK_BAD if rx.search(text)]
    if not hits:
        return []
    sev = "high" if len(hits) >= 2 else "medium"
    return [Detection(str(path), "Heuristic.MaliciousShortcut", sev, "heuristic",
                      "Shortcut launches a script tool that " + ", ".join(hits))]


def check_structure(path: Path, max_bytes: int) -> list[Detection]:
    return check_pe(path, max_bytes) + check_lnk(path)
