"""System-level checks: startup programs ("sleeper agents"), running processes
("memory sweep") and the status of Windows Defender (your ally)."""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from pathlib import Path

from .config import IS_WINDOWS, data_dir
from .detection import Detection

_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0

RISKY_LOCATIONS = ["\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\",
                   "\\users\\public\\", "\\$recycle.bin\\"]
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe", "cmd.exe"}
ENCODED = re.compile(r"\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}", re.I)
REMOTE = re.compile(r"(https?://|\\\\[0-9a-z.\-]+\\)", re.I)

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def command_target(command: str) -> str:
    """Best-effort: pull the program path out of a startup command line."""
    command = os.path.expandvars(command.strip())
    if command.startswith('"'):
        return command[1:].split('"', 1)[0]
    try:
        first = shlex.split(command, posix=False)[0]
    except ValueError:
        first = command.split(" ")[0]
    # paths with spaces and no quotes: grow until something exists
    parts = command.split(" ")
    for i in range(len(parts), 0, -1):
        cand = " ".join(parts[:i])
        if os.path.exists(cand):
            return cand
    return first.strip('"')


def judge_command(command: str) -> tuple[str, str] | None:
    """Returns (severity, reason) if a startup command looks suspicious."""
    target = command_target(command).lower()
    exe = os.path.basename(target)
    if ENCODED.search(command):
        return "high", "Starts hidden encoded PowerShell at login"
    if exe in SCRIPT_HOSTS and REMOTE.search(command):
        return "high", f"{exe} pulls code from the network at login"
    if exe == "mshta.exe":
        return "high", "Runs an HTML application at login (rarely legitimate)"
    where = target.replace("/", "\\")
    if any(loc in where for loc in RISKY_LOCATIONS):
        return "medium", "Starts a program from a temporary or downloads folder"
    if exe in {"wscript.exe", "cscript.exe"}:
        return "medium", "Runs a script at login"
    return None


def startup_entries() -> list[dict]:
    entries = []
    if IS_WINDOWS:
        import winreg

        hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
        for hive, key in RUN_KEYS:
            try:
                with winreg.OpenKey(hives[hive], key) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        entries.append({"kind": "registry", "hive": hive, "key": key,
                                        "value": name, "command": str(value)})
                        i += 1
            except OSError:
                continue
        folders = [
            Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp",
        ]
        for f in folders:
            if f.exists():
                for item in f.iterdir():
                    if item.name.lower() != "desktop.ini":
                        entries.append({"kind": "file", "path": str(item), "command": str(item)})
    return entries


def audit_startup(engine) -> tuple[list[Detection], int]:
    """Returns (detections, number of startup entries checked)."""
    dets = []
    entries = startup_entries()
    for e in entries:
        label = e.get("value") or Path(e.get("path", "")).name
        verdict = judge_command(e["command"])
        location = e.get("path") or f'{e["hive"]}\\{e["key"]}\\{e["value"]}'
        if verdict:
            sev, why = verdict
            dets.append(Detection(location, f"Startup.{label}", sev, "startup",
                                  f"{why}: {e['command']}", extra=e))
        target = Path(e["path"]) if e["kind"] == "file" else Path(command_target(e["command"]))
        for d in engine.scan_file(target):
            d.extra = {**d.extra, "startup": e}
            dets.append(d)
    return dets, len(entries)


_BACKUP = "startup_backup.json"


def disable_registry_entry(entry: dict) -> None:
    """Remove a Run-key value, keeping a backup so it can be put back."""
    import winreg

    hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    backup_path = data_dir() / _BACKUP
    backups = json.loads(backup_path.read_text()) if backup_path.exists() else []
    backups.append(entry)
    backup_path.write_text(json.dumps(backups, indent=2))
    with winreg.OpenKey(hives[entry["hive"]], entry["key"], 0, winreg.KEY_SET_VALUE) as k:
        winreg.DeleteValue(k, entry["value"])


def sweep_processes(engine) -> tuple[list[Detection], int]:
    """Returns (detections, number of distinct running programs checked)."""
    try:
        import psutil
    except ImportError:
        return [], 0
    seen: dict[str, list[int]] = {}
    for p in psutil.process_iter(["pid", "exe"]):
        exe = p.info.get("exe")
        if exe:
            seen.setdefault(exe, []).append(p.info["pid"])
    dets = []
    for exe, pids in seen.items():
        for d in engine.scan_file(Path(exe)):
            d.engine = "process"
            d.detail = f"RUNNING (pid {', '.join(map(str, pids))}). " + d.detail
            d.extra = {**d.extra, "pids": pids}
            dets.append(d)
    return dets, len(seen)


def kill_pids(pids: list[int], exe: str | None = None) -> None:
    try:
        import psutil
    except ImportError:
        return
    for pid in pids:
        try:
            p = psutil.Process(int(pid))
            # Windows reuses process ids: if the flagged program already exited,
            # the same id may now belong to something innocent. Only kill it if
            # it is still running the file that was flagged.
            if exe and os.path.normcase(p.exe() or "") != os.path.normcase(exe):
                continue
            p.kill()
        except Exception:
            pass


def defender_status() -> dict:
    """Asks Windows whether Defender is on. We work alongside it, never instead of it."""
    if not IS_WINDOWS:
        return {"available": False}
    ps = ("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
          "AntivirusSignatureAge | ConvertTo-Json")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True,
                           text=True, timeout=20, creationflags=_NO_WINDOW)
        d = json.loads(r.stdout)
        return {"available": True, "enabled": bool(d.get("AntivirusEnabled")),
                "realtime": bool(d.get("RealTimeProtectionEnabled")),
                "signature_age_days": d.get("AntivirusSignatureAge")}
    except Exception:
        return {"available": False}
