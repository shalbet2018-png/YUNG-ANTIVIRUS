"""The App: glues engine, shield, vault, game and scheduler together and exposes
a small API to the HUD (JavaScript calls these methods through pywebview)."""
from __future__ import annotations

import json
import queue
import re
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from . import system
from .config import DEFAULT_SETTINGS, IS_WINDOWS, Settings, data_dir, fixed_drives, home_folders
from .detection import ENEMIES, Detection
from .game import Profile
from .monitor import Shield, USBWatcher
from .quarantine import Vault
from .scanner import Engine, ScanJob
from .signatures import ClamAV, HashDB

VERSION = "1.1.0"


def clean_settings(changes) -> dict:
    """Keep only known settings with the right type, so a bad value can't break
    the engine or end up as markup in the HUD."""
    out: dict = {}
    if not isinstance(changes, dict):
        return out
    for k, v in changes.items():
        default = DEFAULT_SETTINGS.get(k)
        if default is None:
            continue
        if isinstance(default, bool):
            if isinstance(v, bool):
                out[k] = v
        elif isinstance(default, int):
            try:
                if not isinstance(v, bool):
                    out[k] = max(0, int(float(v)))
            except (TypeError, ValueError, OverflowError):
                pass
        elif isinstance(default, list):
            if isinstance(v, list):
                out[k] = [str(x) for x in v if isinstance(x, str) and x.strip()]
        elif k == "schedule_time":
            if isinstance(v, str) and re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v):
                out[k] = v
        elif isinstance(v, type(default)):
            out[k] = v
    return out


class App:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings()
        self.engine = Engine(self.settings, HashDB(), ClamAV())
        self.vault = Vault()
        self.profile = Profile()
        self.events: queue.Queue = queue.Queue()
        self.threats: dict[str, dict] = {}  # active, un-neutralized threats by id
        self._dets: dict[str, Detection] = {}
        self.job: ScanJob | None = None
        self.window = None  # set by main when running under pywebview
        self.defender = {"available": False}
        self._lock = threading.Lock()
        self.log_lines: list[str] = []
        self._intel_lock = threading.Lock()
        self._intel_path = data_dir() / "intel.json"

        self.shield = Shield(self.engine, self._watch_folders(), self._on_shield_threat)
        self.usb = USBWatcher(self._on_usb)

    # ---------------------------------------------------------------- startup
    def boot(self) -> None:
        if self.settings.get("realtime_enabled"):
            self.shield.start()
        self.usb.start()
        threading.Thread(target=self._scheduler, daemon=True).start()
        threading.Thread(target=self._load_defender, daemon=True).start()
        purged = self.vault.purge_expired(self.settings.get("vault_retention_days"))
        if purged:
            self.log(f"Vault auto-purged {purged} expired item(s)")
        self.log("YUNG//AV online. Shield " + ("ACTIVE" if self.shield.running else "OFFLINE"))

    def _load_defender(self) -> None:
        self.defender = system.defender_status()
        self.emit("state", {})

    def _watch_folders(self) -> list[Path]:
        custom = self.settings.get("watch_folders")
        return [Path(p) for p in custom] if custom else list(home_folders().values())

    # ---------------------------------------------------------------- events
    def emit(self, kind: str, data: dict) -> None:
        self.events.put({"type": kind, "data": data, "t": time.time()})

    def log(self, msg: str) -> None:
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
        self.log_lines = (self.log_lines + [line])[-200:]
        self.emit("log", {"msg": line})

    def _job_emit(self, kind: str, data: dict) -> None:
        if kind == "threat":
            self._register(data)
        if kind == "scan_finished":
            reward = self.profile.award("scan_finished", **data)
            data = {**data, "reward": reward}
            self.log(f"Mission {data['kind'].upper()} complete: {data['files']} files, "
                     f"{data['threats']} threat(s), {data['seconds']}s")
        self.emit(kind, data)

    def _register(self, data: dict) -> None:
        with self._lock:
            self.threats[data["id"]] = data

    # ---------------------------------------------------------------- API: state
    def get_state(self) -> dict:
        job = self.job
        return {
            "version": VERSION,
            "profile": self.profile.snapshot(),
            "settings": self.settings.data,
            "shield": {"running": self.shield.running, "folders": [str(f) for f in self.shield.folders],
                       "files_checked": self.shield.files_checked},
            "clamav": {"available": self.engine.clam.available, "daemon": self.engine.clam.daemon_up()},
            "hashdb_size": len(self.engine.hashdb),
            "yara": self.engine.yara.status(),
            "intel_updated": self._intel_last(),
            "defender": self.defender,
            "vault": self.vault.list(),
            "threats": list(self.threats.values()),
            "scanning": bool(job and job.thread.is_alive()),
            "scan_kind": job.kind if job else None,
            "log": self.log_lines[-50:],
            "platform": sys.platform,
        }

    def poll_events(self) -> list[dict]:
        out = []
        try:
            while len(out) < 200:
                out.append(self.events.get_nowait())
        except queue.Empty:
            pass
        return out

    # ---------------------------------------------------------------- API: scans
    def start_scan(self, kind: str, target: str | None = None) -> dict:
        if self.job and self.job.thread.is_alive():
            return {"ok": False, "error": "A mission is already running"}
        targets: list[Path] = []
        extra = []
        use_clam = True
        if kind == "quick":
            targets = list(home_folders().values())
            extra = [lambda: system.sweep_processes(self.engine), lambda: system.audit_startup(self.engine)]
        elif kind == "full":
            targets = fixed_drives()
        elif kind == "custom":
            if not target or not Path(target).exists():
                return {"ok": False, "error": "Pick a file or folder"}
            targets = [Path(target).resolve()]  # absolute, so ClamAV never reads it as a "-option"
        elif kind == "usb":
            drives = [Path(d) for d in ([target] if target else sorted(self.usb.known))]
            if not drives:
                return {"ok": False, "error": "No USB drive plugged in"}
            targets = drives
        elif kind == "startup":
            extra = [lambda: system.audit_startup(self.engine)]
            use_clam = False
        elif kind == "memory":
            extra = [lambda: system.sweep_processes(self.engine)]
            use_clam = False
        else:
            return {"ok": False, "error": f"Unknown mission {kind}"}
        self.job = ScanJob(self.engine, kind, targets, self._job_emit, extra, use_clamav=use_clam).start()
        self.log(f"Mission {kind.upper()} launched")
        return {"ok": True}

    def cancel_scan(self) -> dict:
        if self.job:
            self.job.cancel()
        return {"ok": True}

    def pick_target(self, folder: bool = True) -> str | None:
        if not self.window:
            return None
        import webview

        kind = webview.FOLDER_DIALOG if folder else webview.OPEN_DIALOG
        res = self.window.create_file_dialog(kind)
        return res[0] if res else None

    # ---------------------------------------------------------------- API: actions
    def neutralize(self, threat_id: str, reaction_seconds: float | None = None) -> dict:
        with self._lock:
            t = self.threats.get(threat_id)
        if not t:
            return {"ok": False, "error": "Already handled"}
        extra = t.get("extra") or {}
        try:
            if extra.get("pids"):
                system.kill_pids(extra["pids"], t.get("path"))
                time.sleep(0.3)
            if t["engine"] == "startup" and extra.get("kind") == "registry":
                system.disable_registry_entry(extra)
                action = "Startup entry disabled (backup saved)"
            else:
                self.shield.ignore.add(t["path"])
                item = self.vault.quarantine(t["path"], t)
                action = f"Locked in the Vault ({item['id']})"
        except FileNotFoundError:
            action = "File already gone"
        except PermissionError:
            return {"ok": False, "error": "Access denied. Run YUNG//AV as administrator for this one."}
        except OSError as e:
            return {"ok": False, "error": str(e)}
        with self._lock:
            self.threats.pop(threat_id, None)
        reward = self.profile.award("kill", xp=ENEMIES[t["severity"]]["xp"], severity=t["severity"],
                                    reaction_seconds=reaction_seconds)
        self.log(f"Neutralized {t['enemy']} {t['name']}: {action}")
        self.emit("neutralized", {"id": threat_id, "action": action, "reward": reward, "threat": t})
        return {"ok": True, "action": action, "reward": reward}

    def neutralize_all(self) -> dict:
        results = [self.neutralize(tid) for tid in list(self.threats)]
        return {"ok": all(r["ok"] for r in results), "count": sum(r["ok"] for r in results)}

    def dismiss(self, threat_id: str, exclude: bool = False) -> dict:
        with self._lock:
            t = self.threats.pop(threat_id, None)
        if t and exclude:
            ex = list(self.settings.get("exclusions") or [])
            ex.append(t["path"])
            self.settings.update({"exclusions": ex})
            self.log(f"Trusted forever: {t['path']}")
        return {"ok": True}

    def vault_restore(self, vid: str) -> dict:
        try:
            item = next(i for i in self.vault.list() if i["id"] == vid)
            self.shield.ignore.add(item["original_path"])
            # trust it so the shield doesn't instantly re-flag a file the user wants back
            ex = list(self.settings.get("exclusions") or [])
            ex.append(item["original_path"])
            self.settings.update({"exclusions": ex})
            path = self.vault.restore(vid)
            self.log(f"Restored {path} from the Vault")
            return {"ok": True, "path": path}
        except (StopIteration, KeyError, OSError) as e:
            return {"ok": False, "error": str(e)}

    def vault_destroy(self, vid: str) -> dict:
        self.vault.destroy(vid)
        self.log(f"Vault item {vid} destroyed")
        return {"ok": True}

    # ---------------------------------------------------------------- API: settings
    def update_settings(self, changes: dict) -> dict:
        data = self.settings.update(clean_settings(changes))
        if "realtime_enabled" in changes:
            self.set_shield(bool(changes["realtime_enabled"]))
        if "watch_folders" in changes:
            was = self.shield.running
            self.shield.stop()
            self.shield = Shield(self.engine, self._watch_folders(), self._on_shield_threat)
            if was:
                self.shield.start()
        return data

    def set_shield(self, on: bool) -> dict:
        if on:
            self.shield.start()
        else:
            self.shield.stop()
        self.log("Shield " + ("ACTIVE" if self.shield.running else "OFFLINE"))
        self.emit("state", {})
        return {"running": self.shield.running}

    def set_autostart(self, on: bool) -> dict:
        if not IS_WINDOWS:
            return {"ok": False}
        import winreg

        key = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as k:
            if on:
                cmd = f'"{sys.executable}"' if getattr(sys, "frozen", False) else \
                      f'"{sys.executable}" "{Path(sys.argv[0]).resolve()}"'
                winreg.SetValueEx(k, "YUNG-AV", 0, winreg.REG_SZ, cmd + " --minimized")
            else:
                try:
                    winreg.DeleteValue(k, "YUNG-AV")
                except OSError:
                    pass
        return {"ok": True}

    def update_signatures(self) -> dict:
        threading.Thread(target=self._update_intel, daemon=True).start()
        return {"ok": True}

    def _intel_last(self) -> float:
        try:
            return float(json.loads(self._intel_path.read_text(encoding="utf-8")).get("last", 0))
        except (OSError, ValueError, TypeError, AttributeError):
            return 0.0

    def _update_intel(self, auto: bool = False) -> None:
        """Refresh every signature source: hash feed, YARA rules, ClamAV."""
        if not self._intel_lock.acquire(blocking=False):
            return  # an update is already running
        try:
            self.log(("Auto-update: " if auto else "") + "Downloading fresh threat intel...")
            ok = 0
            try:
                n = self.engine.hashdb.update_from_feed()
                self.log(f"Hash feed: +{n} new malware fingerprints ({len(self.engine.hashdb)} total)")
                ok += 1
            except Exception as e:
                self.log(f"Hash feed failed: {e}")
            if self.engine.yara.available:
                try:
                    self.log(self.engine.yara.update())
                    ok += 1
                except Exception as e:
                    self.log(f"YARA update failed: {e}")
            if self.engine.clam.freshclam:
                self.log("ClamAV: " + self.engine.clam.update())
            if ok:
                try:
                    self._intel_path.write_text(json.dumps({"last": time.time()}), encoding="utf-8")
                except OSError:
                    pass
                self.emit("reward", self.profile.award("intel_update"))
            self.emit("state", {})
        finally:
            self._intel_lock.release()

    # ---------------------------------------------------------------- background
    def _on_shield_threat(self, dets: list[Detection]) -> None:
        for d in dets:
            data = d.to_dict()
            if data["id"] in self.threats:
                continue
            self._register(data)
            secs = self.settings.get("auto_neutralize_seconds") or 0
            if d.severity not in ("high", "critical"):
                secs = 0  # low/medium: alert only, user decides
            data = {**data, "countdown": secs, "source": "shield"}
            self.emit("intrusion", data)
            self.log(f"INTRUSION: {data['enemy']} {d.name} at {d.path}")
            if secs > 0:
                threading.Timer(secs, self._auto_neutralize, args=(data["id"],)).start()

    def _auto_neutralize(self, tid: str) -> None:
        if tid in self.threats:
            self.neutralize(tid)

    def _on_usb(self, drive: str) -> None:
        self.log(f"USB drive {drive} plugged in")
        self.emit("usb", {"drive": drive})
        if self.settings.get("usb_autoscan"):
            # wait for any running mission to finish, then sweep
            def later():
                while self.job and self.job.thread.is_alive():
                    time.sleep(2)
                self.start_scan("usb", drive)
            threading.Thread(target=later, daemon=True).start()

    def _scheduler(self) -> None:
        while True:
            time.sleep(30)
            if self.settings.get("auto_update_intel") and time.time() - self._intel_last() > 24 * 3600:
                threading.Thread(target=self._update_intel, kwargs={"auto": True}, daemon=True).start()
            if not self.settings.get("schedule_enabled"):
                continue
            now = datetime.now()
            try:
                hh, mm = map(int, str(self.settings.get("schedule_time")).split(":"))
            except ValueError:
                continue
            today = now.date().isoformat()
            if self.profile.data.get("last_patrol") != today and (now.hour, now.minute) >= (hh, mm):
                self.profile.data["last_patrol"] = today
                if not (self.job and self.job.thread.is_alive()):
                    self.log("Scheduled patrol starting")
                    self.start_scan("quick")
                self.vault.purge_expired(self.settings.get("vault_retention_days"))
