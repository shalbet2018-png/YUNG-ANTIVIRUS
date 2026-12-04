# YUNG//AV

A cyberpunk, game-style antivirus for Windows. Scans are missions, threats are
enemies on a radar, and every real bit of protection earns XP, levels, ranks and
achievements. The game moments are short on purpose: protection never waits for
an animation.

> **Use it alongside Windows Defender, not instead of it.** YUNG//AV is a real
> second layer (ClamAV signatures, a malware hash feed, and heuristics), but
> commercial engines have behavior analysis and cloud intelligence this project
> doesn't. The HUD shows Defender's status as your "ally" so you notice if it
> ever gets switched off.

## What it protects

| Protection | In the game | What it really does |
|---|---|---|
| On-demand scans | Missions: Quick Patrol, Full Sweep, Target Lock | Walks files and runs every check below |
| Real-time shield | INTRUSION alert with a 10 s countdown | Watches Downloads, Desktop, Documents, Temp and Startup; checks each new or changed file about a second after it lands, and locks threats in the Vault automatically if you don't react |
| Quarantine | The Vault | Moves the file out, scrambles it so it can't run, lets you restore or destroy it, auto-destroys after 14 days |
| USB protection | Port Sweep | Notices when a USB drive is plugged in and sweeps it |
| Startup audit | Sleeper Audit | Checks the Run registry keys and Startup folders for programs that launch at login from risky places or with hidden PowerShell |
| Process sweep | Memory Sweep | Checks the program file behind every running process; purging kills it first |
| Scheduled scans | Daily Patrol | Runs a Quick Patrol every day at the time you choose |
| Signature updates | Update Threat Intel | Pulls the latest malware hashes from abuse.ch MalwareBazaar, the latest YARA Forge rules, and runs ClamAV's `freshclam`. Runs by itself once a day (turn off in Settings) |

### Detection engines
- **ClamAV** (optional but recommended): millions of signatures. Install the Windows build from
  <https://www.clamav.net/downloads>, then run `freshclam` once. YUNG//AV finds it in `C:\Program Files\ClamAV` automatically.
- **YARA rules**: about 5,000 malware-family pattern rules from [YARA Forge](https://yarahq.github.io/) (the tested "core" package, built from
  Elastic, signature-base, ReversingLabs and other open rule sets). They catch new variants whose hash nobody has seen yet. Downloaded on
  the first threat-intel update, refreshed daily. Add your own rules by dropping `.yar` files into `%APPDATA%\YUNG-AV\yara\custom`.
  Hack-tool and "suspicious trait" rules are rated low/medium so they never auto-quarantine.
- **Program and shortcut checks**: reads the structure of unsigned programs and raises points for packer sections (UPX, Themida, VMProtect...),
  encrypted-looking code, writable + executable sections, a hidden entry point and a temp/Downloads location; only several together raise
  an alarm, and signed programs are skipped. Also flags `.lnk` shortcuts that secretly launch PowerShell/cmd/mshta with a download,
  encoded or hidden-window command (a common email and USB trick).
- **Hash blocklist**: SHA-256 fingerprints of known malware, refreshed from MalwareBazaar.
- **Heuristics**: double extensions (`invoice.pdf.exe`), right-to-left filename spoofing, programs disguised as images or documents,
  scripts that use encoded PowerShell, download-and-run, shadow copy deletion or Defender tampering, macro-enabled Office files, and the EICAR test file.

### Enemies
| Severity | Enemy | XP |
|---|---|---|
| low | Glitch | 50 |
| medium | Drone | 100 |
| high | Netrunner | 200 |
| critical | Daemon | 400 |

Neutralize an intrusion within 3 seconds for a 1.5x combo. Ranks go from Script Kiddie to Grid Legend.

## Run it

- **Standalone app (no Python needed):** download `YUNG-AV-windows.zip` from the [latest release](https://github.com/shalbet2018-png/YUNG-ANTIVIRUS/releases/tag/latest), extract it, and double-click `YUNG-AV.exe` inside the folder. Turn on *Start with Windows* in Settings so the shield is always up.
- **From source:** install [Python 3.11+](https://www.python.org/downloads/), then double-click `run.bat`.
- **Build the exe yourself:** double-click `build.bat`; the app lands in `dist\YUNG-AV\YUNG-AV.exe`.

Every push is built and tested on a real Windows machine by `.github/workflows/build-windows.yml`.
- **In a browser (testing):** `python run.py --browser`, then open <http://127.0.0.1:8787>.

Some actions (removing machine-wide startup entries, quarantining files in Program Files) need YUNG-AV to run as administrator.

### Antivirus false positives
Other antivirus products (Kaspersky, Defender and others) sometimes flag apps packaged with PyInstaller, and YUNG-AV also behaves like an antivirus: it watches folders, moves files and edits startup entries, which heuristics can mistake for malware. To keep this rare, the build:
- is a folder app, not a single self-extracting exe,
- uses no UPX compression,
- uses a PyInstaller launcher compiled from source for this app,
- carries file properties naming the developer (yung) and the source repository.

If a scanner still flags it, report it as a false positive (Kaspersky: <https://opentip.kaspersky.com>, upload the file and request a reanalysis; Microsoft: <https://www.microsoft.com/wdsi/filesubmission>). The only way to make Windows fully trust the publisher is code signing with a certificate (for example Azure Trusted Signing, or SignPath's free plan for open-source projects).

## Test it safely

Create a text file containing the [EICAR test string](https://www.eicar.org/download-anti-malware-testfile/) in your Downloads folder.
It's harmless and every antivirus detects it, so you should see an INTRUSION alert within a second. (Defender may grab it first, which also proves your ally works.)

## Where things live

Everything YUNG//AV stores is in `%APPDATA%\YUNG-AV`: `settings.json`, `profile.json` (XP and achievements), `bad_hashes.txt`, `yara\` (rules + your `custom\` rules), `intel.json` (last update time), `vault\` and `startup_backup.json`.

## Code map

```
run.py                entry point
yungav/main.py        opens the desktop window (pywebview) and exposes the API to the HUD
yungav/app.py         glues everything together: missions, neutralize, vault, settings, scheduler
yungav/scanner.py     scan engine and scan jobs
yungav/heuristics.py  built-in checks
yungav/signatures.py  hash blocklist and ClamAV
yungav/yara_engine.py YARA rules: download, compile, match
yungav/filecheck.py   packed-program (PE structure) and malicious-shortcut checks
yungav/quarantine.py  the Vault
yungav/monitor.py     real-time shield and USB watcher
yungav/system.py      startup audit, process sweep, Defender status
yungav/game.py        XP, levels, ranks, achievements
ui/                   the cyberpunk HUD (HTML, CSS, JS)
tests/                pytest suite: python -m pytest
```
