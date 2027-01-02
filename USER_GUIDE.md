# ShellHunt-Pro — Desktop User Guide

Version: 6.3.1

## 1. Purpose

ShellHunt is a defensive static-analysis tool. It reads supported files and looks for suspicious code patterns. It does not execute the files, change their contents, delete them or quarantine them.

Only scan folders you own or are explicitly authorized to inspect.

## 2. First launch on Windows

### Install the ready-made desktop setup (recommended)

The v6.3.1 Windows installer is published on GitHub Releases:
1. Download [`ShellHunt-Setup-6.3.1-Windows-x64.exe`](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v6.3.1/ShellHunt-Setup-6.3.1-Windows-x64.exe) from the [v6.3.1 Release page](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v6.3.1), or use the portable zip (no installation).
2. Optionally verify the SHA-256 checksum published with the release assets.
3. Run the `.exe`. If SmartScreen appears, confirm the download came from this official GitHub Release. The installer is not code-signed, so Windows may display an unrecognized-publisher warning.
4. Follow the setup wizard. It installs for the current Windows user. Choose Desktop/Start Menu shortcuts, the Explorer 'Scan with ShellHunt' folder right-click menu, and optional script-file 'Open with' association. The finish page can launch ShellHunt and check for updates. Uninstalling backs up your settings to Documents; reinstalling restores them.
5. After installation, launch **ShellHunt Desktop** from the Start Menu or Desktop shortcut.

The packaged application does not require the end user to install Python separately. The successful build passed the repository's core test suite, dependency license audit, PyInstaller packaging, and Inno Setup installer compilation. The permanent installer is attached to the GitHub Release; the separate Actions build artifact is temporary.

### Run from source

1. Download the repository ZIP from GitHub and extract it.
2. Open the extracted `ShellHunt-Pro` directory.
3. Double-click `launch_shellhunt_gui.bat`.
4. The launcher checks whether PySide6 is installed. If it is missing, it attempts to install `requirements-gui.txt`.
5. Wait for installation and the ShellHunt Desktop window.

If the launcher closes or fails, open Command Prompt in the project directory and run:

```bat
py --version
py -m pip install -r requirements-gui.txt
py shellhunt_gui.py
```

Copy the full error output when requesting support. Do not hide the error by repeatedly double-clicking.

## 3. First launch on Linux / Kali

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libdbus-1-3 libfontconfig1
git clone https://github.com/zohaibanwar77/ShellHunt-Pro.git
cd ShellHunt-Pro
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-gui.txt
bash launch_shellhunt_gui.sh
```

The apt line installs Python, venv support and the Qt/XCB system
libraries PySide6 needs on Kali/Debian (without them the GUI can fail
with `libxcb`/`libEGL` load errors). Settings live in `~/.shellhunt`.
To update a Linux/Kali source install later: `git pull` in the
ShellHunt-Pro folder, then restart — in-app update never downloads the
Windows installer on Linux. For CLI-only use, skip PySide6 entirely:
`python3 shellhunt.py --help` (standard library only).

## 4. Dashboard

The Overview page displays:
- Files scanned: supported files inspected or skipped with a recorded result.
- Files with indicators: files with one or more heuristic indicators.
- High / Medium / Low: counts grouped by triage score.
- Risk distribution bars: visual comparison of the three risk levels.
- Top detection categories: most frequently matched indicator families.
- A subtle fade-in transition when the desktop window opens.

The dashboard is a summary, not a malware verdict.

## 5. Run a scan

1. Select **File Scanner** in the left navigation.
2. Press **Browse folder** and select a web root or project folder.
3. Optionally press **Load custom rules** and select a JSON rules file.
4. Press **Start scan**.
5. Watch the progress bar and current file label.
6. To stop, press **Stop scan**. The scanner cooperatively stops between file operations. Any completed results remain available.

The default rules are loaded automatically. Custom rules are optional.

## 6. Review findings

Open **Findings** after the scan:
- Use the dropdown to show all risk levels, High, Medium, Low, or files with no indicators.
- Search by file path, finding description or evidence text.
- Double-click a row to view the full finding details, including line number, evidence and SHA-256 fingerprint.

A finding means a pattern matched; it does not establish intent or compromise. Verify the file's purpose and compare it with trusted application source.

## 7. Export reports

Press **Export reports**. Choose a filename prefix and ShellHunt writes three files beside that prefix:
- `.json` — structured machine-readable results.
- `.txt` — readable text summary.
- `.html` — standalone report for browser viewing.

Frontend scan reports explain every finding in full: the damage/risk, possible attacks, how to defend/fix it, and the benefit of fixing.

Reports may contain local paths and short code evidence. Store and share them carefully.

## 8. Risk score guide

| Label | Score | Suggested triage |
|---|---:|---|
| High | 60–100 | Review promptly and correlate multiple indicators. |
| Medium | 30–59 | Investigate in application and deployment context. |
| Low | 1–29 | Lower priority; review when relevant. |
| No indicators | 0 | No configured pattern matched; not proof of safety. |

Scores are heuristic weights, not probabilities.

## 9. Keyboard shortcuts

- **Alt+Left / Alt+Right** — back / forward through page history (same as the top ← → buttons; disabled when no history).
- **Ctrl+1** Overview, **Ctrl+2** File Scanner, **Ctrl+3** Findings, **Ctrl+4** Reports, **Ctrl+5** Custom Rules, **Ctrl+6** Settings, **Ctrl+7** Help.
- **Ctrl+O** — select a scan folder.
- **Ctrl+Enter** — start scan. **Esc** — stop scan.
- **Ctrl+E** — export reports.
- **F1** — open this quick guide in the application.
- **Ctrl+K** — command palette: search and run any feature.

The Windows installer ships the identical GUI, so these work the same in the installed app.


## 10. GUI & installer features (v5.5)

- **Command palette (Ctrl+K):** type to search every feature, Enter to run.
- **Drag & drop:** drop a folder (or a file inside one) anywhere in the window to select it for scanning.
- **Recent:** the top-bar Recent menu lists recent folders and scans; click a scan to rescan it.
- **Themes:** Settings → Theme (dark/light) and Accent color; choices persist in `~/.shellhunt/settings.json`.
- **Live progress:** current file, files/sec and ETA while scanning.
- **Code preview:** double-click a finding to see evidence plus the surrounding code with the flagged line highlighted (read-only).
- **Right-click a finding:** quarantine (backup first), add to allowlist, copy path, open containing folder.
- **Toasts & welcome tour:** scan/update notifications bottom-right; first launch shows a short tour (replay from Settings or Help).
- **Auto-update:** checked on startup (Settings toggle); if a newer release exists you get a toast and a download offer. Start Menu also has "Check for ShellHunt updates".
- **Explorer integration:** right-click any folder → "Scan with ShellHunt". Optional "Open with" for script files scans the containing folder.
- **Portable zip:** unzip and run `ShellHunt.exe` — no installation; settings are shared with the installed version.
- **Settings backup:** uninstall copies settings to `Documents\ShellHunt-Settings-Backup.json`; reinstall restores them automatically.

## 11. WordPress vulnerability check (v6.3.1)

Select your WordPress site folder, then use **Security Suite → 🧩 WP Vulns → Check versions** (or **Monitor & AI → 🧩 WordPress vuln check**). ShellHunt reads the installed core, plugin and theme versions from disk and matches them against a curated offline CVE database — no network and no account/API key is used. Each match shows the damage, possible attacks, how to defend (update to the fixed version or later, then check for compromise), the benefit, CVSS score and the public advisory source. CLI equivalent: `shellhunt --root <wordpress-folder> --wordpress-vulns` (exit code 1 on a critical/high match). English is the default; Roman Urdu follows your Settings language. Honest limit: the curated database is a small starter set, so no match is not a guarantee — keep everything updated to the latest release.

## 12. What ShellHunt does not do

ShellHunt does not execute scripts, emulate PHP/ASP/JSP/Python runtimes, guarantee malware detection, modify source files, delete files, or automatically quarantine threats. Use a separate, trusted incident-response process for containment and remediation.

## 13. Troubleshooting

**GUI dependency missing:** run `py -m pip install -r requirements-gui.txt` on Windows or `python -m pip install -r requirements-gui.txt` inside your Linux virtual environment.

**Python command not found:** install Python 3.10+ and ensure it is available on PATH. On Windows, try `py` instead of `python`.

**No files found:** confirm that the selected folder contains files with supported extensions. See the extension list in README.md.

**Permission / read errors:** choose a folder your account can read. Do not run as Administrator/root unless required by an authorized operational procedure.

**Custom rules rejected:** validate JSON syntax and check the schema described in README.md and rules.json.

**Scan result seems suspicious or benign:** review evidence and source context. Static pattern matches can produce false positives and false negatives.

## 14. Windows setup and distribution

The repository contains a PyInstaller build configuration through the Windows Actions workflow and an Inno Setup installer definition at `installer/ShellHunt.iss`. The workflow creates a per-user Windows setup executable and a portable application folder. The build is not considered ready for public distribution until the workflow succeeds and the resulting installer has been tested on a clean Windows machine. Qt/PySide6 redistribution terms must be reviewed for the exact bundled package versions; see `THIRD_PARTY_NOTICES.md`.
