# Installation Guide

## System requirements
- Windows 10/11, modern Linux (including Kali), or macOS.
- Python 3.10 or newer.
- CLI: Python standard library only.
- GUI: optional PySide6 dependency installed from `requirements-gui.txt`.
- Internet access for first-time GUI dependency installation.

## Windows — recommended installer
1. Download [`ShellHunt-Setup-6.3.1-Windows-x64.exe`](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v6.3.1/ShellHunt-Setup-6.3.1-Windows-x64.exe) from the [v6.3.1 GitHub Release](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v6.3.1).
2. Optionally verify the SHA-256 checksum against the digest GitHub shows next to the installer asset on the v6.3.1 release page.
3. Run the installer and follow the setup wizard. It installs for the current user, creates a Start Menu entry, and offers an optional Desktop shortcut.
4. Launch **ShellHunt Desktop** from the Start Menu or Desktop. The bundled application does not require a separate Python installation.
5. To uninstall, open **Windows Settings → Apps → Installed apps**.

Windows may show a SmartScreen warning because this installer is not code-signed. Only run the installer downloaded from this official repository.

> **Interface parity:** the Windows installer bundles the exact same `shellhunt_gui.py` desktop GUI as the source distribution, built into the EXE with PyInstaller. Every GUI update therefore appears in the installer automatically; the EXE/installer icon and setup-wizard artwork are generated from the same in-app brand mark.

## Windows — run from source
1. Install Python 3.10+ from https://www.python.org/downloads/ and enable **Add Python to PATH**.
2. Download the project ZIP from GitHub and extract it.
3. Double-click `launch_shellhunt_gui.bat`.
4. The launcher checks and installs PySide6 when necessary, then starts the GUI.

Manual PowerShell commands from the project directory:

```powershell
py --version
py -m pip install -r requirements-gui.txt
py shellhunt_gui.py
```

If `py` is unavailable, replace it with `python`.

## Linux / Kali

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libdbus-1-3 libfontconfig1
git clone https://github.com/zohaibanwar77/ShellHunt-Pro.git
cd ShellHunt-Pro
bash install-linux.sh
```

The apt line installs Python, venv support and the Qt/XCB system
libraries PySide6 needs on Kali/Debian (without them the GUI can fail
with `libxcb`/`libEGL` load errors). Settings live in `~/.shellhunt`.
To update a Linux/Kali source install later: `git pull` in the
ShellHunt-Pro folder, then restart — in-app update never downloads the
Windows installer on Linux. For CLI-only use, skip PySide6 entirely:
`python3 shellhunt.py --help` (standard library only).

The installer creates a **ShellHunt-Pro desktop icon + app-menu entry** and opens the GUI when it finishes — no command line needed after install. Later, just click the icon (or run `shellhunt-gui`, or `python3 shellhunt.py --gui`).

## CLI-only installation
No third-party packages are required:

```bash
python3 shellhunt.py --help
```

On Windows:

```powershell
py shellhunt.py --help
```

## Verify installation

```bash
python -m unittest discover -s tests -v
```

For a GUI launch smoke check, start the GUI normally. The repository's CI also performs an offscreen GUI construction check.