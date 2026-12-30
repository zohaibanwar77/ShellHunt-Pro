#!/usr/bin/env bash
# ShellHunt-Pro GUI launcher for Linux / Kali / macOS.
set -e
cd "$(dirname "$0")"
# Prefer the project virtual environment when it exists, so the GUI
# works without activating it first.
if [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PY="python3"
else
  echo "[ERROR] Python 3 was not found."
  echo "On Kali/Debian: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
  exit 1
fi
if ! "$PY" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"; then
  echo "[ERROR] Python 3.10 or newer is required (found: $("$PY" --version 2>&1))."
  exit 1
fi
if ! "$PY" -c "import PySide6" >/dev/null 2>&1; then
  echo "[ShellHunt] PySide6 is missing for $PY."
  echo "On Kali/Debian, one-time setup:"
  echo "  sudo apt update && sudo apt install -y git python3 python3-venv python3-pip libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libdbus-1-3 libfontconfig1"
  echo "  python3 -m venv .venv && source .venv/bin/activate"
  echo "  python -m pip install -r requirements-gui.txt"
  echo "Then run: bash launch_shellhunt_gui.sh"
  exit 1
fi
exec "$PY" shellhunt_gui.py "$@"
