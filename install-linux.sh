#!/usr/bin/env bash
# ShellHunt-Pro Linux/Kali installer: GUI + desktop icon, no CLI needed after.
# Usage: bash install-linux.sh [--no-launch]
set -e
cd "$(dirname "$0")"
APP_DIR="$(pwd)"
LAUNCH=1; [ "$1" = "--no-launch" ] && LAUNCH=0
if command -v apt-get >/dev/null 2>&1; then
  echo "[ShellHunt] Installing system libraries (sudo may ask password)..."
  sudo apt-get update -qq || true
  sudo apt-get install -y git python3 python3-venv python3-pip libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libdbus-1-3 libfontconfig1 || true
fi
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -q -r requirements-gui.txt
mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/512x512/apps"
cp -f docs/app/icon-512.png "$HOME/.local/share/icons/hicolor/512x512/apps/shellhunt-pro.png" 2>/dev/null || true
cat > "$HOME/.local/bin/shellhunt-gui" <<EOF
#!/usr/bin/env bash
cd "$APP_DIR" && exec "$APP_DIR/.venv/bin/python" shellhunt_gui.py "\$@"
EOF
chmod +x "$HOME/.local/bin/shellhunt-gui"
for DEST in "$HOME/.local/share/applications/shellhunt-pro.desktop" "$HOME/Desktop/ShellHunt-Pro.desktop"; do
  mkdir -p "$(dirname "$DEST")"
  cat > "$DEST" <<EOF
[Desktop Entry]
Type=Application
Name=ShellHunt-Pro
Comment=Defensive web shell scanner GUI
Exec=$HOME/.local/bin/shellhunt-gui
Icon=shellhunt-pro
Terminal=false
Categories=Security;Utility;
StartupWMClass=ShellHunt-Pro
EOF
  chmod +x "$DEST"
done
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$HOME/.local/share/applications" || true
echo "[ShellHunt] Installed. Desktop + app-menu icon: ShellHunt-Pro"
if [ "$LAUNCH" = 1 ]; then echo "[ShellHunt] Opening GUI..."; exec "$HOME/.local/bin/shellhunt-gui"; fi
