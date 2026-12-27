#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN_DIR="$HOME/.local/bin"
APP_DIR="$DATA_HOME/vrr-doctor"
ICON_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
DESKTOP_DIR="$DATA_HOME/applications"

echo "Installing vrr-doctor (user-space only, no sudo required)..."

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR" "$BIN_DIR" "$ICON_DIR" "$DESKTOP_DIR"

cp -a "$REPO_DIR/vrr_doctor" "$APP_DIR/vrr_doctor"
find "$APP_DIR/vrr_doctor" -type d -name __pycache__ -exec rm -rf {} +
cp -a "$REPO_DIR/assets" "$APP_DIR/assets"
cp -f "$REPO_DIR/uninstall.sh" "$APP_DIR/uninstall.sh"
chmod 755 "$APP_DIR/uninstall.sh"

install -m 644 "$REPO_DIR/assets/vrr-doctor.svg" "$ICON_DIR/vrr-doctor.svg"

cat > "$BIN_DIR/vrr-doctor" <<EOF
#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH="$APP_DIR\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m vrr_doctor.gui "\$@"
EOF
chmod 755 "$BIN_DIR/vrr-doctor"

cat > "$BIN_DIR/vrr-doctor-cli" <<EOF
#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH="$APP_DIR\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m vrr_doctor.cli "\$@"
EOF
chmod 755 "$BIN_DIR/vrr-doctor-cli"

cat > "$DESKTOP_DIR/vrr-doctor.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=vrr-doctor
GenericName=VRR / FreeSync Diagnostics
Comment=Read-only FreeSync/VRR diagnostics and safe EDID range->flags patcher
Exec=$BIN_DIR/vrr-doctor
Icon=vrr-doctor
Terminal=false
Categories=Settings;HardwareSettings;
Keywords=FreeSync;VRR;Adaptive Sync;Display;Monitor;EDID;BC250;
StartupNotify=true
EOF
chmod 644 "$DESKTOP_DIR/vrr-doctor.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f "$DATA_HOME/icons/hicolor" >/dev/null 2>&1 || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
fi

echo "Done!"
echo "  App menu entry: $DESKTOP_DIR/vrr-doctor.desktop"
echo "  Icon:           $ICON_DIR/vrr-doctor.svg"
echo "  GUI command:    $BIN_DIR/vrr-doctor"
echo "  CLI command:    $BIN_DIR/vrr-doctor-cli"
echo "  Uninstall:      $APP_DIR/uninstall.sh"
