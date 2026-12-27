#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  echo "Error: uninstall.sh is user-space only; do not run it as root/sudo." >&2
  exit 1
fi

has_ctrl_or_nl() {
  local LC_ALL=C
  local s="$1"
  [[ "$s" == *$'\n'* || "$s" == *$'\r'* || "$s" == *$'\t'* ]]
}

if [[ -z "${HOME:-}" || "$HOME" != /* ]] || has_ctrl_or_nl "$HOME"; then
  echo "Error: HOME must be a non-empty absolute path without control characters." >&2
  exit 1
fi

if [[ -n "${XDG_DATA_HOME:-}" && "$XDG_DATA_HOME" == /* ]] && ! has_ctrl_or_nl "$XDG_DATA_HOME"; then
  DATA_HOME="$XDG_DATA_HOME"
else
  DATA_HOME="$HOME/.local/share"
fi

BIN_DIR="$HOME/.local/bin"
APP_DIR="$DATA_HOME/vrr-doctor"
ICON_FILE="$DATA_HOME/icons/hicolor/scalable/apps/vrr-doctor.svg"
DESKTOP_FILE="$DATA_HOME/applications/vrr-doctor.desktop"

if [[ -L "$APP_DIR" ]]; then
  echo "Error: refusing to remove symlink at $APP_DIR" >&2
  exit 1
fi

echo "Removing vrr-doctor user-space install..."
rm -rf "$APP_DIR"
rm -f "$BIN_DIR/vrr-doctor" "$BIN_DIR/vrr-doctor-cli" "$ICON_FILE" "$DESKTOP_FILE" \
  "$DATA_HOME/applications/bc250-vrr-diagnostics.desktop" \
  "$DATA_HOME/icons/hicolor/scalable/apps/bc250-vrr-diagnostics.svg" \
  "$DATA_HOME/icons/hicolor/48x48/apps/bc250-vrr-diagnostics.png" \
  "$DATA_HOME/icons/hicolor/128x128/apps/bc250-vrr-diagnostics.png" \
  "$DATA_HOME/icons/hicolor/256x256/apps/bc250-vrr-diagnostics.png" \
  "$DATA_HOME/icons/hicolor/48x48/apps/vrr-doctor.png" \
  "$DATA_HOME/icons/hicolor/128x128/apps/vrr-doctor.png" \
  "$DATA_HOME/icons/hicolor/256x256/apps/vrr-doctor.png"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DATA_HOME/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f "$DATA_HOME/icons/hicolor" >/dev/null 2>&1 || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
fi

echo "Removed. Note: local EDID backups in ~/.local/state/vrr-doctor/ and any persistent /etc/firmware/edid/ setup were NOT touched."
