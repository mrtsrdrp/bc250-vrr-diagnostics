#!/usr/bin/env bash
set -euo pipefail

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN_DIR="$HOME/.local/bin"
APP_DIR="$DATA_HOME/vrr-doctor"
ICON_FILE="$DATA_HOME/icons/hicolor/scalable/apps/vrr-doctor.svg"
DESKTOP_FILE="$DATA_HOME/applications/vrr-doctor.desktop"

echo "Removing vrr-doctor user-space install..."
rm -rf "$APP_DIR"
rm -f "$BIN_DIR/vrr-doctor" "$BIN_DIR/vrr-doctor-cli" "$ICON_FILE" "$DESKTOP_FILE"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DATA_HOME/applications" >/dev/null 2>&1 || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
fi

echo "Removed. Note: local EDID backups in ~/.local/state/vrr-doctor/ and any persistent /etc/firmware/edid/ setup were NOT touched."
