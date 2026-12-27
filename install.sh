#!/usr/bin/env bash
set -euo pipefail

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

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BIN_DIR="$HOME/.local/bin"
APP_DIR="$DATA_HOME/vrr-doctor"
ICON_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
DESKTOP_DIR="$DATA_HOME/applications"

if [[ ! -d "$REPO_DIR/vrr_doctor" || ! -f "$REPO_DIR/assets/vrr-doctor.svg" || ! -f "$REPO_DIR/uninstall.sh" ]]; then
  echo "Error: run install.sh from a complete vrr-doctor repository directory." >&2
  exit 1
fi

if [[ -L "$APP_DIR" ]]; then
  echo "Error: refusing to replace symlink at $APP_DIR" >&2
  exit 1
fi

if [[ "$APP_DIR" == "$REPO_DIR" ]]; then
  echo "Error: install target matches repository directory ($APP_DIR)." >&2
  exit 1
fi

echo "Installing vrr-doctor (user-space only, no sudo required)..."

mkdir -p "$DATA_HOME" "$BIN_DIR" "$ICON_DIR" "$DESKTOP_DIR"

# Stage into a sibling temp directory so an interrupted copy never wipes an existing install.
STAGE_DIR="$(mktemp -d "$DATA_HOME/.vrr-doctor-stage.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -r --no-dereference "$REPO_DIR/vrr_doctor" "$STAGE_DIR/vrr_doctor"
cp -r --no-dereference "$REPO_DIR/assets" "$STAGE_DIR/assets"
cp -f "$REPO_DIR/uninstall.sh" "$STAGE_DIR/uninstall.sh"
find "$STAGE_DIR" -type d -name __pycache__ -exec rm -rf {} +
chmod -R u+rwX,go+rX,go-w "$STAGE_DIR"
chmod 755 "$STAGE_DIR/uninstall.sh"

if [[ -d "$APP_DIR" ]]; then
  rm -rf "$APP_DIR"
fi
mv "$STAGE_DIR" "$APP_DIR"
trap - EXIT

install -m 644 "$APP_DIR/assets/vrr-doctor.svg" "$ICON_DIR/vrr-doctor.svg"

# Safely shell-escape APP_DIR so spaces/metacharacters cannot break or inject into wrappers.
ESCAPED_APP_DIR="$(printf '%q' "$APP_DIR")"

cat > "$BIN_DIR/vrr-doctor" <<EOF
#!/usr/bin/env bash
set -euo pipefail
APP_DIR=${ESCAPED_APP_DIR}
export PYTHONPATH="\${APP_DIR}\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m vrr_doctor.gui "\$@"
EOF
chmod 755 "$BIN_DIR/vrr-doctor"

cat > "$BIN_DIR/vrr-doctor-cli" <<EOF
#!/usr/bin/env bash
set -euo pipefail
APP_DIR=${ESCAPED_APP_DIR}
export PYTHONPATH="\${APP_DIR}\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m vrr_doctor.cli "\$@"
EOF
chmod 755 "$BIN_DIR/vrr-doctor-cli"

# Escape Exec path per freedesktop Desktop Entry Specification (double-quoted executable).
escape_desktop_exec() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//\`/\\\`}"
  s="${s//\$/\\\$}"
  s="${s//%/%%}"
  printf '"%s"' "$s"
}
EXEC_VAL="$(escape_desktop_exec "$BIN_DIR/vrr-doctor")"

cat > "$DESKTOP_DIR/vrr-doctor.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=vrr-doctor
GenericName=VRR / FreeSync Diagnostics
Comment=Read-only FreeSync/VRR diagnostics and safe EDID range->flags patcher
Exec=${EXEC_VAL}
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
