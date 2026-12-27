#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  echo "Error: install.sh is user-space only; do not run it as root/sudo." >&2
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

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BIN_DIR="$HOME/.local/bin"
APP_DIR="$DATA_HOME/vrr-doctor"
ICON_BASE="$DATA_HOME/icons/hicolor"
ICON_NAME="bc250-vrr-diagnostics"
ICON_SCALABLE="$ICON_BASE/scalable/apps"
ICON_PNG_256="$ICON_BASE/256x256/apps/${ICON_NAME}.png"
DESKTOP_DIR="$DATA_HOME/applications"
DESKTOP_FILE="$DESKTOP_DIR/${ICON_NAME}.desktop"

if [[ ! -d "$REPO_DIR/vrr_doctor" || ! -f "$REPO_DIR/assets/vrr-doctor.svg" || ! -f "$REPO_DIR/uninstall.sh" ]]; then
  echo "Error: run install.sh from a complete repository directory." >&2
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

echo "Installing BC250 VRR Diagnostics (user-space only, no sudo required)..."

mkdir -p "$DATA_HOME" "$BIN_DIR" "$ICON_SCALABLE" "$DESKTOP_DIR"

# Remove legacy vrr-doctor desktop/icon names so Plasma Start Menu drops any stale white-page cache.
rm -f "$DESKTOP_DIR/vrr-doctor.desktop" \
  "$ICON_BASE/scalable/apps/vrr-doctor.svg" \
  "$ICON_BASE/48x48/apps/vrr-doctor.png" \
  "$ICON_BASE/128x128/apps/vrr-doctor.png" \
  "$ICON_BASE/256x256/apps/vrr-doctor.png"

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

install -m 644 "$APP_DIR/assets/vrr-doctor.svg" "$ICON_SCALABLE/${ICON_NAME}.svg"

# Render crisp PNG icon sizes via PyQt6.QtSvg (works reliably in KDE Start Menu without index.theme).
ICON_TARGET="$ICON_SCALABLE/${ICON_NAME}.svg"
if python3 -P -c "import PyQt6.QtSvg" >/dev/null 2>&1; then
  if python3 -P - "$APP_DIR/assets/vrr-doctor.svg" "$ICON_BASE" "$ICON_NAME" <<'PYEOF'
import os, pathlib, sys
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QGuiApplication, QImage, QPainter
from PyQt6.QtSvg import QSvgRenderer

svg_path, icon_base, icon_name = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
app = QGuiApplication.instance() or QGuiApplication([sys.argv[0], "-platform", "offscreen"])
renderer = QSvgRenderer(svg_path)
if renderer.isValid():
    for sz in (48, 128, 256):
        out_dir = icon_base / f"{sz}x{sz}" / "apps"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / f"{icon_name}.png"
        if out_file.is_symlink():
            raise SystemExit(f"Refusing to overwrite symlink: {out_file}")
        img = QImage(sz, sz, QImage.Format.Format_ARGB32)
        img.fill(Qt.GlobalColor.transparent)
        p = QPainter(img)
        renderer.render(p)
        p.end()
        if not img.save(str(out_file), "PNG"):
            raise SystemExit(f"Failed to save icon: {out_file}")
        os.chmod(out_file, 0o644)
PYEOF
  then
    if [[ -f "$ICON_PNG_256" && ! -L "$ICON_PNG_256" ]]; then
      ICON_TARGET="$ICON_PNG_256"
    fi
  else
    echo "Warning: PNG icon rendering failed; falling back to SVG icon." >&2
  fi
fi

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

# Absolute Icon path avoids missing hicolor index.theme lookups in KDE Plasma.
ICON_ESCAPED="${ICON_TARGET//\\/\\\\}"

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=BC250 VRR Diagnostics
GenericName=FreeSync / VRR Diagnostics
Comment=Read-only FreeSync/VRR inspector and safe 2-byte EDID range-flag patcher
Exec=${EXEC_VAL}
Icon=${ICON_ESCAPED}
Terminal=false
Categories=Settings;HardwareSettings;
Keywords=FreeSync;VRR;Adaptive Sync;Display;Monitor;EDID;BC250;
StartupNotify=true
StartupWMClass=bc250-vrr-diagnostics
EOF
chmod 644 "$DESKTOP_FILE"

# Also refresh Plasma caches cleanly.
if [[ -n "${XDG_CACHE_HOME:-}" && "$XDG_CACHE_HOME" == /* ]] && ! has_ctrl_or_nl "$XDG_CACHE_HOME"; then
  CACHE_HOME="$XDG_CACHE_HOME"
else
  CACHE_HOME="$HOME/.cache"
fi
if [[ ! -L "$CACHE_HOME" && -f "$CACHE_HOME/icon-cache.kcache" && ! -L "$CACHE_HOME/icon-cache.kcache" ]]; then
  rm -f "$CACHE_HOME/icon-cache.kcache" || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f "$ICON_BASE" >/dev/null 2>&1 || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
fi

echo "Done!"
echo "  Start Menu name: BC250 VRR Diagnostics"
echo "  Desktop entry:   $DESKTOP_FILE"
echo "  Icon:            $ICON_TARGET"
echo "  GUI command:     $BIN_DIR/vrr-doctor"
echo "  CLI command:     $BIN_DIR/vrr-doctor-cli"
echo "  Uninstall:       $APP_DIR/uninstall.sh"
