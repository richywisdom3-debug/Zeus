#!/usr/bin/env bash
# Build a Debian package for ZEUS v9.3.
#
#   ./packaging/build-deb.sh            # produces dist/zeus-ops_9.3.0_all.deb
#
# Requirements: dpkg-deb (Debian/Ubuntu/Kali). Python dependencies are declared
# in debian control fields and installed by apt; no network access is used here.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v dpkg-deb >/dev/null 2>&1 || {
  echo "error: dpkg-deb not found (install dpkg-dev). Run this on Debian/Ubuntu/Kali." >&2
  exit 1
}
VERSION="$(python3 - "$ROOT/zeus/__init__.py" <<'PY'
import re, sys, pathlib
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
print(re.search(r'__version__\s*=\s*"([^"]+)"', text).group(1))
PY
)"
PKG="zeus-ops"
ARCH="all"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

APP_DIR="$STAGE/usr/lib/$PKG"
install -d "$APP_DIR" "$STAGE/DEBIAN" "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" "$STAGE/usr/share/icons/hicolor/512x512/apps" \
  "$STAGE/usr/share/doc/$PKG"

# Python sources (no caches, no tests, no benchmarks)
for item in zeus ZEUS_v9.3.py assets; do
  cp -a "$ROOT/$item" "$APP_DIR/"
done
find "$APP_DIR" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "$APP_DIR" -name '*.pyc' -delete

install -m 0644 "$ROOT/packaging/zeus.desktop" "$STAGE/usr/share/applications/zeus.desktop"
install -m 0644 "$ROOT/assets/zeus.png" "$STAGE/usr/share/icons/hicolor/512x512/apps/zeus.png"
install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/$PKG/README.md"
install -m 0644 "$ROOT/docs/SPEC.md" "$STAGE/usr/share/doc/$PKG/SPEC.md"
install -m 0644 "$ROOT/docs/EDEX_UI_REFERENCE_STUDY.md" "$STAGE/usr/share/doc/$PKG/"

cat > "$STAGE/usr/bin/zeus" <<'LAUNCHER'
#!/bin/sh
# ZEUS launcher: keeps user data in the per-user data directory, never the package.
export PYTHONPATH="/usr/lib/zeus-ops${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m zeus "$@"
LAUNCHER
chmod 0755 "$STAGE/usr/bin/zeus"

INSTALLED_SIZE=$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<CONTROL
Package: $PKG
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: python3 (>= 3.11), python3-pyside6.qtcore, python3-pyside6.qtgui, python3-pyside6.qtwidgets, python3-psutil, python3-reportlab, python3-cryptography, openvpn, wireguard-tools, iproute2
Recommends: python3-pyqtgraph
Maintainer: ZEUS <zeus@localhost>
Installed-Size: $INSTALLED_SIZE
Homepage: https://localhost/zeus
Description: ZEUS v9.3 security operations and intelligence platform
 Native PySide6 desktop application for authorised security operations:
 engagement scoping, approval-gated execution, audit trail, reporting,
 threat intelligence, knowledge vault, exploration graph and AI assistance.
CONTROL

cat > "$STAGE/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  command -v update-desktop-database >/dev/null 2>&1 && \
    update-desktop-database -q /usr/share/applications || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && \
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
POSTINST

cat > "$STAGE/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  command -v update-desktop-database >/dev/null 2>&1 && \
    update-desktop-database -q /usr/share/applications || true
fi
# User data lives in ~/.local/share/zeus (or ZEUS_DATA_DIR) and is intentionally
# left untouched on upgrade and removal. Only `purge` removes configuration the
# maintainer scripts own (none at present).
exit 0
POSTRM
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/postrm"

install -d "$ROOT/dist"
OUT="$ROOT/dist/${PKG}_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT"
echo "built $OUT"
dpkg-deb --info "$OUT"
