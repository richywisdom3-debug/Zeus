#!/usr/bin/env bash
# Kali/Debian installer for ZEUS.
#
# Installs both launchers and both menu entries:
#   `zeus`      -> the PySide6 cockpit (the app window, green Matrix UI)
#   `zeus-cli`  -> the single-file Tk engine (terminal fallback)
#
# Usage: ./install_kali.sh [--no-deps] [--gui-only] [--engine-only] [--no-operator-shell]
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$HERE/ZEUS_v9.3.py" "$HERE/zeus-cli" "$HERE/zeus-gui" "$HERE/install_kali.sh" 2>/dev/null || true

WANT_GUI=1
WANT_ENGINE=1
DEPS=1
NO_OPERATOR_SHELL=0
for arg in "$@"; do
  case "$arg" in
    --no-deps) DEPS=0 ;;
    --gui-only) WANT_ENGINE=0 ;;
    --engine-only) WANT_GUI=0 ;;
    --no-operator-shell) NO_OPERATOR_SHELL=1 ;;
  esac
done

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi
PYTHON_OR_PYTHON3="${ZEUS_PYTHON:-python3}"

if [ "$DEPS" -eq 1 ] && command -v apt-get >/dev/null 2>&1; then
  "$SUDO" apt-get update
  "$SUDO" apt-get install -y --no-install-recommends \
    nmap hydra sqlmap whois dnsutils smbclient redis-tools metasploit-framework \
    curl netcat-traditional enum4linux nikto whatweb gobuster ldap-utils \
    proxychains4 tor openvpn wireguard-tools iproute2 socat openssh-client \
    python3 python3-pip python3-tk python3-cryptography seclists wordlists \
    python3-pyside6.qtwidgets python3-pyside6.qtmultimedia \
    python3-pyside6.qtgui python3-pyside6.qtcore
fi

if [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
  BIN=/usr/local/bin
else
  BIN="$HOME/.local/bin"
  mkdir -p "$BIN"
fi
[ -d "$BIN" ] || mkdir -p "$BIN"

DESK="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$DESK"

link_and_entry() {
  local wrapper="$1"          # zeus-gui | zeus-cli
  local desktop="$2"          # source .desktop file
  local target="$3"           # installed file name
  local link_as="${4:-$1}"    # command name(s) exposed to the user
  if [ -f "$HERE/$wrapper" ]; then
    ln -sfn "$HERE/$wrapper" "$BIN/$link_as"
  fi
  if [ -f "$HERE/$desktop" ]; then
    sed -e "s|^Exec=zeus-cli|Exec=\"$HERE/zeus-cli\"|" \
        -e "s|^Exec=zeus-gui|Exec=\"$HERE/zeus-gui\"|" \
        -e "s|^Exec=zeus$|Exec=\"$HERE/zeus-gui\"|" \
        -e "s|^TryExec=.*|TryExec=$HERE/$wrapper|" \
        -e "s|^Icon=.*|Icon=$HERE/assets/zeus.png|" \
        "$HERE/$desktop" > "$DESK/$target"
    chmod +x "$DESK/$target"
  fi
}

# The cockpit is the primary application: `zeus` + a ZEUS menu entry.
# There is deliberately no separate `zeus-gui` command or menu entry: one
# application, one icon. `zeus` is the cockpit; `zeus-cli` is the engine.
if [ "$WANT_GUI" -eq 1 ]; then
  link_and_entry zeus-gui packaging/zeus.desktop zeus.desktop zeus
  # `zeus-gui` is intentionally not exposed: `zeus` already starts the cockpit,
  # and a second command for the same app is the duplicate icon we are avoiding.
  if ! PYTHONPATH="$HERE" "$PYTHON_OR_PYTHON3" -c "import PySide6" >/dev/null 2>&1; then
    echo "[zeus] WARNING: PySide6 is not importable for $PYTHON_OR_PYTHON3." >&2
    echo "[zeus]          install python3-pyside6.qtwidgets or: $PYTHON_OR_PYTHON3 -m pip install PySide6" >&2
  fi
fi

# The single-file engine stays available as the terminal fallback. It gets a
# command, not a menu entry: one ZEUS app, one icon.
if [ "$WANT_ENGINE" -eq 1 ]; then
  if [ -f "$HERE/zeus-cli" ]; then
    ln -sfn "$HERE/zeus-cli" "$BIN/zeus-cli"
  fi
fi

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DESK" >/dev/null 2>&1 || true
fi

# Arm the approved command shell for THIS machine only (a data setting in
# ~/.local/share/zeus/config.json, never a code default). Every command still
# needs one human approval; use --no-operator-shell to leave it off.
if [ "$NO_OPERATOR_SHELL" -eq 0 ]; then
  PYTHONPATH="$HERE" "$PYTHON_OR_PYTHON3" -m zeus --enable-operator-shell >/dev/null 2>&1 \
    && echo "[zeus] operator shell: ENABLED for this machine (one approval per command)" \
    || echo "[zeus] operator shell: left off (enable later: zeus --enable-operator-shell)"
fi

echo "[zeus] launchers:  $BIN/zeus (cockpit)   $BIN/zeus-cli (engine)"
echo "[zeus] menu:       $DESK/zeus.desktop"
echo "[zeus] next:       zeus          # opens the cockpit"
echo "[zeus]             zeus-cli --selftest && zeus-cli   # terminal engine"
