#!/usr/bin/env bash
# Kali/Debian installer for the ZEUS single-file engine:
# deps + `zeus-cli` command + desktop menu entry.
# Usage: ./install_kali.sh [--no-deps]
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$HERE/ZEUS_v9.3.py" "$HERE/zeus-cli" "$HERE/install_kali.sh"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

if [ "${1:-}" != "--no-deps" ] && command -v apt-get >/dev/null 2>&1; then
  "$SUDO" apt-get update
  "$SUDO" apt-get install -y --no-install-recommends \
    nmap hydra sqlmap whois dnsutils smbclient redis-tools metasploit-framework \
    curl netcat-traditional enum4linux nikto whatweb gobuster ldap-utils \
    proxychains4 tor openvpn wireguard-tools iproute2 socat openssh-client \
    python3 python3-tk python3-cryptography seclists wordlists
fi

if [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
  BIN=/usr/local/bin
else
  BIN="$HOME/.local/bin"
  mkdir -p "$BIN"
fi
ln -sfn "$HERE/zeus-cli" "$BIN/zeus-cli"

DESK="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$DESK"
sed "s|^Exec=zeus-cli|Exec=\"$HERE/zeus-cli\"|" "$HERE/zeus-cli.desktop" > "$DESK/zeus-cli.desktop"
chmod +x "$DESK/zeus-cli.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DESK" >/dev/null 2>&1 || true
fi

echo "[zeus] launcher:   $BIN/zeus-cli"
echo "[zeus] menu entry: $DESK/zeus-cli.desktop"
echo "[zeus] next:       zeus-cli --selftest && zeus-cli --toolcheck && zeus-cli"
