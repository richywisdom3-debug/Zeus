"""Generic OpenVPN and WireGuard tunnel management.

This is deliberately transport-agnostic: it starts/stops a supplied OpenVPN
``.ovpn`` profile or WireGuard config, records what it started, reports the
resulting interfaces, and answers which interface a target address routes
through. A Hack The Box profile is just an OpenVPN config with optional
username/password authentication; no provider-specific code lives here.

External tunnel processes require root (or CAP_NET_ADMIN). When ZEUS is not
root, passwordless ``sudo -n`` is used if it actually works; otherwise the
manager reports the privilege limitation instead of pretending the tunnel is up.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .constants import data_dir

POSIX = os.name == "posix"
TUN_PREFIXES = ("tun", "tap", "wg")
_IFACE_RE = re.compile(r"\bdev\s+(\S+)")
_SRC_RE = re.compile(r"\bsrc\s+(\S+)")
_VIA_RE = re.compile(r"\bvia\s+(\S+)")
_OVPN_IFACE_RE = re.compile(r"TUN/TAP device (\S+) opened")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


class VpnError(RuntimeError):
    """A tunnel operation failed or could not be performed."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unlink(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except OSError:
        return False


def _tail(path: Path, lines: int = 25) -> list[str]:
    try:
        data = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return data[-lines:]


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if POSIX:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    try:  # pragma: no cover - Windows tunnel management is capability-only
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}"],
                             capture_output=True, text=True, timeout=3)
        return str(pid) in (out.stdout or "")
    except Exception:
        return False


class VpnManager:
    """Start, stop and inspect generic OpenVPN/WireGuard tunnels."""

    def __init__(self, root: Path | None = None,
                 audit: Callable[[str, dict], None] | None = None):
        self.root = Path(root or (data_dir() / "vpn"))
        self.state_path = self.root / "state.json"
        self._lock = threading.RLock()
        self._audit = audit

    # ---- capability / state -------------------------------------------
    def _record(self, event: str, detail: dict[str, Any]) -> None:
        if self._audit is None:
            return
        try:
            self._audit(event, detail)
        except Exception:
            return

    def tools(self) -> dict[str, Any]:
        """Pure local lookup: fast enough for status polling."""
        return {
            "openvpn": shutil.which("openvpn") or "",
            "wg": shutil.which("wg") or "",
            "wg_quick": shutil.which("wg-quick") or "",
            "ip": shutil.which("ip") or "",
            "tun": Path("/dev/net/tun").exists() if POSIX else False,
        }

    def _privilege_prefix(self) -> tuple[list[str], str]:
        """Return the prefix needed to create interfaces, or raise VpnError."""
        if not POSIX:
            raise VpnError("VPN interface management requires Linux/Kali "
                           "(openvpn/wg-quick and /dev/net/tun)")
        if os.geteuid() == 0:
            return [], "root"
        sudo = shutil.which("sudo")
        if sudo:
            probe = subprocess.run([sudo, "-n", "true"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=5)
            if probe.returncode == 0:
                return [sudo, "-n"], "sudo -n"
        raise VpnError("creating a tunnel needs root or CAP_NET_ADMIN; run ZEUS "
                       "with sudo or configure passwordless sudo for openvpn/wg-quick")

    def capabilities(self) -> dict[str, Any]:
        tools = self.tools()
        root = False
        privilege = "unavailable"
        if POSIX:
            if os.geteuid() == 0:
                root, privilege = True, "root"
            elif shutil.which("sudo"):
                probe = subprocess.run([shutil.which("sudo"), "-n", "true"],
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=5)
                root = probe.returncode == 0
                privilege = "sudo -n" if root else "needs password"
        return {
            "ok": True,
            "os": os.name,
            "tools": tools,
            "can_create_tunnel": bool(POSIX and tools["tun"] and
                                      (tools["openvpn"] or tools["wg_quick"]) and
                                      root),
            "privileged": root,
            "privilege": privilege,
            "note": ("Tunnels work natively on Linux/Kali. Both OpenVPN "
                     "(.ovpn) and WireGuard (.conf) are supported."),
        }

    def _read_state(self) -> dict[str, Any]:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_state(self, state: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2, default=str), encoding="utf-8")
        tmp.replace(self.state_path)

    def _clear_state(self) -> None:
        _unlink(self.state_path)

    def _run(self, argv: list[str], *, timeout: float = 15.0,
             cwd: Path | None = None) -> dict[str, Any]:
        try:
            proc = subprocess.run(argv, cwd=str(cwd) if cwd else None,
                                  capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            return {"ok": False, "code": 127, "stdout": "", "stderr":
                    f"{argv[0]}: not installed"}
        except subprocess.TimeoutExpired as exc:
            return {"ok": False, "code": 124, "stdout": exc.stdout or "",
                    "stderr": exc.stderr or f"{argv[0]} timed out"}
        except OSError as exc:
            return {"ok": False, "code": 1, "stdout": "", "stderr": str(exc)}
        return {"ok": proc.returncode == 0, "code": proc.returncode,
                "stdout": proc.stdout or "", "stderr": proc.stderr or ""}

    # ---- interface / route inspection ---------------------------------
    def interfaces(self) -> list[dict[str, Any]]:
        ip = shutil.which("ip")
        if not ip:
            return []
        out = self._run([ip, "-4", "-o", "addr", "show"], timeout=5)
        items: list[dict[str, Any]] = []
        if not out["ok"]:
            return items
        for line in out["stdout"].splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            name = parts[1].rstrip(":")
            address = ""
            for index, token in enumerate(parts):
                if token == "inet" and index + 1 < len(parts):
                    address = parts[index + 1].split("/")[0]
                    break
            items.append({"interface": name, "address": address,
                          "kind": "tunnel" if name.startswith(TUN_PREFIXES)
                          else "physical"})
        return items

    def _route(self, target: str) -> dict[str, Any]:
        address = self._resolve_target(target)
        ip = shutil.which("ip")
        if not ip:
            return {"ok": False, "target": target, "address": address,
                    "error": "`ip` (iproute2) is not installed"}
        result = self._run([ip, "-4", "route", "get", address], timeout=5)
        raw = (result["stdout"] or result["stderr"]).strip()
        if not result["ok"]:
            return {"ok": False, "target": target, "address": address,
                    "error": raw or "route lookup failed"}
        dev = _IFACE_RE.search(raw)
        src = _SRC_RE.search(raw)
        via = _VIA_RE.search(raw)
        interface = dev.group(1) if dev else ""
        return {
            "ok": bool(interface),
            "target": target,
            "address": address,
            "interface": interface,
            "source": src.group(1) if src else "",
            "gateway": via.group(1) if via else "",
            "tunneled": bool(interface and interface.startswith(TUN_PREFIXES)),
            "raw": raw,
        }

    @staticmethod
    def _resolve_target(target: str) -> str:
        target = (target or "").strip().strip("[]")
        if not target:
            raise VpnError("a target host or address is required")
        host = target.split("/")[0].split(":")[0]
        if _IPV4_RE.match(host):
            return host
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET,
                                       socket.SOCK_DGRAM)
        except OSError as exc:
            raise VpnError(f"cannot resolve {host!r}: {exc}") from exc
        if not infos:
            raise VpnError(f"no IPv4 address for {host!r}")
        return infos[0][4][0]

    def route(self, target: str) -> dict[str, Any]:
        with self._lock:
            result = self._route(target)
        self._record("vpn.route", {"target": target,
                                   "interface": result.get("interface", ""),
                                   "ok": result.get("ok", False)})
        return result

    # ---- status --------------------------------------------------------
    @staticmethod
    def _privilege_label() -> str:
        if not POSIX:
            return os.name
        if os.geteuid() == 0:
            return "root"
        sudo = shutil.which("sudo")
        if sudo:
            try:
                probe = subprocess.run([sudo, "-n", "true"],
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=5)
                available = probe.returncode == 0
            except Exception:
                available = False
            if available:
                return "sudo -n"
        return "unprivileged"

    def status(self) -> dict[str, Any]:
        with self._lock:
            state = self._read_state()
            pid = int(state.get("pid") or 0)
            interfaces = self.interfaces()
            tunnel_ifaces = [item for item in interfaces
                             if item.get("kind") == "tunnel"]
            if state.get("kind") == "wireguard":
                iface = state.get("interface", "")
                running = bool(iface and iface in {
                    item["interface"] for item in interfaces})
            else:
                running = bool(pid and _pid_alive(pid))
            tools = self.tools()
            result: dict[str, Any] = {
                "ok": True,
                "running": running,
                "kind": state.get("kind", "") if running else "",
                "interface": state.get("interface", "") if running else "",
                "pid": pid if running else 0,
                "config": state.get("config", "") if running else "",
                "started_at": state.get("started_at", "") if running else "",
                "interfaces": interfaces,
                "tunnels": tunnel_ifaces,
                "tools": tools,
                "privilege": self._privilege_label(),
                "log_tail": _tail(Path(state["log"])) if
                state.get("log") and Path(state["log"]).exists() else [],
            }
            if state.get("kind") == "wireguard" and running:
                prefix: list[str] = []
                if POSIX and os.geteuid() != 0:
                    try:
                        prefix, _ = self._privilege_prefix()
                    except VpnError:
                        prefix = []
                wg = self._run([*prefix, tools["wg"] or "wg", "show",
                                state.get("interface", "")], timeout=5)
                result["wireguard"] = {
                    "ok": wg["ok"],
                    "output": (wg["stdout"] or wg["stderr"]).strip(),
                }
            if not running and state:
                result["stale"] = {
                    "config": state.get("config", ""),
                    "last_interface": state.get("interface", ""),
                }
        self._record("vpn.status", {"running": result["running"],
                                    "interface": result.get("interface", "")})
        return result

    # ---- OpenVPN -------------------------------------------------------
    def _detect_kind(self, config: Path) -> str:
        try:
            text = config.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return "openvpn"
        if re.search(r"^\s*\[Interface\]\s*$", text, re.MULTILINE):
            return "wireguard"
        return "openvpn"

    def up(self, config: str | Path, *, auth_file: str | Path | None = None,
           kind: str = "auto", timeout: float = 25.0) -> dict[str, Any]:
        config = Path(config).expanduser()
        if not config.is_file():
            raise VpnError(f"VPN config not found: {config}")
        kind = (kind or "auto").lower()
        if kind == "auto":
            kind = self._detect_kind(config)
        if kind not in {"openvpn", "wireguard"}:
            raise VpnError("kind must be auto, openvpn or wireguard")
        if auth_file is not None:
            auth_file = Path(auth_file).expanduser()
            if not auth_file.is_file():
                raise VpnError(f"authentication file not found: {auth_file}")
        timeout = max(1.0, min(120.0, float(timeout)))
        with self._lock:
            current = self._read_state()
            existing_pid = int(current.get("pid") or 0)
            existing_iface = current.get("interface", "")
            wg_up = (current.get("kind") == "wireguard" and existing_iface and
                     existing_iface in {item["interface"]
                                        for item in self.interfaces()})
            if current and (_pid_alive(existing_pid) or wg_up):
                if kind == "openvpn" and current.get("kind") == "openvpn":
                    return {"ok": True, "already_running": True,
                            **self.status()}
                if current.get("kind") == "wireguard":
                    return {"ok": True, "already_running": True,
                            **self.status()}
                raise VpnError(
                    f"{current.get('kind', 'tunnel')} is already running; stop "
                    f"it before starting {kind}")
            if kind == "openvpn":
                return self._up_openvpn(config, auth_file, timeout)
            return self._up_wireguard(config, timeout)

    def _up_openvpn(self, config: Path, auth_file: Path | None,
                    timeout: float) -> dict[str, Any]:
        tools = self.tools()
        if not POSIX:
            raise VpnError("OpenVPN tunnel management requires Linux/Kali")
        if not tools["openvpn"]:
            raise VpnError("openvpn is not installed (install the openvpn package)")
        if not tools["tun"]:
            raise VpnError("/dev/net/tun is unavailable; enable TUN/TAP in the kernel")
        prefix, privilege = self._privilege_prefix()
        self.root.mkdir(parents=True, exist_ok=True)
        logfile = self.root / "openvpn.log"
        pidfile = self.root / "openvpn.pid"
        _unlink(pidfile)
        # OpenVPN appends; remember the previous size so only this run's lines
        # are inspected for readiness/fatal errors.
        offset = logfile.stat().st_size if logfile.exists() else 0
        argv = [*prefix, tools["openvpn"], "--config", str(config.resolve())]
        if auth_file is not None:
            argv.extend(["--auth-user-pass", str(auth_file.resolve())])
        argv.extend(["--writepid", str(pidfile), "--log-append", str(logfile),
                     "--daemon", "zeus-vpn"])
        started = self._run(argv, timeout=20, cwd=config.parent)
        if not started["ok"]:
            detail = (started["stderr"] or started["stdout"]).strip()
            self._record("vpn.up", {"kind": "openvpn", "config": str(config),
                                    "ok": False, "error": detail})
            raise VpnError(f"openvpn failed to start: {detail or 'unknown error'}")

        deadline = time.monotonic() + timeout
        pid = 0
        interface = ""
        error = ""
        while time.monotonic() < deadline:
            if pidfile.exists():
                try:
                    pid = int(pidfile.read_text(encoding="utf-8").strip())
                except (OSError, ValueError):
                    pid = 0
            try:
                raw = logfile.read_bytes()
            except OSError:
                raw = b""
            text = raw[offset:].decode("utf-8", "replace")
            match = _OVPN_IFACE_RE.search(text)
            if match:
                interface = match.group(1)
            if "Initialization Sequence Completed" in text:
                break
            if "AUTH_FAILED" in text:
                error = "authentication failed (check username/password)"
                break
            if re.search(r"Exiting due to fatal error|Options error", text):
                error = "openvpn reported a fatal error"
                break
            if pid and not _pid_alive(pid) and "Initialization Sequence Completed" not in text:
                # Give the log a tiny moment to flush before declaring failure.
                time.sleep(0.2)
                try:
                    text = logfile.read_bytes()[offset:].decode("utf-8", "replace")
                except OSError:
                    text = ""
                if "Initialization Sequence Completed" not in text:
                    error = "openvpn exited before establishing the tunnel"
                    break
            time.sleep(0.1)
        else:
            error = f"timed out after {timeout:.1f}s waiting for the tunnel"

        if error:
            if pid and _pid_alive(pid):
                self._signal(pid)
            lines = _tail(logfile)
            self._record("vpn.up", {"kind": "openvpn", "config": str(config),
                                    "ok": False, "error": error,
                                    "log_tail": lines[-8:]})
            raise VpnError(f"{error}: " + " | ".join(lines[-5:]))

        state = {
            "kind": "openvpn", "config": str(config.resolve()),
            "interface": interface, "pid": pid, "log": str(logfile),
            "started_at": _now(), "privilege": privilege,
            "auth_file": str(auth_file.resolve()) if auth_file else "",
        }
        self._write_state(state)
        status = self.status()
        self._record("vpn.up", {"kind": "openvpn", "config": str(config),
                                "interface": interface, "pid": pid, "ok": True})
        return {"ok": True, "already_running": False, **status}

    def _up_wireguard(self, config: Path, timeout: float) -> dict[str, Any]:
        tools = self.tools()
        if not POSIX:
            raise VpnError("WireGuard tunnel management requires Linux/Kali")
        if not tools["wg_quick"]:
            raise VpnError("wg-quick is not installed (install wireguard-tools)")
        if not tools["tun"]:
            raise VpnError("/dev/net/tun is unavailable; enable TUN/TAP in the kernel")
        prefix, privilege = self._privilege_prefix()
        interface = config.stem.split(".")[0]
        result = self._run([*prefix, tools["wg_quick"], "up",
                            str(config.resolve())], timeout=timeout)
        if not result["ok"]:
            detail = (result["stderr"] or result["stdout"]).strip()
            self._record("vpn.up", {"kind": "wireguard", "config": str(config),
                                    "ok": False, "error": detail})
            raise VpnError(f"wg-quick up failed: {detail or 'unknown error'}")
        state = {
            "kind": "wireguard", "config": str(config.resolve()),
            "interface": interface, "pid": 0, "log": "",
            "started_at": _now(), "privilege": privilege,
        }
        self._write_state(state)
        status = self.status()
        status["running"] = True
        self._record("vpn.up", {"kind": "wireguard", "config": str(config),
                                "interface": interface, "ok": True})
        return {"ok": True, "already_running": False, **status}

    @staticmethod
    def _signal(pid: int) -> None:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return

    # ---- down ----------------------------------------------------------
    def down(self, *, config: str | Path | None = None,
             interface: str = "") -> dict[str, Any]:
        with self._lock:
            state = self._read_state()
            if not state and config is None and not interface:
                return {"ok": True, "running": False, "stopped": False,
                        "message": "no tunnel is recorded as running"}
            kind = state.get("kind", "openvpn")
            config_text = str(config) if config is not None else state.get("config", "")
            iface = interface or state.get("interface", "")
            if kind == "wireguard" or (config is not None and not state and
                                       self._detect_kind(Path(config).expanduser()) == "wireguard"):
                iface = iface or (Path(config_text).stem if config_text else "")
                return self._down_wireguard(config_text, iface)
            return self._down_openvpn(state)

    def _down_openvpn(self, state: dict[str, Any]) -> dict[str, Any]:
        tools = self.tools()
        pid = int(state.get("pid") or 0)
        if not pid:
            self._clear_state()
            return {"ok": True, "running": False, "stopped": False}
        alive = _pid_alive(pid)
        if alive:
            self._signal(pid)
            for _ in range(50):
                if not _pid_alive(pid):
                    break
                time.sleep(0.1)
            if _pid_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pid = pid
        interface = state.get("interface", "")
        gone = not interface or interface not in {
            item["interface"] for item in self.interfaces()}
        _unlink(self.root / "openvpn.pid")
        self._clear_state()
        status = self.status()
        self._record("vpn.down", {"kind": "openvpn", "pid": pid,
                                  "interface": interface, "stopped": alive})
        return {"ok": True, "stopped": alive, "interface_gone": gone,
                "running": False, **status}

    def _down_wireguard(self, config_text: str, interface: str) -> dict[str, Any]:
        tools = self.tools()
        if not tools["wg_quick"]:
            raise VpnError("wg-quick is not installed")
        prefix, _ = self._privilege_prefix()
        if config_text and Path(config_text).expanduser().is_file():
            argv = [*prefix, tools["wg_quick"], "down",
                    str(Path(config_text).expanduser().resolve())]
        elif interface:
            argv = [*prefix, tools["wg_quick"], "down", interface]
        else:
            raise VpnError("cannot determine which WireGuard interface to stop")
        result = self._run(argv, timeout=20)
        self._clear_state()
        status = self.status()
        self._record("vpn.down", {"kind": "wireguard", "interface": interface,
                                  "stopped": result["ok"]})
        if not result["ok"]:
            detail = (result["stderr"] or result["stdout"]).strip()
            return {"ok": False, "error": detail, "running": False, **status}
        return {"ok": True, "stopped": True, "running": False, **status}
