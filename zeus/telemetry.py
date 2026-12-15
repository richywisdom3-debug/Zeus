"""Real system telemetry. Values are measured or reported as unavailable."""
from __future__ import annotations

import getpass
import os
import platform
import shutil
import socket
import time
from dataclasses import dataclass, field
from typing import Any

try:
    import psutil
    HAVE_PSUTIL = True
except Exception:  # pragma: no cover - depends on host
    psutil = None
    HAVE_PSUTIL = False


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


@dataclass
class SystemSample:
    hostname: str = ""
    user: str = ""
    platform: str = ""
    uptime: float | None = None
    cpu_percent: float | None = None
    cpu_per_core: list[float] = field(default_factory=list)
    cpu_count: int | None = None
    mem_used: int | None = None
    mem_total: int | None = None
    swap_used: int | None = None
    swap_total: int | None = None
    disk_used: int | None = None
    disk_total: int | None = None
    net_sent: float | None = None
    net_recv: float | None = None
    load: tuple[float, float, float] | None = None
    processes: int | None = None
    source: str = "unavailable"

    @property
    def mem_fraction(self) -> float | None:
        if self.mem_used is None or not self.mem_total:
            return None
        return self.mem_used / self.mem_total

    @property
    def swap_fraction(self) -> float | None:
        if self.swap_used is None or not self.swap_total:
            return None
        return self.swap_used / self.swap_total

    @property
    def disk_fraction(self) -> float | None:
        if self.disk_used is None or not self.disk_total:
            return None
        return self.disk_used / self.disk_total

    def as_dict(self) -> dict[str, Any]:
        data = self.__dict__.copy()
        data["mem_fraction"] = self.mem_fraction
        data["swap_fraction"] = self.swap_fraction
        data["disk_fraction"] = self.disk_fraction
        return data


class Telemetry:
    """Samples the host at a fixed cadence; never fabricates a number."""

    def __init__(self, disk_path: str | None = None):
        self.disk_path = disk_path or os.path.expanduser("~")
        self.source = "psutil" if HAVE_PSUTIL else ("/proc" if os.path.isdir("/proc") else "unavailable")
        self._last_net: tuple[float, int, int] | None = None
        self._last_sample: SystemSample | None = None
        self._boot = self._boot_time()
        if HAVE_PSUTIL:
            try:
                psutil.cpu_percent(interval=None)
            except Exception:
                pass

    @staticmethod
    def _boot_time() -> float | None:
        if HAVE_PSUTIL:
            try:
                return psutil.boot_time()
            except Exception:
                return None
        stat = _read("/proc/stat")
        for line in stat.splitlines():
            if line.startswith("btime"):
                try:
                    return float(line.split()[1])
                except (IndexError, ValueError):
                    return None
        return None

    def _net_rates(self, sent: int, recv: int) -> tuple[float, float]:
        now = time.monotonic()
        if self._last_net is None:
            self._last_net = (now, sent, recv)
            return 0.0, 0.0
        last_time, last_sent, last_recv = self._last_net
        delta = max(1e-6, now - last_time)
        self._last_net = (now, sent, recv)
        return (sent - last_sent) / delta, (recv - last_recv) / delta

    def sample(self) -> SystemSample:
        sample = SystemSample(
            hostname=socket.gethostname(),
            user=self._user(),
            platform=f"{platform.system()} {platform.release()}",
            source=self.source,
        )
        if self._boot:
            sample.uptime = max(0.0, time.time() - self._boot)

        if HAVE_PSUTIL:
            try:
                sample.cpu_percent = psutil.cpu_percent(interval=None)
                sample.cpu_per_core = psutil.cpu_percent(interval=None, percpu=True)
                sample.cpu_count = psutil.cpu_count(logical=True)
                mem = psutil.virtual_memory()
                sample.mem_used, sample.mem_total = mem.used, mem.total
                swap = psutil.swap_memory()
                sample.swap_used, sample.swap_total = swap.used, swap.total
                usage = psutil.disk_usage(self.disk_path)
                sample.disk_used, sample.disk_total = usage.used, usage.total
                net = psutil.net_io_counters()
                sample.net_sent, sample.net_recv = self._net_rates(net.bytes_sent,
                                                                   net.bytes_recv)
                try:
                    sample.load = tuple(os.getloadavg())  # type: ignore[assignment]
                except (AttributeError, OSError):
                    sample.load = None
                sample.processes = len(psutil.pids())
            except Exception:
                pass
        elif self.source == "/proc":
            sample.cpu_percent = self._proc_cpu()
            sample.cpu_count = os.cpu_count()
            meminfo = self._meminfo()
            sample.mem_total = meminfo.get("MemTotal")
            sample.mem_used = (meminfo.get("MemTotal", 0) - meminfo.get("MemAvailable", 0)
                               if meminfo.get("MemTotal") else None)
            sample.swap_total = meminfo.get("SwapTotal")
            sample.swap_used = (meminfo.get("SwapTotal", 0) - meminfo.get("SwapFree", 0)
                                if meminfo.get("SwapTotal") else None)
            usage = shutil.disk_usage(self.disk_path)
            sample.disk_used, sample.disk_total = usage.used, usage.total
            try:
                sample.load = tuple(os.getloadavg())  # type: ignore[assignment]
            except (AttributeError, OSError):
                sample.load = None
            net = self._proc_net()
            if net:
                sample.net_sent, sample.net_recv = self._net_rates(*net)

        self._last_sample = sample
        return sample

    @staticmethod
    def _user() -> str:
        try:
            return getpass.getuser()
        except Exception:
            return os.environ.get("USER", os.environ.get("USERNAME", "operator"))

    @staticmethod
    def _proc_cpu() -> float | None:
        stat = _read("/proc/stat").splitlines()
        if not stat:
            return None
        fields = stat[0].split()
        if len(fields) < 5:
            return None
        try:
            values = [float(v) for v in fields[1:]]
        except ValueError:
            return None
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values)
        return round(100.0 * (total - idle) / total, 1) if total else None

    @staticmethod
    def _meminfo() -> dict[str, int]:
        out: dict[str, int] = {}
        for line in _read("/proc/meminfo").splitlines():
            parts = line.split(":")
            if len(parts) != 2:
                continue
            try:
                out[parts[0].strip()] = int(parts[1].strip().split()[0]) * 1024
            except (ValueError, IndexError):
                continue
        return out

    @staticmethod
    def _proc_net() -> tuple[int, int] | None:
        sent = recv = 0
        for line in _read("/proc/net/dev").splitlines()[2:]:
            iface, _, data = line.partition(":")
            if iface.strip() == "lo":
                continue
            fields = data.split()
            if len(fields) < 9:
                continue
            try:
                recv += int(fields[0])
                sent += int(fields[8])
            except ValueError:
                continue
        return sent, recv

    def processes(self, limit: int = 50, sort_by: str = "cpu") -> list[dict]:
        if not HAVE_PSUTIL:
            return []
        rows = []
        for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent",
                                         "memory_percent", "status"]):
            try:
                info = proc.info
                rows.append({
                    "pid": info.get("pid"),
                    "name": info.get("name") or "?",
                    "user": info.get("username") or "?",
                    "cpu": float(info.get("cpu_percent") or 0.0),
                    "mem": float(info.get("memory_percent") or 0.0),
                    "status": info.get("status") or "?",
                })
            except Exception:
                continue
        key = "mem" if sort_by == "mem" else "cpu"
        rows.sort(key=lambda r: r[key], reverse=True)
        return rows[:limit]

    def interfaces(self) -> list[dict]:
        if not HAVE_PSUTIL:
            return []
        try:
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
        except Exception:
            return []
        out = []
        for name, entries in addrs.items():
            ipv4 = next((e.address for e in entries if e.family.name == "AF_INET"), "")
            mac = next((e.address for e in entries if e.family.name == "AF_PACKET"), "")
            stat = stats.get(name)
            out.append({
                "name": name, "ipv4": ipv4, "mac": mac,
                "up": bool(stat.isup) if stat else None,
                "speed": stat.speed if stat else None,
            })
        return sorted(out, key=lambda r: r["name"])


def human_bytes(value: float | None, suffix: str = "") -> str:
    if value is None:
        return "N/A"
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(value)
    index = 0
    while size >= 1024 and index < len(units) - 1:
        size /= 1024.0
        index += 1
    precision = 1 if size < 10 and index > 0 else 0
    return f"{size:.{precision}f} {units[index]}{suffix}"


def human_rate(value: float | None) -> str:
    if value is None:
        return "N/A"
    return human_bytes(value, "/s")


def human_uptime(seconds: float | None) -> str:
    if seconds is None:
        return "N/A"
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}d {hours}h {minutes:02d}m"
    if hours:
        return f"{hours}h {minutes:02d}m"
    return f"{minutes}m"
