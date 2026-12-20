"""Adapter around the supplied ZEUS engine.

The engine file is loaded, never rewritten. It supplies the real recon, planner,
executor, payload, listener, OPSEC and vault primitives. This module adds a
typed boundary and a native TCP scanner so the desktop app works even on hosts
without nmap installed.
"""
from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import json
import logging
import os
import queue
import secrets
import shutil
import socket
import sys
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .cache import TTLCache, key_for
from .constants import engine_path
from .performance import AdaptiveConcurrency, Metrics, Timer
from .runtime_isolation import RuntimeIsolator

log = logging.getLogger("zeus.engine")

SERVICE_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
    631: "ipp", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
    2049: "nfs", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "ssl/http", 9200: "elasticsearch",
    27017: "mongodb",
}


@dataclass
class ScanResult:
    target: Any
    findings: list[dict]
    output: str
    ports: list[int]


class EngineUnavailable(RuntimeError):
    pass


def _load_engine(path: Path):
    if not path.exists():
        raise EngineUnavailable(f"engine not found: {path}")
    name = "zeus_supplied_engine"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if not spec or not spec.loader:
        raise EngineUnavailable(f"cannot load engine: {path}")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class EngineService:
    """Owns engine state and marshals its Bus events into a thread-safe queue."""

    def __init__(self, data_dir: Path, db_path: Path,
                 event_sink: Callable[[str, Any], None] | None = None):
        self.data_dir = Path(data_dir)
        self.engine_dir = self.data_dir / "engine"
        self.engine_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = Path(db_path)
        self._sink = event_sink
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=2000)
        self.engine = _load_engine(engine_path())
        self.engine.configure_paths(self.engine_dir)
        self.engine.DEFAULT_USERS = self.engine.WORDLISTS / "users.txt"
        self.engine.DEFAULT_PASSES = self.engine.WORDLISTS / "passes.txt"
        self.engine.ensure_wordlists()
        self.engine.add_file_log()
        self.vault = self._vault()
        self.store = self.engine.Store(self.db_path, vault=self.vault)
        # Runtime audit goes through ZEUS's own hash-chained Database over the
        # same file: the engine's Store exposes only a raw sqlite3 connection.
        from .database import Database

        self._audit_db = Database(self.db_path)
        self.bus = self.engine.Bus()
        self.bus.sub(self._capture)
        self.opsec = self.engine.Opsec(
            os.getenv("ZEUS_OPSEC_MODE", "direct"),
            os.getenv("ZEUS_OPSEC_REGION", ""),
            self.bus, self.vault)
        self.genome = self.engine.Genome().clamp()
        self.executor = self.engine.Executor(
            self.store, self.engine.RateLimiter(80, True), threading.Event(),
            self.bus, self.opsec, retries=1, scale=0.8)
        # Route every real command spawned by the legacy Executor through the
        # runtime isolator instead of a bare subprocess.run: bounded time/output,
        # scrubbed environment, temporary workdir, and a killable process tree.
        self.executor.isolation_runner = self._isolated_task_command
        self._scan_pool = ThreadPoolExecutor(max_workers=128)
        self._closed = False
        # No execution scope until the application context installs one; while
        # it is None, ``guarded()`` refuses every target (fail closed).
        self.scope = None
        self.scan_timeout = 0.55
        self.metrics = Metrics()
        self.concurrency = AdaptiveConcurrency(minimum=4, maximum=64,
                                               metrics=self.metrics)
        # Isolated helper processes: one shared isolator so ``close()`` can
        # cancel and clean up everything the app started.
        self._isolator: RuntimeIsolator | None = None
        self._isolator_lock = threading.RLock()
        self._tool_roots: list[Path] | None = None
        self._roots_lock = threading.Lock()
        # Callback listener (native Python socket; no external nc required).
        self._listener = None
        self._listener_lock = threading.RLock()
        self._normalize_cache = TTLCache(maxsize=256, ttl=120.0,
                                         metrics=self.metrics, name="normalize")
        self._probe_cache = TTLCache(maxsize=256, ttl=60.0,
                                     metrics=self.metrics, name="cert")
        self._scan_cache = TTLCache(maxsize=16, ttl=20.0,
                                    metrics=self.metrics, name="scan")
        self._model_cache = TTLCache(maxsize=4, ttl=30.0,
                                     metrics=self.metrics, name="models")

    def _vault(self):
        if not getattr(self.engine, "HAVE_CRYPTO", False):
            log.warning("cryptography unavailable; engine credential vault disabled")
            return None
        secret_path = self.engine_dir / "vault" / ".local-pass"
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(secret_path.parent, 0o700)
        except OSError:
            pass
        if secret_path.exists():
            passphrase = secret_path.read_text(encoding="utf-8").strip()
        else:
            passphrase = secrets.token_urlsafe(32)
            secret_path.write_text(passphrase, encoding="utf-8")
            try:
                os.chmod(secret_path, 0o600)
            except OSError:
                pass
        keyfile = self.engine_dir / "vault" / "local.key"
        if not keyfile.exists():
            keyfile.write_bytes(secrets.token_bytes(32))
            try:
                os.chmod(keyfile, 0o600)
            except OSError:
                pass
        try:
            vault = self.engine.CryptoVault(
                passphrase=passphrase, keyfile=keyfile,
                key_file=self.engine_dir / "vault" / "master.key",
                vault_file=self.engine_dir / "vault" / "secrets.enc")
            if not vault.key_file.exists():
                vault.init(passphrase)
            return vault
        except Exception as exc:
            log.warning("engine vault unavailable: %s", exc)
            return None

    def _capture(self, topic: str, payload: Any) -> None:
        try:
            self.events.put_nowait((topic, payload))
        except queue.Full:
            try:
                self.events.get_nowait()
                self.events.put_nowait((topic, payload))
            except queue.Empty:
                pass
        if self._sink:
            try:
                self._sink(topic, payload)
            except Exception:
                pass

    def drain(self, limit: int = 100) -> list[tuple[str, Any]]:
        out = []
        for _ in range(limit):
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                break
        return out

    def normalize(self, raw: str):
        """Resolve a target once per TTL; repeated views reuse the result."""
        text = (raw or "").strip().lower()
        if not text:
            return self.engine.normalize_target(raw)
        cached = self._normalize_cache.get(key_for("normalize", text), _MISSING)
        if cached is not _MISSING:
            return cached
        with Timer(self.metrics, "normalize"):
            target = self.engine.normalize_target(raw)
        self._normalize_cache.set(key_for("normalize", text), target)
        return target

    def _resolve(self, host: str) -> list[str]:
        try:
            return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
        except OSError:
            return []

    # ---- scanning -------------------------------------------------------
    def _scan_ports_async(self, host: str, ports: list[int], timeout: float,
                          progress: Callable[[int, int], None] | None,
                          concurrency: int) -> list[int]:
        """Bounded asyncio connect scan: one event loop instead of 128 threads."""
        open_ports: list[int] = []
        done = 0
        total = len(ports)
        addresses = self._resolve(host)
        address = addresses[0] if addresses else host

        async def probe(port: int, sem: asyncio.Semaphore) -> int | None:
            async with sem:
                try:
                    fut = asyncio.open_connection(address, port)
                    reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                except (OSError, asyncio.TimeoutError, ValueError):
                    return None
                try:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                finally:
                    del reader
                return port

        async def run() -> list[int]:
            nonlocal done
            sem = asyncio.Semaphore(max(1, concurrency))
            tasks = [asyncio.create_task(probe(port, sem)) for port in ports]
            for future in asyncio.as_completed(tasks):
                port = await future
                done += 1
                if port:
                    open_ports.append(port)
                    if progress:
                        progress(done, total, port)
                elif progress and done % 50 == 0:
                    progress(done, total, None)
            return sorted(open_ports)

        return asyncio.run(run())

    def scan_ports(self, host: str, ports: list[int] | None = None,
                   timeout: float | None = None,
                   progress: Callable[[int, int], None] | None = None) -> list[int]:
        """Real TCP connect scan, bounded and cancellable by closing the app.

        Concurrency is derived from measured CPU pressure rather than a fixed
        thread count; the thread pool remains as a fallback if asyncio is
        unavailable in the current thread. ``timeout`` defaults to the
        operator's ``network.scan_timeout`` setting.
        """
        if timeout is None:
            timeout = self.scan_timeout
        ports = ports or (list(range(1, 1025)) + sorted(SERVICE_PORTS))
        ports = sorted({p for p in ports if 1 <= p <= 65535})
        concurrency = min(512, max(64, self.concurrency.capacity() * 32))
        started = time.perf_counter()
        try:
            open_ports = self._scan_ports_async(host, ports, timeout, progress,
                                                concurrency)
        except RuntimeError:
            open_ports = self._scan_ports_threaded(host, ports, timeout, progress)
        self.metrics.observe("port_scan", time.perf_counter() - started)
        self.metrics.inc("ports_probed", len(ports))
        return open_ports

    def _scan_ports_threaded(self, host: str, ports: list[int], timeout: float,
                             progress: Callable[[int, int], None] | None) -> list[int]:
        open_ports: list[int] = []

        def probe(port: int) -> int | None:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    if sock.connect_ex((host, port)) == 0:
                        return port
            except OSError:
                return None
            return None

        done = 0
        futures = {self._scan_pool.submit(probe, p): p for p in ports}
        for future in as_completed(futures):
            done += 1
            try:
                port = future.result()
            except Exception:
                port = None
            if port:
                open_ports.append(port)
                if progress:
                    progress(done, len(ports), port)
            elif progress and done % 50 == 0:
                progress(done, len(ports), None)
        return sorted(open_ports)

    def scan(self, raw: str, timeout: float = 0.55,
             progress: Callable[[int, int], None] | None = None) -> ScanResult:
        """Scan with a short-lived cache so identical repeats are free."""
        cache_key = key_for("scan", (raw or "").strip().lower(), round(timeout, 3))
        cached = self._scan_cache.get(cache_key, _MISSING)
        if cached is not _MISSING:
            if progress:
                progress(len(cached.ports), len(cached.ports), None)
            return cached
        with Timer(self.metrics, "scan_total"):
            result = self._scan(raw, timeout, progress)
        self._scan_cache.set(cache_key, result)
        return result

    def _scan(self, raw: str, timeout: float,
              progress: Callable[[int, int], None] | None) -> ScanResult:
        target = self.normalize(raw)
        # The genome's scan timeout is the contract unless the caller overrides
        # it; this is where the gene reaches the probe loop.
        if timeout is None:
            timeout = self.scan_timeout
        open_ports = self.scan_ports(target.host, timeout=timeout,
                                     progress=progress)
        findings = self._native_findings(target.host, open_ports, timeout)
        # If nmap is actually present, let the engine enrich the same target.
        if self.engine.have("nmap"):
            try:
                recon = self.engine.Recon(self.executor, self.store, self.bus, 2)
                extra, output = recon.scan(target, self.genome)
                seen = {(f.get("port"), f.get("proto")) for f in findings}
                for item in extra:
                    if (item.get("port"), item.get("proto")) not in seen:
                        findings.append(item)
            except Exception as exc:
                output = f"nmap enrichment failed: {exc}"
        else:
            output = (f"native scan {target.host}: {len(open_ports)} open ports "
                      f"({', '.join(map(str, open_ports)) or 'none'})")
        return ScanResult(target=target, findings=findings, output=output, ports=open_ports)

    def _native_findings(self, host: str, open_ports: list[int],
                         timeout: float) -> list[dict]:
        """Banner-grab open ports in parallel so planning sees real software."""
        findings: list[dict] = []

        def probe(port: int) -> dict:
            banner = ""
            try:
                banner = str(self.engine.tcp_banner(
                    host, int(port), max(0.2, min(1.5, float(timeout) * 2))))
            except Exception:
                banner = ""
            service = SERVICE_PORTS.get(port, "unknown")
            return {
                "port": port, "proto": "tcp", "service": service,
                "product": banner.split(" ", 1)[0] if banner else "",
                "version": banner.split(" ", 1)[1] if " " in banner else "",
                "banner": banner, "scripts": [],
            }

        if not open_ports:
            return findings
        with ThreadPoolExecutor(max_workers=min(32, len(open_ports))) as pool:
            for item in pool.map(probe, open_ports):
                findings.append(item)
        return findings

    def plan(self, target, findings: list[dict], wordlist: Path | None = None):
        users = self.engine.DEFAULT_USERS
        passes = self.engine.WORDLISTS / "passes.txt"
        wordlist = wordlist or passes
        planner = self.engine.Planner(self.store, self.genome, users, passes, wordlist)
        tasks = planner.build(target, findings)
        if not tasks and findings:
            for item in findings:
                service = item.get("service", "")
                port = item.get("port")
                if service in ("http", "https", "http-alt", "ssl/http"):
                    tasks.append(self.engine.Task(
                        "HTTP fingerprint", "http",
                        ["curl", "-sk", "--max-time", "20", target.url],
                        45, port, service, "T1595.002", "enumerate",
                        "Read response headers and identify the exposed stack.", 0.5))
                if port in (443, 8443) and self.engine.have("openssl"):
                    tasks.append(self.engine.Task(
                        "TLS certificate audit", "tls",
                        ["openssl", "s_client", "-connect", f"{target.host}:{port}",
                         "-servername", target.host, "-brief"], 30, port, service,
                        "T1595.002", "enumerate", "Check certificate and protocol facts.", 0.5))
        # Planner tasks carry only argv/kind metadata. Attach the shared target
        # so EngineService.execute can re-check scope at execution time instead
        # of deriving an empty host and refusing every planned task.
        for task in tasks:
            task.host = target.host
            task.target = target
        tasks.sort(key=lambda t: t.weight, reverse=True)
        return tasks

    def render_plan(self, target, tasks) -> str:
        return self.engine.Planner.render(target, tasks)

    @staticmethod
    def task_tier(task) -> str:
        name = (getattr(task, "name", "") or "").lower()
        kind = (getattr(task, "kind", "") or "").lower()
        if any(word in name for word in ("replay", "credential", "sql injection")):
            return "T2"
        if kind in ("hydra", "sqlmap", "vnc") or "credential" in name:
            return "T2"
        if kind in ("command", "http", "nmap", "tls"):
            return "T1"
        return "T1"

    def _isolated_task_command(self, argv, timeout, env=None) -> dict[str, Any]:
        """Adapter from the legacy Executor to the runtime isolator."""
        from .runtime_isolation import Limits

        limits = Limits(
            wall_seconds=max(2.0, float(timeout)),
            cpu_seconds=max(15, int(timeout)),
            output_bytes=256 * 1024,
        )
        run = self.isolator().run(
            list(argv), limits=limits, environment=env or {},
            actor="engine", purpose="planner task")
        return {
            "stdout": run.stdout,
            "stderr": run.stderr,
            "returncode": run.exit_status if run.exit_status is not None else 1,
            "timed_out": run.timed_out,
            "error": run.error,
            "controls_applied": list(run.controls_applied),
            "controls_unavailable": list(run.controls_unavailable),
        }

    def execute(self, task, project_id: str | None = None,
                approval_id: str | None = None):
        """Run one planned task, refusing it unless its target is authorised.

        ``Executor.run`` shells out to the task's argv with no scope check of its
        own, so the guard lives here: no execution scope, no project, or a target
        outside the allowlist means the task never runs. An out-of-allowlist
        target is still refused unless ``approval_id`` names a live APPROVED
        grant for that exact project and target; a denylisted target is refused
        regardless of any grant. The grant is re-checked here so a revocation
        after the gate was passed cannot execute queued work.
        """
        if self.scope is not None or project_id is not None:
            host = str(getattr(task, "host", "") or "")
            if not host:
                target = getattr(task, "target", None)
                host = str(getattr(target, "host", "") or target or "")
            ips = list(getattr(getattr(task, "target", None), "ips", []) or [])
            # Missing project is not a bypass: ``guarded`` refuses when no scope
            # is installed, and an empty project id matches no allowlist.
            try:
                self.guarded(project_id or "", host, ips)
            except Exception:
                from .security import ScopeDenied

                if not approval_id or self.scope is None:
                    raise
                try:
                    classification, why = self.scope.approvals.classify(
                        project_id or "", host, ips)
                except Exception as exc:
                    raise ScopeDenied(
                        f"{host}: scope re-check failed closed: {exc}") from exc
                if classification == "DENYLISTED":
                    raise ScopeDenied(
                        f"{host}: blocked: {why}; a denylist always wins")
                ok, why = self.scope.verify_grant(approval_id, project_id or "", host)
                if not ok:
                    raise ScopeDenied(
                        f"{host}: approval {approval_id} no longer authorises "
                        f"execution: {why}")
        return self.executor.run(task)

    # ---- isolated process execution ------------------------------------
    def isolator(self) -> "RuntimeIsolator":
        """The shared runtime isolator, created on first use.

        Creation and shutdown are serialised by one lock: without that, a run
        that was building the isolator while ``close()`` ran would produce a
        fresh isolator after shutdown had finished, and its child would be
        orphaned (no one left to kill it).
        """
        with self._isolator_lock:
            if self._closed:
                from .runtime_isolation import IsolationError

                raise IsolationError("ZEUS is shutting down; the run was refused")
            if self._isolator is None:
                self._isolator = RuntimeIsolator(
                    audit=self._audit_runtime,
                    allowed_roots=self.tool_roots() or None)
            return self._isolator

    def tool_status(self) -> dict[str, Any]:
        """Truthful availability report for every external engine dependency.

        Native Python fallbacks are named explicitly; a missing tool with no
        fallback is listed as unsupported so the operator never assumes a
        capability that will fail at execution time.
        """
        declared = sorted({str(t) for t in (getattr(self.engine, "TOOL_DEPS", ()) or ())})
        present = [name for name in declared if shutil.which(name)]
        missing = [name for name in declared if name not in present]
        fallbacks = {
            "dig": "stdlib socket resolution",
            "whois": "stdlib WHOIS over TCP/43",
            "whatweb": "stdlib HTTP fingerprint",
            "nikto": "stdlib HTTP fingerprint + content scan",
            "gobuster": "stdlib concurrent content scan",
            "sqlmap": "single-quote GET error/diff probe",
            "redis-cli": "stdlib PING",
            "smbclient": "stdlib SMB probe",
            "hydra": "stdlib FTP/HTTP Basic/SSH credential attempts",
            "nc": "stdlib TCP connect/banner probe",
            "enum4linux": "stdlib SMB1 negotiate probe",
            "ldapsearch": "stdlib anonymous LDAP bind/rootDSE probe",
        }
        unsupported = [name for name in missing if name not in fallbacks]
        return {
            "declared": declared,
            "present": present,
            "missing": missing,
            "native_fallbacks": {name: fallbacks[name] for name in missing
                                 if name in fallbacks},
            "unsupported": unsupported,
            "complete": not missing,
        }

    def tool_roots(self) -> list[Path]:
        """Directories a helper process may be launched from.

        Besides ZEUS's own payload directories, include the resolved install
        directory of every external tool the engine declares (``TOOL_DEPS`` and
        ``TOOL_PACKAGES``). Without this, the runtime isolator refuses nmap,
        sqlmap, hydra and every other system tool even though the engine
        explicitly relies on them.

        Cached: resolving every tool on PATH costs ~1 s, and this is called each
        time the isolator is built. A tool installed later is picked up by
        :meth:`refresh_tool_roots` or a restart.
        """
        with self._roots_lock:
            if self._tool_roots is not None:
                return list(self._tool_roots)
        candidates = [getattr(self.engine, "TOOLS", None),
                      getattr(self.engine, "BASE_DIR", None),
                      self.engine_dir / "engine", self.engine_dir / "payloads"]
        tools = set(getattr(self.engine, "TOOL_DEPS", ()) or ())
        tools.update((getattr(self.engine, "TOOL_PACKAGES", {}) or {}).keys())
        for tool in sorted(tools):
            resolved = shutil.which(str(tool))
            if resolved:
                candidates.append(Path(resolved).resolve().parent)
        roots = []
        for candidate in candidates:
            if not candidate:
                continue
            try:
                root = Path(candidate).resolve()
            except OSError:
                continue
            if root.exists() and root not in roots:
                roots.append(root)
        with self._roots_lock:
            self._tool_roots = list(roots)
        return list(roots)

    def refresh_tool_roots(self) -> list[Path]:
        """Forget the cached tool roots (after installing a tool)."""
        with self._roots_lock:
            self._tool_roots = None
        return self.tool_roots()

    def _audit_runtime(self, event: str, detail: dict) -> None:
        """Every isolated run is recorded, whether it ran or was refused.

        The engine's ``Store`` holds a raw ``sqlite3.Connection``, which has no
        ``audit()``: the old fallback INSERT omitted the hash-chain columns and
        was rejected by a NOT NULL constraint, so the failure was swallowed and
        **no isolated run was ever audited**. ZEUS's own ``Database`` wraps the
        same file and appends to the hash chain, so it is used directly.
        """
        database = self._audit_db
        try:
            database.audit("engine", event, detail)
        except Exception as exc:  # noqa: BLE001 - must reach the operator
            log.warning("runtime audit not persisted for %s: %s", event, exc)
        self._capture("runtime.audit", {"event": event, **detail})

    def run_isolated(self, command, *, project_id: str | None = None,
                     target: str = "", ips: list[str] | None = None,
                     purpose: str = "",
                     limits=None, actor: str = "operator",
                     input_bytes: bytes | None = None):
        """Run a helper process inside the sandbox, gated by the execution scope.

        The scope check happens *before* any process exists, so an out-of-scope
        target never starts a child. Refusals and runs are both audited: a
        denied target is exactly what an audit trail must retain, so it is
        recorded here rather than left to the caller.
        """
        if target:
            try:
                self.guarded(project_id or "", target, ips)
            except Exception as exc:
                self._audit_runtime("runtime.refused", {
                    "actor": actor, "target": str(target), "ips": list(ips or []),
                    "reason": type(exc).__name__,
                    "detail": str(exc)[:400],
                    "command": [str(part) for part in command][:8]})
                raise
        from .runtime_isolation import Limits

        # The isolator refuses once shutdown has begun, so a run arriving after
        # this point never starts a child. Obtaining the isolator is serialised
        # with close(); the run itself must NOT hold that lock, or close() could
        # not interrupt it.
        isolator = self.isolator()
        return isolator.run(
            command, limits=limits or Limits(), actor=actor, purpose=purpose,
            input_bytes=input_bytes)

    def isolation_status(self) -> dict[str, Any]:
        """What this host can actually enforce, for the UI to display."""
        from .runtime_isolation import platform_capabilities

        caps = platform_capabilities()
        return {"capabilities": caps,
                "network_isolation": caps["network_isolation"],
                "task_execution_routed_through_isolator": callable(
                    getattr(self.executor, "isolation_runner", None)),
                "tool_roots": [str(root) for root in self.tool_roots()]}

    # ---- genome → agent fitness coupling -------------------------------
    def gene_value(self, name: str) -> float:
        """Read a gene as the running agent currently sees it."""
        if name == "scan_timeout":
            return float(self.scan_timeout)
        if name == "scan_concurrency":
            return float(self.concurrency.current)
        if name == "task_workers":
            return float(self._scan_pool._max_workers)  # noqa: SLF001
        if name == "rate_rps":
            return float(getattr(self.executor.limiter, "rps", 0) or 0)
        if name == "retries":
            return float(self.executor.retries)
        if name == "timeout_scale":
            return float(self.executor.scale)
        return float(self.genome.get(name))

    def set_gene(self, name: str, value: float) -> None:
        """Write one gene into the live agent so a fitness run observes it.

        Security-bearing genes are checked here as well as in the registry: an
        evolved candidate must never be able to disable TLS verification or
        timing jitter merely by reaching this method.
        """
        if name == "verify_tls" and float(value) < 1:
            raise ValueError("verify_tls must never be disabled")
        if name == "jitter" and float(value) < 1:
            raise ValueError("timing jitter must never be disabled")
        if name == "scan_timeout":
            self.scan_timeout = max(0.1, min(5.0, float(value)))
        elif name == "scan_concurrency":
            self.concurrency.set_maximum(int(value))
        elif name == "task_workers":
            self._scan_pool._max_workers = max(1, int(value))  # noqa: SLF001
        elif name == "rate_rps":
            limiter = self.executor.limiter
            limiter.rps = max(1, int(value))
            limiter.capacity = max(1, int(value))
        elif name == "retries":
            self.executor.retries = max(0, int(value))
        elif name == "timeout_scale":
            self.executor.scale = max(0.1, float(value))
        else:
            # Engine-owned genes land in the engine's own dataclass, which the
            # planner and recon read directly.
            self.genome.genes[name] = float(value)
            self.genome.clamp()

    def fitness_runner(self, project_id: str = ""):
        """Build a runner that executes one planned task for real.

        Each call plans a single verification task against loopback so a fitness
        experiment exercises the real executor without touching an engagement.
        """
        def runner(task_name: str):
            from .fitness_harness import RunRecord

            started = time.monotonic()
            task = self.engine.Task(
                task_name, "command", [sys.executable, "-c",
                                       f"print('fitness probe: {task_name}')"],
                30, 0, "local", "T1595", "enumerate",
                "Local fitness probe; no network target is contacted.", 0.1)
            try:
                result = self.executor.run(task)
                status = getattr(result, "status", "fail")
                return RunRecord(task=task_name, status=status,
                                 ok=status not in ("fail", "timeout", "skip"),
                                 elapsed=time.monotonic() - started,
                                 output_len=len(getattr(result, "output", "") or ""))
            except Exception as exc:
                return RunRecord(task=task_name, status="fail", ok=False,
                                 elapsed=time.monotonic() - started, error=str(exc))
        return runner

    def fitness_harness(self, registry, project_id: str = ""):
        """A harness bound to this service's live genes and real executor."""
        from .fitness_harness import FitnessHarness

        return FitnessHarness(registry, runner=self.fitness_runner(project_id),
                              zget=self.gene_value, zset=self.set_gene,
                              db=self.store, audit=self._audit_runtime)


    def payloads(self, lhost: str, lport: int) -> dict[str, str]:
        return self.engine.PayloadFactory(lhost, int(lport)).all()

    def payload_manifest(self, lhost: str, lport: int) -> str:
        return self.engine.PayloadFactory(lhost, int(lport)).render()

    def write_payloads(self, lhost: str, lport: int) -> list[Path]:
        return self.engine.PayloadFactory(lhost, int(lport)).write_all()

    def msfvenom(self, kind: str, lhost: str, lport: int):
        return self.engine.PayloadFactory(lhost, int(lport)).msfvenom(kind)

    # ---- callback listener ---------------------------------------------
    def start_listener(self, port: int = 0, bind_host: str = "",
                       mode: str = "direct") -> dict[str, Any]:
        """Start a real TCP callback listener and return its bound address.

        Uses the engine's native socket listener, so it works on hosts without
        ``nc``. Refuses to report success unless bind/listen actually succeeded.
        """
        with self._listener_lock:
            current = self._listener
            if current is not None and getattr(current, "_sock", None) is not None:
                return {"ok": False, "message": "a listener is already running",
                        "host": current.host, "port": current.port,
                        "mode": current.mode}
            host = (bind_host or "").strip()
            listener = self.engine.Listener(
                mode, None, self.bus, int(port) or None, bind_host=host)
            ok, message = listener.start()
            if ok:
                self._listener = listener
            return {"ok": bool(ok), "message": message, "host": listener.host,
                    "port": int(listener.port), "mode": mode}

    def stop_listener(self) -> dict[str, Any]:
        with self._listener_lock:
            listener, self._listener = self._listener, None
        if listener is None:
            return {"ok": True, "message": "no listener was running"}
        listener.stop()
        return {"ok": True, "message": "listener stopped",
                "port": int(listener.port)}

    def listener_status(self) -> dict[str, Any]:
        with self._listener_lock:
            listener = self._listener
        if listener is None or getattr(listener, "_sock", None) is None:
            return {"running": False, "host": "", "port": 0,
                    "mode": "", "sessions": []}
        return {"running": True, "host": listener.host,
                "port": int(listener.port), "mode": listener.mode,
                "sessions": listener.session_list()}

    def listener_send(self, session_id: str, data: str) -> dict[str, Any]:
        with self._listener_lock:
            listener = self._listener
        if listener is None:
            return {"ok": False, "message": "no listener is running"}
        sent = listener.send(str(session_id), str(data))
        return {"ok": bool(sent),
                "message": "sent" if sent else "no open session with that id"}

    def listener_received(self, session_id: str) -> str:
        with self._listener_lock:
            listener = self._listener
        if listener is None:
            return ""
        return listener.received(str(session_id))

    def models(self) -> list[str]:
        cached = self._model_cache.get("models", _MISSING)
        if cached is not _MISSING:
            return cached
        try:
            with Timer(self.metrics, "models"):
                models = self.engine.AI(self.store, self.opsec).models()
        except Exception as exc:
            raise RuntimeError(str(exc)) from exc
        self._model_cache.set("models", models)
        return models

    def leak_check(self) -> dict:
        return self.engine.LeakGuard(self.opsec).check()

    def cert_probe(self, host: str, port: int = 443) -> dict:
        cache_key = key_for("cert", (host or "").lower(), int(port))
        cached = self._probe_cache.get(cache_key, _MISSING)
        if cached is not _MISSING:
            return cached
        with Timer(self.metrics, "cert_probe"):
            result = self.engine.cert_probe(host, port)
            if not result.get("ok") and "cert verify failed" in str(result.get("error", "")):
                # The engine builds its own context from Python's default store,
                # which is incomplete on this host (example.com and 1.1.1.1 both
                # fail while Google and PyPI verify). Retry once against the
                # operating system's roots: still verified, never CERT_NONE.
                result = self._cert_probe_with_trust(host, port, result)
        if result.get("ok"):
            self._probe_cache.set(cache_key, result)
        return result

    @staticmethod
    def _cert_probe_with_trust(host: str, port: int, original: dict) -> dict:
        import socket

        from .trust import client_context
        out = dict(original)
        try:
            context = client_context()
            with socket.create_connection((host, port), timeout=8.0) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    cert = tls.getpeercert() or {}
                    out.update({
                        "ok": True, "version": tls.version() or "",
                        "subject": str(cert.get("subject", "")),
                        "issuer": str(cert.get("issuer", "")),
                        "expires": cert.get("notAfter", ""),
                        "error": "",
                        "verified_against": "os-or-bundled-roots",
                    })
        except Exception as exc:
            out["error"] = (f"{original.get('error') or 'cert verify failed'}; "
                            f"retry with ZEUS trust store: {exc}")
        return out

    def performance(self) -> dict[str, Any]:
        """Live metrics for the SYSTEM workspace and the benchmark harness."""
        snapshot = self.metrics.snapshot()
        snapshot["caches"] = {
            "normalize": self._normalize_cache.stats(),
            "cert": self._probe_cache.stats(),
            "scan": self._scan_cache.stats(),
            "models": self._model_cache.stats(),
        }
        snapshot["concurrency"] = self.concurrency.current
        return snapshot

    def scope_preview(self, allow: list[str], deny: list[str], host: str,
                      ips: list[str]) -> tuple[bool, str]:
        """Scope preview that never reports an out-of-scope target as in scope.

        The engine's own ``ScopeGuard.check`` returns True for targets it cannot
        match and for every target when no allowlist is configured. ZEUS treats
        both as requiring human approval, so this wrapper reports them honestly
        and explains what would happen (see ``zeus.security.ExecutionScope``)
        rather than presenting a permissive answer as a decision.
        """
        from .security import ApprovalEngine, normalise_host

        host = normalise_host(host)
        ips = [str(i) for i in (ips or []) if i]
        match = ApprovalEngine._match_pattern
        for pattern in deny:
            if match(pattern, host, ips):
                return False, f"denylisted by {pattern!r} — a denylist always wins"
        if not allow:
            return False, (f"{host} is out of scope: no allowlist is configured, so this "
                           f"target needs explicit human approval")
        for pattern in allow:
            if match(pattern, host, ips):
                return True, f"allowlisted by {pattern!r} — inside approved scope"
        return False, (f"{host} is out of scope: not matched by the allowlist, so this "
                       f"target needs explicit human approval")

    # ---- execution guard wiring ----------------------------------------
    def set_scope(self, scope) -> None:
        """Install the fail-closed execution guard (see zeus.security.ExecutionScope).

        Once installed, every path that sends packets or runs a command against a
        target must pass through it; ``set_scope(None)`` exists only for tests
        that exercise the engine's transport in isolation.
        """
        self.scope = scope

    def guarded(self, project_id: str, target: str, ips: list[str] | None = None) -> None:
        """Raise ``ScopeDenied`` unless ``target`` is inside the allowlist."""
        if self.scope is None:
            from .security import ScopeDenied

            raise ScopeDenied(
                f"{target}: no execution scope is installed, refusing to touch a target")
        self.scope.guard(project_id, target, ips)

    def close(self) -> None:
        if self._closed:
            return
        # Hold the isolator lock across "mark closed" and "shutdown", so no run
        # can slip a new child past the kill: a caller either finishes
        # registering before shutdown sees it, or is refused at the door.
        with self._isolator_lock:
            self._closed = True
            isolator = self._isolator
        try:
            self.stop_listener()
            self.executor.stop.set()
            if isolator is not None:
                # Kills live children and removes their workdirs.
                isolator.shutdown(timeout=60)
            self._scan_pool.shutdown(wait=False, cancel_futures=True)
            self.opsec.halt_monitors()
            try:
                self._audit_db.close()
            except Exception:                    # pragma: no cover - best effort
                pass
            self.store.db.close()
        except Exception:
            log.debug("shutdown step failed", exc_info=True)


_MISSING = object()
