"""ZEUS v10 recording HTTP/HTTPS evidence proxy and persistent traffic store.

The recorder runs a loopback HTTP proxy (default ``127.0.0.1``, port configurable
or ephemeral), captures request/response metadata, headers and size-capped
bodies, redacts sensitive headers by default, and stores each exchange in the
SQLite ``traffic_exchanges`` table. Findings can be linked to exchanges through
``evidence_links`` so reports and the dual graph share the same evidence.

HTTPS interception uses a locally generated CA under the data directory. The CA
is **never** installed into the OS trust store automatically; callers enable
interception explicitly and may export the CA certificate for clients.
"""
from __future__ import annotations

import fnmatch
import hashlib
import http.client
import ipaddress
import json
import re
import select
import socket
import ssl
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

DEFAULT_REDACT = ("authorization", "cookie", "set-cookie")
_SENSITIVE_QUERY = re.compile(
    r"(token|secret|passw|pwd|api[_-]?key|apikey|auth|cookie|session|sig|signature|^key$)",
    re.I)


def _safe_stored_url(url: str) -> str:
    """Strip URL userinfo and redact sensitive query values before storage."""
    raw = str(url or "")
    if "://" not in raw:
        return raw
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return raw
    netloc = parsed.netloc
    changed = False
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
        changed = True
    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted = []
        for key, value in pairs:
            if _SENSITIVE_QUERY.search(key):
                redacted.append((key, "[REDACTED]"))
                changed = True
            else:
                redacted.append((key, value))
        if changed:
            query = urlencode(redacted)
    if not changed:
        return raw
    return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))
SNIPPET_LIMIT = 200

_ISO = "%Y-%m-%dT%H:%M:%S"
_HOP_BY_HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authenticate",
               "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _utcnow()).isoformat(timespec="milliseconds")


class TrafficScopeError(PermissionError):
    """Raised when an exchange targets a host outside the approved scope."""

    def __init__(self, target: str, reason: str = ""):
        self.target = target
        self.reason = reason or "out of scope"
        super().__init__(f"out of scope target {target}: {self.reason}")


def redact_headers(headers: dict[str, str] | Iterable[tuple[str, str]] | None,
                   patterns: Iterable[str] | None = None
                   ) -> tuple[dict[str, str], bool]:
    """Redact sensitive headers, returning ``(headers, was_redacted)``."""
    out: dict[str, str] = {}
    if headers is None:
        return out, False
    items = headers.items() if isinstance(headers, dict) else headers
    rules = [str(p).strip().lower() for p in (patterns or ()) if str(p).strip()]
    redacted = False
    for key, value in items:
        name = str(key or "")
        low = name.lower()
        hit = low in DEFAULT_REDACT
        if not hit:
            for pat in rules:
                if pat in low or fnmatch.fnmatch(low, pat):
                    hit = True
                    break
        if hit:
            redacted = True
            out[name] = "[REDACTED]"
        else:
            text = value if isinstance(value, str) else str(value)
            if name in out:
                out[name] = f"{out[name]}, {text}"
            else:
                out[name] = text
    return out, redacted


def _body_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, (dict, list, tuple)):
        # Structured bodies are JSON on the wire; a Python repr would be a lossy
        # and unparseable record of the exchange.
        try:
            return json.dumps(value, default=str, sort_keys=True).encode("utf-8", errors="replace")
        except (TypeError, ValueError):
            pass
    return str(value).encode("utf-8", errors="replace")


def _capture_body(value: Any, limit: int) -> tuple[str, int, bool]:
    raw = _body_bytes(value)
    total = len(raw)
    truncated = total > limit
    chunk = raw[:limit]
    try:
        text = chunk.decode("utf-8")
    except UnicodeDecodeError:
        text = chunk.decode("utf-8", errors="replace")
    return text, total, truncated


def _headers_dict(items: Any) -> dict[str, str]:
    if items is None:
        return {}
    if isinstance(items, dict):
        return {str(k): str(v) for k, v in items.items()}
    out: dict[str, str] = {}
    for key, value in items:
        if key in out:
            out[key] = f"{out[key]}, {value}"
        else:
            out[key] = str(value)
    return out


class CertificateAuthority:
    """Local CA and per-host leaf certificate generation under ``data_dir``."""

    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.root = self.data_dir / "traffic"
        self.root.mkdir(parents=True, exist_ok=True)
        self.ca_cert_path = self.root / "ca.pem"
        self.ca_key_path = self.root / "ca.key"
        self.cert_dir = self.root / "certs"
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._leaf_cache: dict[str, tuple[Path, Path]] = {}
        # The CA is generated lazily on first use so constructing the app
        # context stays fast; nothing is written until a CA is actually needed.

    # ---- CA lifecycle ----
    @staticmethod
    def _has_authority_key_id(path: Path) -> bool:
        """Whether a certificate carries an Authority Key Identifier.

        OpenSSL 3.4 and later refuse a chain whose certificates omit the AKI
        ("Missing Authority Key Identifier"), so a CA issued before this check
        produces leaves no modern client will accept. Material without it is
        therefore treated as absent and reissued, once.
        """
        from cryptography import x509
        try:
            cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
            cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
            return True
        except Exception:
            return False

    def _ensure_ca(self) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        with self._lock:
            if (self.ca_cert_path.exists() and self.ca_key_path.exists()
                    and self._has_authority_key_id(self.ca_cert_path)):
                return
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "ZEUS Traffic Recorder CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZEUS"),
            ])
            now = _utcnow()
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject).issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                               critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    key.public_key()), critical=False)
                .sign(key, hashes.SHA256())
            )
            self.ca_key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
            self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            try:
                self.ca_key_path.chmod(0o600)
            except OSError:
                pass
            # Leaves signed by a replaced CA cannot verify against the new one.
            self._leaf_cache.clear()
            for stale in self.cert_dir.glob("*"):
                try:
                    stale.unlink()
                except OSError:
                    pass

    @property
    def ca_path(self) -> Path:
        self._ensure_ca()
        return self.ca_cert_path

    def fingerprint(self) -> str:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        cert = x509.load_pem_x509_certificate(self.ca_path.read_bytes())
        return cert.fingerprint(hashes.SHA256()).hex()

    def export_ca(self, destination: str | Path) -> str:
        dest = Path(destination)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(self.ca_path.read_bytes())
        return str(dest)

    # ---- leaf certs ----
    def cert_for(self, host: str) -> tuple[Path, Path]:
        self._ensure_ca()
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        host = (host or "localhost").strip().strip("[]").lower()
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", host)[:80] or "localhost"
        with self._lock:
            cached = self._leaf_cache.get(host)
            if cached and cached[0].exists() and cached[1].exists():
                return cached
            cert_path = self.cert_dir / f"{safe}.pem"
            key_path = self.cert_dir / f"{safe}.key"
            if (cert_path.exists() and key_path.exists()
                    and self._has_authority_key_id(cert_path)):
                self._leaf_cache[host] = (cert_path, key_path)
                return cert_path, key_path
            ca_cert = x509.load_pem_x509_certificate(self.ca_path.read_bytes())
            ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), None)
            try:
                ip = ipaddress.ip_address(host)
                san = x509.IPAddress(ip)
            except ValueError:
                san = x509.DNSName(host)
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = _utcnow()
            subject = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, host),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZEUS Traffic Recorder"),
            ])
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject).issuer_name(ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=825))
                .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                               critical=False)
                # Modern OpenSSL rejects a leaf without an AKI pointing at its
                # issuer, and clients need the SKI to build that chain.
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_cert.public_key()), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                               critical=False)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=True, data_encipherment=False,
                    key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False), critical=True)
                .sign(ca_key, hashes.SHA256())
            )
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            try:
                key_path.chmod(0o600)
            except OSError:
                pass
            self._leaf_cache[host] = (cert_path, key_path)
            return cert_path, key_path

    def server_ssl_context(self, host: str) -> ssl.SSLContext:
        cert_path, key_path = self.cert_for(host)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_path), str(key_path))
        return context


class TrafficStore:
    """SQLite persistence and query surface for captured exchanges + evidence links."""

    def __init__(self, db, project_id: str = "", *, body_limit: int = 65536,
                 redact_patterns: Iterable[str] | None = None,
                 auto_graph: bool = True):
        self.db = db
        self.project_id = project_id
        self.body_limit = int(body_limit)
        self.redact_patterns = list(redact_patterns or ())
        self.auto_graph = bool(auto_graph)

    # ---- serialisation helpers ----
    @staticmethod
    def _row(row: dict | None) -> dict | None:
        if not row:
            return None
        out = dict(row)
        for key in ("request_headers", "response_headers"):
            try:
                out[key] = json.loads(out.get(key) or "{}")
            except (TypeError, ValueError):
                out[key] = {}
        for key in ("request_truncated", "response_truncated", "redacted"):
            out[key] = bool(out.get(key))
        return out

    # ---- write ----
    def record(self, method: str, url: str, *, status: int = 0,
               request_headers: Any = None, response_headers: Any = None,
               request_body: Any = b"", response_body: Any = b"",
               project_id: str | None = None, campaign_id: str = "",
               intent_id: str = "", source: str = "proxy",
               started: str = "", finished: str = "", duration_ms: float = 0.0,
               error: str = "", body_limit: int | None = None,
               redact_patterns: Iterable[str] | None = None,
               auto_graph: bool | None = None, audit: bool = True,
               exchange_id: str = "") -> dict:
        pid = self.project_id if project_id is None else project_id
        limit = self.body_limit if body_limit is None else int(body_limit)
        patterns = self.redact_patterns if redact_patterns is None else list(redact_patterns)
        req_headers, red1 = redact_headers(request_headers, patterns)
        res_headers, red2 = redact_headers(response_headers, patterns)
        req_text, req_bytes, req_trunc = _capture_body(request_body, limit)
        res_text, res_bytes, res_trunc = _capture_body(response_body, limit)
        raw_req = _body_bytes(request_body)
        raw_res = _body_bytes(response_body)
        if not started:
            started_dt = _utcnow()
            started = _iso(started_dt)
        if not finished:
            finished = _iso()
        safe_url = _safe_stored_url(url)
        parsed = urlsplit(safe_url if "://" in safe_url else f"http://{safe_url}")
        scheme = (parsed.scheme or "http").lower()
        host = (parsed.hostname or "").lower()
        try:
            port = int(parsed.port or (443 if scheme == "https" else 80))
        except ValueError:
            port = 443 if scheme == "https" else 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        exchange_id = exchange_id or f"tx-{uuid.uuid4().hex[:16]}"
        method = str(method or "GET").upper()
        table = {
            "id": exchange_id, "project_id": pid, "campaign_id": campaign_id or "",
            "intent_id": intent_id or "", "method": method, "url": safe_url,
            "scheme": scheme, "host": host, "port": port, "path": path,
            "status": int(status or 0),
            "request_headers": json.dumps(req_headers, sort_keys=True),
            "response_headers": json.dumps(res_headers, sort_keys=True),
            "request_body": req_text, "response_body": res_text,
            "request_bytes": req_bytes, "response_bytes": res_bytes,
            "request_truncated": int(req_trunc), "response_truncated": int(res_trunc),
            "body_limit": limit, "redacted": int(red1 or red2),
            "source": source, "started": started, "finished": finished,
            "duration_ms": float(duration_ms or 0.0),
            "request_sha256": hashlib.sha256(raw_req).hexdigest(),
            "response_sha256": hashlib.sha256(raw_res).hexdigest(),
            "error": error or "",
        }
        cols = ",".join(table.keys())
        marks = ",".join("?" for _ in table)
        with self.db.transaction() as conn:
            conn.execute(f"INSERT OR REPLACE INTO traffic_exchanges({cols}) VALUES({marks})",
                         tuple(table.values()))
        # The row returned here is the one just written; no read-back needed
        # (a read-back would re-fetch bodies and headers only to discard them).
        row = self._row(table)
        if audit:
            self.db.audit("traffic", "traffic.captured", {
                "id": exchange_id, "method": method, "url": safe_url, "status": int(status or 0),
                "project_id": pid, "campaign_id": campaign_id or "",
                "intent_id": intent_id or "", "source": source,
                "redacted": bool(red1 or red2), "error": error or "",
            })
        if self.auto_graph if auto_graph is None else auto_graph:
            try:
                from .dual_graph import auto_hook_traffic
                auto_hook_traffic(self.db, pid, table, campaign_id=campaign_id,
                                  intent_id=intent_id)
            except Exception:
                pass
        return row

    def capture(self, *args: Any, **kwargs: Any) -> dict:
        return self.record(*args, **kwargs)

    # ---- read ----
    def get(self, exchange_id: str) -> dict | None:
        return self._row(self.db.query_one(
            "SELECT * FROM traffic_exchanges WHERE id=?", (exchange_id,)))

    def list(self, *, project_id: str | None = None, campaign_id: str | None = None,
             host: str | None = None, method: str | None = None,
             status: int | None = None, search: str | None = None,
             limit: int = 200, offset: int = 0) -> list[dict]:
        pid = self.project_id if project_id is None else project_id
        sql = "SELECT * FROM traffic_exchanges WHERE 1=1"
        params: list[Any] = []
        if pid:
            sql += " AND project_id=?"
            params.append(pid)
        if campaign_id:
            sql += " AND campaign_id=?"
            params.append(campaign_id)
        if host:
            sql += " AND host=?"
            params.append(host.lower())
        if method:
            sql += " AND method=?"
            params.append(method.upper())
        if status is not None:
            sql += " AND status=?"
            params.append(int(status))
        if search:
            like = f"%{search}%"
            sql += (" AND (url LIKE ? OR path LIKE ? OR request_body LIKE ? OR "
                    "response_body LIKE ? OR host LIKE ?)")
            params.extend([like] * 5)
        sql += " ORDER BY started DESC, rowid DESC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 5000)), max(0, int(offset))])
        return [self._row(r) for r in self.db.query(sql, params)]

    def search(self, query: str, **kwargs: Any) -> list[dict]:
        return self.list(search=query, **kwargs)

    def count(self, project_id: str | None = None) -> int:
        pid = self.project_id if project_id is None else project_id
        if pid:
            row = self.db.query_one(
                "SELECT COUNT(*) AS n FROM traffic_exchanges WHERE project_id=?", (pid,))
        else:
            row = self.db.query_one("SELECT COUNT(*) AS n FROM traffic_exchanges")
        return int(row["n"]) if row else 0

    def metadata_summary(self, exchange_id: str) -> dict | None:
        row = self.db.query_one(
            "SELECT id,project_id,campaign_id,intent_id,method,url,scheme,host,port,path,"
            "status,request_bytes,response_bytes,request_truncated,response_truncated,"
            "redacted,source,started,finished,duration_ms,request_sha256,response_sha256,"
            "error FROM traffic_exchanges WHERE id=?", (exchange_id,))
        return dict(row) if row else None

    def delete(self, exchange_id: str) -> bool:
        with self.db.transaction() as conn:
            if self.project_id:
                cur = conn.execute("DELETE FROM traffic_exchanges WHERE id=? AND project_id=?",
                                   (exchange_id, self.project_id))
            else:
                cur = conn.execute("DELETE FROM traffic_exchanges WHERE id=?", (exchange_id,))
            if cur.rowcount:
                conn.execute("DELETE FROM evidence_links WHERE exchange_id=?", (exchange_id,))
        return bool(cur.rowcount)

    # ---- evidence links ----
    def link_evidence(self, finding_id: str, exchange_id: str, *,
                      excerpt: str = "", relation: str = "observed_in",
                      project_id: str | None = None) -> dict:
        finding = self.db.query_one("SELECT * FROM findings WHERE id=?", (finding_id,))
        exchange = self.db.query_one("SELECT * FROM traffic_exchanges WHERE id=?",
                                     (exchange_id,))
        if not finding:
            raise KeyError(f"finding not found: {finding_id}")
        if not exchange:
            raise KeyError(f"exchange not found: {exchange_id}")
        f_pid = str(finding.get("project_id") or "")
        e_pid = str(exchange.get("project_id") or "")
        if f_pid and e_pid and f_pid != e_pid:
            raise ValueError("finding and exchange belong to different projects")
        pid = project_id or self.project_id or f_pid or e_pid
        if self.project_id and pid != self.project_id:
            raise ValueError("evidence link crosses project boundary")
        if (f_pid and pid and f_pid != pid) or (e_pid and pid and e_pid != pid):
            raise ValueError("evidence link crosses project boundary")
        if excerpt is None:
            excerpt = ""
        if not excerpt:
            body = str(exchange.get("response_body") or "")
            excerpt = body[:SNIPPET_LIMIT]
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO evidence_links(project_id,finding_id,exchange_id,excerpt,"
                "relation,created) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(finding_id,exchange_id) DO UPDATE SET "
                "excerpt=excluded.excerpt, relation=excluded.relation",
                (pid, finding_id, exchange_id, excerpt, relation or "observed_in",
                 _iso()))
            row = conn.execute(
                "SELECT * FROM evidence_links WHERE finding_id=? AND exchange_id=?",
                (finding_id, exchange_id)).fetchone()
        self.db.audit("operator", "evidence.linked", {
            "finding_id": finding_id, "exchange_id": exchange_id,
            "relation": relation or "observed_in",
        })
        try:
            from .dual_graph import hook_evidence_link
            hook_evidence_link(self.db, pid, finding_id, exchange_id)
        except Exception:
            pass
        return dict(row) if row else {}

    def attach(self, finding_id: str, exchange_id: str, excerpt: str = "",
               relation: str = "observed_in") -> dict:
        return self.link_evidence(finding_id, exchange_id, excerpt=excerpt,
                                  relation=relation)

    def reattach(self, finding_id: str, exchange_id: str, excerpt: str = "",
                 relation: str = "observed_in") -> dict:
        """Re-attach (update) the excerpt/relation of an existing evidence link."""
        return self.link_evidence(finding_id, exchange_id, excerpt=excerpt,
                                  relation=relation)

    def unlink_evidence(self, finding_id: str, exchange_id: str) -> bool:
        with self.db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM evidence_links WHERE finding_id=? AND exchange_id=?",
                (finding_id, exchange_id))
        return bool(cur.rowcount)

    def evidence_for_finding(self, finding_id: str, limit: int = 200) -> list[dict]:
        sql = ("SELECT l.id AS link_id, l.project_id, l.finding_id, l.exchange_id, "
               "l.excerpt, l.relation, l.created AS linked, t.* "
               "FROM evidence_links l JOIN traffic_exchanges t ON t.id=l.exchange_id "
               "WHERE l.finding_id=?")
        params: list[Any] = [finding_id]
        if self.project_id:
            sql += " AND l.project_id=?"
            params.append(self.project_id)
        sql += " ORDER BY l.created LIMIT ?"
        params.append(int(limit))
        rows = self.db.query(sql, params)
        return [self._row(r) for r in rows]

    def findings_for_exchange(self, exchange_id: str) -> list[dict]:
        sql = ("SELECT l.finding_id, l.excerpt, l.relation, l.created AS linked, "
               "f.title, f.severity, f.asset, f.project_id AS finding_project_id "
               "FROM evidence_links l JOIN findings f ON f.id=l.finding_id "
               "WHERE l.exchange_id=?")
        params: list[Any] = [exchange_id]
        if self.project_id:
            sql += " AND l.project_id=?"
            params.append(self.project_id)
        return self.db.query(sql + " ORDER BY l.created", params)

    # ---- export ----
    def export(self, *, project_id: str | None = None, campaign_id: str | None = None,
               fmt: str = "json", destination: str | Path | None = None) -> Any:
        fmt = (fmt or "json").lower()
        exchanges = self.list(project_id=project_id, campaign_id=campaign_id, limit=5000)
        if fmt in ("json", "dict"):
            data = {
                "version": 1, "exported": _iso(), "project_id": project_id or self.project_id,
                "campaign_id": campaign_id or "", "count": len(exchanges),
                "exchanges": exchanges,
            }
            text = json.dumps(data, indent=2, default=str)
            result: Any = data
        elif fmt in ("har", "har1.2"):
            har = self.to_har(exchanges)
            text = json.dumps(har, indent=2, default=str)
            result = har
        elif fmt in ("ndjson", "jsonl"):
            text = "\n".join(json.dumps(e, default=str) for e in exchanges)
            result = text
        else:
            raise ValueError(f"unsupported traffic export format {fmt!r}")
        if destination is not None:
            dest = Path(destination)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
            return str(dest)
        return result

    def to_har(self, exchanges: Iterable[dict] | None = None) -> dict:
        exchanges = list(exchanges if exchanges is not None else self.list(limit=5000))
        entries = []
        for ex in exchanges:
            req_headers = [{"name": k, "value": v}
                           for k, v in (ex.get("request_headers") or {}).items()]
            res_headers = [{"name": k, "value": v}
                           for k, v in (ex.get("response_headers") or {}).items()]
            entries.append({
                "startedDateTime": ex.get("started", ""),
                "time": float(ex.get("duration_ms") or 0.0),
                "request": {
                    "method": ex.get("method", "GET"), "url": ex.get("url", ""),
                    "httpVersion": "HTTP/1.1", "headers": req_headers,
                    "queryString": [], "cookies": [],
                    "headersSize": -1, "bodySize": int(ex.get("request_bytes") or 0),
                    "postData": {"mimeType": (ex.get("request_headers") or {}).get(
                        "Content-Type", "application/octet-stream"),
                        "text": ex.get("request_body", "")},
                },
                "response": {
                    "status": int(ex.get("status") or 0), "statusText": "",
                    "httpVersion": "HTTP/1.1", "headers": res_headers,
                    "cookies": [],
                    "content": {
                        "size": int(ex.get("response_bytes") or 0),
                        "mimeType": (ex.get("response_headers") or {}).get(
                            "Content-Type", "text/plain"),
                        "text": ex.get("response_body", ""),
                        "encoding": "base64" if ex.get("response_truncated") else None,
                    },
                    "redirectURL": (ex.get("response_headers") or {}).get("Location", ""),
                    "headersSize": -1, "bodySize": int(ex.get("response_bytes") or 0),
                },
                "cache": {}, "timings": {"send": 0, "wait": float(
                    ex.get("duration_ms") or 0.0), "receive": 0},
                "_zeus": {
                    "id": ex.get("id"), "host": ex.get("host"),
                    "redacted": bool(ex.get("redacted")),
                    "request_truncated": bool(ex.get("request_truncated")),
                    "response_truncated": bool(ex.get("response_truncated")),
                },
            })
        return {"log": {"version": "1.2", "creator": {"name": "ZEUS", "version": "10"},
                        "entries": entries}}

    def export_har(self, destination: str | Path | None = None, **kwargs: Any) -> Any:
        return self.export(fmt="har", destination=destination, **kwargs)


# Backwards/alternate friendly name.
EvidenceStore = TrafficStore


class _ThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


class TrafficRecorder:
    """Loopback recording HTTP/HTTPS proxy with explicit scope enforcement."""

    def __init__(self, db, project_id: str = "", *, data_dir: str | Path | None = None,
                 host: str = "127.0.0.1", port: int = 0, scope: Any = None,
                 approvals: Any = None, body_limit: int = 65536,
                 redact_patterns: Iterable[str] | None = None,
                 intercept_https: bool = False, upstream_timeout: float = 10.0,
                 auto_graph: bool = True, auditor: str = "traffic-proxy"):
        self.db = db
        self.project_id = project_id
        self.host = host or "127.0.0.1"
        self._requested_port = int(port or 0)
        self.port = 0
        self.scope = scope
        self.approvals = approvals
        self.body_limit = int(body_limit)
        self.redact_patterns = list(redact_patterns or ())
        self.intercept_https = bool(intercept_https)
        self.upstream_timeout = float(upstream_timeout)
        self.auditor = auditor
        self.auto_graph = bool(auto_graph)
        if data_dir is None:
            data_dir = getattr(db, "path", Path.cwd()).parent
        self.data_dir = Path(data_dir)
        self.ca = CertificateAuthority(self.data_dir)
        self.store = TrafficStore(db, project_id, body_limit=self.body_limit,
                                  redact_patterns=self.redact_patterns,
                                  auto_graph=auto_graph)
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._captured = 0
        self._errors = 0

    # ---- lifecycle ----
    @property
    def running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    proxy_url = url

    def start(self) -> "TrafficRecorder":
        with self._lock:
            if self.running:
                return self
            handler = type("_BoundProxyHandler", (_ProxyHandler,), {"recorder": self})
            server = _ThreadingHTTPServer((self.host, self._requested_port), handler)
            self.port = int(server.server_address[1])
            self._server = server
            self._thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.1},
                name="zeus-traffic-proxy", daemon=True)
            self._thread.start()
        try:
            self.db.audit(self.auditor, "traffic.proxy.started", {
                "host": self.host, "port": self.port, "project_id": self.project_id,
                "intercept_https": self.intercept_https,
            })
        except Exception:
            pass
        return self

    def stop(self) -> None:
        with self._lock:
            server, thread = self._server, self._thread
            self._server = None
            self._thread = None
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
        try:
            self.db.audit(self.auditor, "traffic.proxy.stopped", {
                "host": self.host, "port": self.port, "project_id": self.project_id,
            })
        except Exception:
            pass

    close = stop

    def __enter__(self) -> "TrafficRecorder":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def enable_https(self) -> bool:
        self.intercept_https = True
        return True

    def disable_https(self) -> bool:
        self.intercept_https = False
        return True

    def export_ca(self, destination: str | Path) -> str:
        return self.ca.export_ca(destination)

    def status(self) -> dict:
        st = self.store
        return {
            "running": self.running, "host": self.host, "port": self.port,
            "url": self.url if self.running else "",
            "proxy_url": self.url if self.running else "",
            "project_id": self.project_id, "intercept_https": self.intercept_https,
            "ca_path": str(self.ca.ca_path), "ca_fingerprint": self.ca.fingerprint(),
            "captured": self._captured, "errors": self._errors,
            "stored": st.count(self.project_id) if self.project_id else st.count(),
            "body_limit": self.body_limit, "redact_patterns": list(self.redact_patterns),
        }

    # ---- scope ----
    def check_scope(self, target: str) -> None:
        if not self.project_id:
            return
        host = target
        if "://" in target:
            try:
                host = urlsplit(target).hostname or ""
            except ValueError:
                host = ""
        elif target.startswith("[") and "]" in target:
            host = target[1:target.find("]")]
        elif target.count(":") == 1 and target.rsplit(":", 1)[1].isdigit():
            host = target.rsplit(":", 1)[0]
        host = (host or "").strip("[]")
        if not host:
            raise TrafficScopeError(target, "missing target host")
        if self.scope is None and self.approvals is None:
            # Fail closed: never allow traffic just because no scope policy was wired.
            raise TrafficScopeError(host, "scope policy is not configured for this recorder")
        if self.scope is not None:
            try:
                self.scope.guard(self.project_id, host)
                return
            except Exception as denied:
                # Denylisted or out-of-allowlist: allow an explicit approval grant.
                try:
                    ev = self.scope.authorise(
                        self.project_id, host, "traffic.record", "LOW",
                        requester=self.auditor, category="traffic",
                        reason="recording proxy capture")
                except Exception:
                    ev = None
                if ev is not None and getattr(ev, "decision", "") == "PERMIT":
                    return
                reason = getattr(ev, "reason", "") or str(denied)
                raise TrafficScopeError(host, reason) from denied
        if self.approvals is not None:
            try:
                within = self.approvals.within_allowlist(self.project_id, host, None, self.db)
            except Exception as exc:
                raise TrafficScopeError(host, f"scope check failed: {exc}") from exc
            if not within:
                raise TrafficScopeError(
                    host, "not covered by this project's allowlist; out-of-scope work "
                          "needs explicit scope or approval")

    # ---- capture helper for worker actions ----
    def capture_exchange(self, method: str, url: str, **kwargs: Any) -> dict:
        # Evidence capture is a consequential action: never record a host the
        # project has not authorised.
        self.check_scope(url)
        kwargs.setdefault("project_id", self.project_id)
        return self.store.record(method, url, **kwargs)


class _ProxyHandler(BaseHTTPRequestHandler):
    """Forward proxy handler; one class shared by all recorder instances via subclass."""

    protocol_version = "HTTP/1.1"
    recorder: TrafficRecorder
    server_version = "ZEUS-TrafficProxy/10"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003 - quiet logs
        return

    # ---- HTTP forward proxy ----
    def _read_body(self) -> bytes:
        length = 0
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        return self.rfile.read(min(length, 16 * 1024 * 1024))

    def _handle_http(self) -> None:
        rec = self.recorder
        started_dt = _utcnow()
        perf_start = time.perf_counter_ns()
        target = self.path
        if not target.lower().startswith("http://") and not target.lower().startswith("https://"):
            host_header = self.headers.get("Host") or ""
            if not host_header:
                self._send_error_text(400, "bad_request", "missing Host header")
                return
            target = f"http://{host_header}{self.path if self.path.startswith('/') else '/' + self.path}"
        parsed = urlsplit(target)
        host = parsed.hostname or ""
        scheme = (parsed.scheme or "http").lower()
        try:
            rec.check_scope(host)
        except TrafficScopeError as exc:
            rec._errors += 1
            body = json.dumps({"error": "out_of_scope", "target": exc.target,
                               "message": str(exc)}).encode("utf-8")
            self._respond_raw(403, {"Content-Type": "application/json"}, body)
            rec.store.record(
                self.command, target, status=403,
                request_headers=dict(self.headers.items()), request_body=self._read_body(),
                response_headers={"Content-Type": "application/json"}, response_body=body,
                started=_iso(started_dt), finished=_iso(),
                duration_ms=(time.perf_counter_ns() - perf_start) / 1e6,
                error=f"out of scope: {exc}", project_id=rec.project_id,
                body_limit=rec.body_limit, redact_patterns=rec.redact_patterns,
                auto_graph=rec.auto_graph)
            return
        req_body = self._read_body()
        req_headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in ("proxy-connection",)}
        status = 0
        res_headers: dict[str, str] = {}
        res_body = b""
        error = ""
        try:
            port = int(parsed.port or (443 if scheme == "https" else 80))
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            forward_headers = {k: v for k, v in req_headers.items()
                               if k.lower() not in _HOP_BY_HOP and k.lower() != "host"}
            forward_headers["Host"] = parsed.netloc
            if scheme == "https":
                context = ssl._create_unverified_context()
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host, port, timeout=rec.upstream_timeout, context=context)
            else:
                conn = http.client.HTTPConnection(host, port,
                                                  timeout=rec.upstream_timeout)
            conn.request(self.command, path, body=req_body or None,
                         headers=forward_headers)
            upstream = conn.getresponse()
            status = int(upstream.status)
            res_headers = {k: v for k, v in upstream.getheaders()}
            res_body = upstream.read()
            conn.close()
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            rec._errors += 1
            status = status or 502
            res_headers = {"Content-Type": "application/json"}
            res_body = json.dumps({"error": "upstream_error", "message": error}).encode()
        finished_dt = _utcnow()
        duration_ms = (time.perf_counter_ns() - perf_start) / 1e6
        rec.store.record(
            self.command, target, status=status, request_headers=req_headers,
            response_headers=res_headers, request_body=req_body,
            response_body=res_body, started=_iso(started_dt), finished=_iso(finished_dt),
            duration_ms=duration_ms, error=error, project_id=rec.project_id,
            body_limit=rec.body_limit, redact_patterns=rec.redact_patterns,
            auto_graph=rec.auto_graph)
        rec._captured += 1
        out_headers = {k: v for k, v in res_headers.items()
                       if k.lower() not in ("transfer-encoding", "connection",
                                            "content-length")}
        self._respond_raw(status, out_headers, res_body)

    do_GET = _handle_http
    do_POST = _handle_http
    do_PUT = _handle_http
    do_PATCH = _handle_http
    do_DELETE = _handle_http
    do_HEAD = _handle_http
    do_OPTIONS = _handle_http

    # ---- CONNECT: tunnel or MITM ----
    def do_CONNECT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        rec = self.recorder
        started_dt = _utcnow()
        perf_start = time.perf_counter_ns()
        target = self.path
        if target.startswith("[") and "]" in target:
            host = target[1:target.find("]")]
            rest = target[target.find("]") + 1:]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
        elif ":" in target:
            host, port_text = target.rsplit(":", 1)
            port = int(port_text) if port_text.isdigit() else 443
        else:
            host, port = target, 443
        try:
            rec.check_scope(host)
        except TrafficScopeError as exc:
            rec._errors += 1
            body = json.dumps({"error": "out_of_scope", "target": exc.target,
                               "message": str(exc)}).encode()
            self.send_response_only(403, "Forbidden")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            rec.store.record(
                "CONNECT", f"https://{host}:{port}/", status=403,
                request_headers=dict(self.headers.items()),
                response_headers={"Content-Type": "application/json"},
                response_body=body, started=_iso(started_dt), finished=_iso(),
                duration_ms=(time.perf_counter_ns() - perf_start) / 1e6,
                error=f"out of scope: {exc}", project_id=rec.project_id,
                body_limit=rec.body_limit, redact_patterns=rec.redact_patterns,
                auto_graph=rec.auto_graph)
            return
        if not rec.intercept_https:
            self._tunnel_connect(host, port, started_dt, perf_start)
        else:
            self._mitm_connect(host, port, started_dt, perf_start)

    def _tunnel_connect(self, host: str, port: int, started_dt: datetime, perf_start: int) -> None:
        rec = self.recorder
        try:
            upstream = socket.create_connection((host, port), timeout=rec.upstream_timeout)
        except Exception as exc:
            body = f"tunnel connect failed: {exc}".encode()
            self.send_response_only(502, "Bad Gateway")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            rec._errors += 1
            rec.store.record(
                "CONNECT", f"https://{host}:{port}/", status=502,
                request_headers=dict(self.headers.items()), response_body=body,
                started=_iso(started_dt), finished=_iso(),
                duration_ms=(time.perf_counter_ns() - perf_start) / 1e6,
                error=str(exc), project_id=rec.project_id, body_limit=rec.body_limit,
                redact_patterns=rec.redact_patterns, auto_graph=rec.auto_graph)
            return
        self.send_response_only(200, "Connection established")
        self.end_headers()
        client = self.connection
        try:
            client.setblocking(False)
            upstream.setblocking(False)
            idle_deadline = time.monotonic() + rec.upstream_timeout
            while True:
                remaining = idle_deadline - time.monotonic()
                if remaining <= 0:
                    break
                ready, _, _ = select.select([client, upstream], [], [], min(remaining, 0.5))
                if not ready:
                    continue
                if client in ready:
                    data = client.recv(65536)
                    if not data:
                        break
                    idle_deadline = time.monotonic() + rec.upstream_timeout
                    upstream.sendall(data)
                if upstream in ready:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    idle_deadline = time.monotonic() + rec.upstream_timeout
                    client.sendall(data)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass
        rec._captured += 1
        rec.store.record(
            "CONNECT", f"https://{host}:{port}/", status=200,
            request_headers=dict(self.headers.items()),
            started=_iso(started_dt), finished=_iso(),
            duration_ms=(time.perf_counter_ns() - perf_start) / 1e6,
            project_id=rec.project_id, body_limit=rec.body_limit,
            redact_patterns=rec.redact_patterns, auto_graph=rec.auto_graph)

    def _mitm_connect(self, host: str, port: int, started_dt: datetime,
                      perf_start: int) -> None:
        rec = self.recorder
        self.send_response_only(200, "Connection established")
        self.end_headers()
        try:
            context = rec.ca.server_ssl_context(host)
            tls_conn = context.wrap_socket(self.connection, server_side=True)
        except Exception as exc:
            rec._errors += 1
            rec.store.record(
                "CONNECT", f"https://{host}:{port}/", status=502,
                request_headers=dict(self.headers.items()),
                started=_iso(started_dt), finished=_iso(),
                duration_ms=(time.perf_counter_ns() - perf_start) / 1e6,
                error=f"tls handshake failed: {exc}", project_id=rec.project_id,
                body_limit=rec.body_limit, redact_patterns=rec.redact_patterns,
                auto_graph=rec.auto_graph)
            return
        try:
            reader = tls_conn.makefile("rb")
            line = reader.readline(65537)
            if not line:
                return
            try:
                method, path, _version = line.decode("latin-1").strip().split(" ", 2)
            except ValueError:
                return
            headers: dict[str, str] = {}
            while True:
                hline = reader.readline(65537)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                if b":" in hline:
                    k, v = hline.decode("latin-1").split(":", 1)
                    headers[k.strip()] = v.strip()
            try:
                length = int(headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            req_body = reader.read(min(length, 16 * 1024 * 1024)) if length > 0 else b""
            scheme = "https"
            netloc = host if port == 443 else f"{host}:{port}"
            authority = f"[{host}]" if ":" in host else host
            if port != 443:
                authority = f"{authority}:{port}"
            url = f"{scheme}://{authority}{path}"
            req_started = _utcnow()
            req_perf = time.perf_counter_ns()
            status = 0
            res_headers: dict[str, str] = {}
            res_body = b""
            error = ""
            try:
                context = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(host, port,
                                                   timeout=rec.upstream_timeout,
                                                   context=context)
                fwd_headers = {k: v for k, v in headers.items()
                               if k.lower() not in _HOP_BY_HOP and k.lower() != "host"}
                fwd_headers["Host"] = netloc
                conn.request(method, path, body=req_body or None, headers=fwd_headers)
                upstream = conn.getresponse()
                status = int(upstream.status)
                res_headers = {k: v for k, v in upstream.getheaders()}
                res_body = upstream.read()
                conn.close()
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
                rec._errors += 1
                status = status or 502
                res_headers = {"Content-Type": "application/json"}
                res_body = json.dumps({"error": "upstream_error", "message": error}).encode()
            rec.store.record(
                method, url, status=status, request_headers=headers,
                response_headers=res_headers, request_body=req_body,
                response_body=res_body, started=_iso(req_started), finished=_iso(),
                duration_ms=(time.perf_counter_ns() - req_perf) / 1e6, error=error,
                project_id=rec.project_id, body_limit=rec.body_limit,
                redact_patterns=rec.redact_patterns, auto_graph=rec.auto_graph)
            rec._captured += 1
            out_headers = {k: v for k, v in res_headers.items()
                           if k.lower() not in ("transfer-encoding", "connection",
                                                "content-length")}
            out_headers["Connection"] = "close"
            raw = (f"HTTP/1.1 {status} {http.client.responses.get(status, '')}\r\n").encode()
            for key, value in out_headers.items():
                raw += f"{key}: {value}\r\n".encode("latin-1", errors="replace")
            raw += f"Content-Length: {len(res_body)}\r\n\r\n".encode()
            tls_conn.sendall(raw + res_body)
        except Exception as exc:
            rec._errors += 1
        finally:
            try:
                tls_conn.close()
            except Exception:
                pass

    # ---- low-level response ----
    def _respond_raw(self, status: int, headers: dict[str, str], body: bytes) -> None:
        reason = http.client.responses.get(status, "")
        try:
            self.send_response_only(status, reason)
            for key, value in headers.items():
                self.send_header(key, str(value))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _send_error_text(self, status: int, code: str, message: str) -> None:
        body = json.dumps({"error": code, "message": message}).encode()
        self._respond_raw(status, {"Content-Type": "application/json"}, body)


# Alternate names for callers/tests that refer to the proxy by role.
TrafficProxy = TrafficRecorder


def export_har(store: TrafficStore, destination: str | Path | None = None, **kwargs: Any) -> Any:
    return store.export_har(destination=destination, **kwargs)


__all__ = [
    "DEFAULT_REDACT", "CertificateAuthority", "EvidenceStore", "TrafficProxy",
    "TrafficRecorder", "TrafficScopeError", "TrafficStore", "export_har",
    "redact_headers",
]
