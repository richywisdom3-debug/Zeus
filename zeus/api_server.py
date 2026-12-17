"""Authenticated loopback HTTP adapter for the in-process ApiServer boundary.

The desktop application talks to :class:`zeus.api_boundary.ApiServer` directly.
This module exposes the very same adjudicated capabilities over HTTP without
duplicating any permission, approval, rate-limit or audit logic: every network
request is converted into one ``ApiServer.call`` and the boundary decides.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import ssl
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .api_boundary import (ApiError, ApiServer, ApprovalRequired, CapabilityDenied,
                           InvalidArguments, RateLimited, UnknownCapability)

MAX_BODY = 65536


class TokenStore:
    """Only SHA-256 digests reach disk; bearer secrets are returned on issue."""

    def __init__(self, db):
        self.db = db

    def issue(self, role="operator", project_id=""):
        if role not in ("operator", "analyst"):
            raise ValueError("unsupported network role")
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.db.execute("INSERT INTO api_tokens(token_sha256,role,project_id,created) VALUES(?,?,?,?)",
                        (digest, role, project_id, now))
        return token

    def authenticate(self, token):
        if not isinstance(token, str) or not token:
            return None
        # Deliberately scan all small token rows: lookup success and digest
        # comparison both use constant-time comparison, not == for the secret.
        candidate = hashlib.sha256(token.encode("utf-8")).hexdigest()
        for row in self.db.query("SELECT * FROM api_tokens WHERE revoked=0"):
            if hmac.compare_digest(row["token_sha256"], candidate):
                self.db.execute("UPDATE api_tokens SET last_used=? WHERE token_sha256=?",
                                (datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                 row["token_sha256"]))
                return {"role": row["role"], "project_id": row["project_id"]}
        return None

    def has_tokens(self):
        return bool(self.db.query_one("SELECT 1 AS present FROM api_tokens WHERE revoked=0 LIMIT 1"))

    def bootstrap(self):
        return None if self.has_tokens() else self.issue("operator")


class _HTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    #: Set by NetworkApiServer when TLS is enabled; ``None`` means plaintext.
    ssl_context = None

    def get_request(self):
        """Accept, then wrap in TLS when the listener is encrypted.

        Wrapping here (rather than in the handler) keeps every request path -
        including the 401 for a bad bearer token - on the same transport, and a
        client that fails the handshake never reaches routing at all.
        """
        sock, address = super().get_request()
        context = self.ssl_context
        if context is None:
            return sock, address
        try:
            # Do not perform the handshake in ``get_request``: it runs on the
            # single accept loop, so one incomplete ClientHello would prevent
            # every other client from being accepted.  Defer the handshake to
            # the per-request worker and bound it with the handler's socket
            # timeout.
            sock.settimeout(10.0)
            return context.wrap_socket(sock, server_side=True,
                                       do_handshake_on_connect=False), address
        except (ssl.SSLError, OSError):
            # A failed handshake is a client that does not trust this
            # certificate, not a server fault: close and keep serving.
            try:
                sock.close()
            except OSError:
                pass
            raise


# Boundary exceptions are the only error taxonomy: transport maps, never invents.
_ERROR_STATUS = (
    (UnknownCapability, 404, "UNKNOWN_CAPABILITY"),
    (InvalidArguments, 400, "INVALID_ARGUMENTS"),
    (CapabilityDenied, 403, "PERMISSION_DENIED"),
    (ApprovalRequired, 403, "APPROVAL_REQUIRED"),
    (RateLimited, 429, "RATE_LIMITED"),
    (ApiError, 400, "API_ERROR"),
)


def error_for(error: BaseException) -> tuple[int, str]:
    for kind, status, code in _ERROR_STATUS:
        if isinstance(error, kind):
            return status, code
    return 500, "INTERNAL"


class NetworkApiServer:
    """Loopback-only by default; remote plaintext requires two explicit flags."""

    def __init__(self, boundary: ApiServer, tokens: TokenStore, *, host="127.0.0.1", port=0,
                 allow_remote=False, body_limit=MAX_BODY, max_workers=8, db=None,
                 tls_cert=None, tls_key=None):
        host = host or "127.0.0.1"
        address = ipaddress.ip_address(host)
        if not address.is_loopback and not allow_remote:
            raise ValueError("remote API requires allow_remote=True")
        self.host, self.port = host, int(port)
        self.body_limit = min(MAX_BODY, max(1024, int(body_limit)))
        self.boundary, self.tokens = boundary, tokens
        # The boundary holds no database handle, so the audit trail is written
        # through an explicit handle (the token store shares the same database).
        self.db = db if db is not None else getattr(tokens, "db", None)
        self._semaphore = threading.BoundedSemaphore(min(16, max(1, int(max_workers))))
        self._server = None
        self._thread = None
        # TLS is opt-in and requires both halves of a key pair; half a pair is a
        # configuration error, not something to paper over with plaintext.
        self.tls_cert, self.tls_key = tls_cert, tls_key
        if bool(tls_cert) != bool(tls_key):
            raise ValueError("tls_cert and tls_key must be provided together")
        self.ssl_context = None
        if tls_cert and tls_key:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(tls_cert), str(tls_key))
            self.ssl_context = context

    @property
    def running(self):
        thread = self._thread
        return thread is not None and thread.is_alive()

    @property
    def scheme(self):
        return "https" if self.ssl_context is not None else "http"

    @property
    def url(self):
        return f"{self.scheme}://{self.host}:{self.port}" if self.running else ""

    def status(self):
        return {"running": self.running, "host": self.host, "port": self.port,
                "url": self.url, "body_limit": self.body_limit, "scheme": self.scheme,
                "tls": self.ssl_context is not None,
                "boundary": type(self.boundary).__name__}

    def start(self):
        if self.running:
            return self
        owner = self

        class Handler(_Handler):
            api = owner

        self._server = _HTTPServer((self.host, self.port), Handler)
        self._server.ssl_context = self.ssl_context
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever,
                                       kwargs={"poll_interval": 0.1},
                                       name="zeus-network-api", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        server, thread = self._server, self._thread
        self._server, self._thread = None, None
        if server:
            server.shutdown()
            server.server_close()
        if thread and thread.is_alive():
            thread.join(timeout=3.0)
        return self

    def audit(self, route, capability, role, outcome):
        db = self.db
        if db is None:
            return
        try:
            db.audit("network-api", "network.http",
                     {"route": route, "capability": capability, "role": role,
                      "outcome": outcome})
        except Exception:
            return


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ZEUS-API/10"
    sys_version = ""
    api: NetworkApiServer

    def log_message(self, fmt, *args):  # noqa: A003 - quiet server logs
        return

    def setup(self):
        super().setup()
        self.connection.settimeout(10.0)

    # ---- transport helpers -------------------------------------------
    def _read_body(self):
        """Read the declared request body before any response is written.

        Responding while inbound bytes are still queued makes the close an RST
        on Windows, and the client loses the (correct) error response. Oversized
        bodies are drained up to the absolute cap, then refused.
        """
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            return None, -1
        if length <= 0:
            return b"", length
        if length > MAX_BODY:
            remaining = MAX_BODY
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            return None, length
        return self.rfile.read(length), length

    def _send(self, status, payload):
        raw = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status, code, message):
        self._send(status, {"ok": False, "error": {"code": code, "message": message}})

    def _identity(self):
        header = self.headers.get("Authorization", "") or ""
        if not header.startswith("Bearer "):
            self.api.audit(self.path, "-", "-", "unauthenticated")
            self._error(401, "UNAUTHENTICATED", "authentication required")
            return None
        identity = self.api.tokens.authenticate(header[7:].strip())
        if identity is None:
            # A rejected credential is a request too, and it is worth auditing.
            self.api.audit(self.path, "-", "-", "unauthenticated")
            self._error(401, "UNAUTHENTICATED", "authentication required")
            return None
        return identity

    # ---- routing ------------------------------------------------------
    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            self._send(200, {"ok": True, "service": "zeus-api", "version": "10",
                             "loopback": True})
            return
        if self.path in ("/api/v1/status", "/api/v1/system/status/sample"):
            identity = self._identity()
            if identity is None:
                return
            self._call(identity, "system.status", "sample", {})
            return
        self._error(404, "NOT_FOUND", "route not found")

    def do_POST(self):  # noqa: N802
        if not self.api._semaphore.acquire(blocking=False):
            self._read_body()
            self._error(429, "BUSY", "request capacity reached")
            return
        try:
            # Drain first: an unauthorised or oversized request still has bytes
            # in flight, and answering before reading them aborts the socket.
            raw, length = self._read_body()
            if self.path not in ("/api/v1/call", "/api/v1/rpc"):
                self._error(404, "NOT_FOUND", "route not found")
                return
            identity = self._identity()
            if identity is None:
                return
            if length < 0:
                self._error(400, "INVALID", "invalid Content-Length")
                return
            if raw is None or length > self.api.body_limit:
                self._error(413, "TOO_LARGE", "request body limit exceeded")
                return
            if not raw:
                self._error(400, "INVALID", "JSON object required")
                return
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._error(400, "INVALID", "invalid bounded JSON request")
                return
            if not isinstance(body, dict):
                self._error(400, "INVALID", "JSON object required")
                return
            capability = body.get("capability")
            method = body.get("method")
            params = body.get("params") or {}
            if not isinstance(capability, str) or not capability:
                self._error(400, "INVALID", "capability is required")
                return
            if not isinstance(method, str) or not method:
                self._error(400, "INVALID", "method is required")
                return
            if not isinstance(params, dict):
                self._error(400, "INVALID", "params must be an object")
                return
            self._call(identity, capability, method, params)
        finally:
            self.api._semaphore.release()

    # ---- boundary dispatch -------------------------------------------
    def _call(self, identity, capability, method, params):
        role = identity["role"]
        bound_project = str(identity.get("project_id") or "")
        project_caps = {"traffic.evidence", "traffic.control", "campaign.intents",
                        "campaign.read", "coverage.graph"}
        if bound_project:
            requested = params.get("project_id")
            if requested not in (None, "", bound_project):
                self.api.audit(self.path, capability, role, "denied")
                self._error(403, "PERMISSION_DENIED",
                            "token is bound to a different project")
                return
            if capability in project_caps:
                params = dict(params)
                params["project_id"] = bound_project
        try:
            result = self.api.boundary.call("network-api", capability, method, params, role=role)
        except ApiError as error:
            status, code = error_for(error)
            self.api.audit(self.path, capability, role, "denied")
            self._error(status, code, str(error))
            return
        except Exception:
            self.api.audit(self.path, capability, role, "internal_error")
            self._error(500, "INTERNAL", "request failed")
            return
        self.api.audit(self.path, capability, role, "ok")
        audit = getattr(result, "audit", None)
        self._send(200, {"ok": True, "capability": result.capability, "method": result.method,
                         "result": result.value,
                         "outcome": getattr(audit, "outcome", "ok")})
