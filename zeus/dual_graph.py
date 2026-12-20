"""ZEUS v10 dual graph: asset coverage graph + campaign exploration graph.

The existing attack-path :class:`zeus.graph_model.GraphModel` is untouched. This
module adds two related, project-scoped graphs and an anchor table linking them:

* **Asset graph** - deterministic nodes for root domains, subdomains, IPs,
  services, apps and endpoints, linked by parent/child edges.
* **Exploration graph** - campaign goals, intents, facts, findings and hints,
  linked by lineage edges (spawns, derived_from, yields, proves).
* **Anchors** - many-to-many coverage links between exploration and asset nodes,
  carrying intent/attempt/finding/exchange references for forward and reverse
  lookup.

All writes are additive, idempotent and use deterministic keys/IDs so repeated
scans, traffic captures and worker results deduplicate instead of duplicating.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

# Coverage counters are read on every graph/validation refresh, so they are
# cached instead of re-scanning the tables. Correctness does not depend on the
# cache being invalidated: every hit is validated against a cheap row-count
# token (three index counts), so a counter can never go stale. The TTL only
# bounds how long an untouched entry is kept.
_COVERAGE_TTL = 1.0
_coverage_lock = threading.Lock()
_coverage_cache: dict[tuple, tuple[tuple, float, dict]] = {}


def _db_key(db) -> str:
    """Cache identity for a database.

    ``id(db)`` is reused as soon as a Database is collected, which would let one
    test's or workspace's counters answer another's query. Database instances
    carry a process-unique ``uid``; the fallback keeps duck-typed doubles working.
    """
    return getattr(db, "uid", None) or str(id(db))


def _counters_token(db, project_id: str) -> tuple[int, int, int]:
    """Cheap, exact fingerprint of the tables the counters are derived from."""
    row = db.query_one(
        "SELECT (SELECT COUNT(*) FROM asset_nodes WHERE project_id=?) AS assets, "
        "       (SELECT COUNT(*) FROM exploration_nodes WHERE project_id=?) AS nodes, "
        "       (SELECT COUNT(*) FROM asset_anchors WHERE project_id=?) AS anchors",
        (project_id, project_id, project_id))
    return (int(row["assets"] or 0), int(row["nodes"] or 0), int(row["anchors"] or 0))


def _coverage_cached(key: tuple, token: tuple) -> dict | None:
    with _coverage_lock:
        entry = _coverage_cache.get(key)
        if entry is None:
            return None
        cached_token, stamp, counters = entry
        if cached_token != token or (time.monotonic() - stamp) > _COVERAGE_TTL:
            _coverage_cache.pop(key, None)
            return None
        return dict(counters)


def _coverage_store(key: tuple, token: tuple, counters: dict) -> None:
    with _coverage_lock:
        _coverage_cache[key] = (token, time.monotonic(), dict(counters))

ASSET_KINDS = ("root_domain", "subdomain", "ip", "service", "app", "endpoint")
EXPLORATION_KINDS = ("goal", "intent", "fact", "finding", "hint")
LINEAGE_KINDS = ("spawns", "derived_from", "yields", "proves", "related_to", "blocks")
ASSET_EDGE_KINDS = ("contains", "resolves_to", "exposes", "hosts", "has_endpoint",
                    "related_to")

_LINEAGE_ALIASES = {
    "spawn": "spawns", "spawns": "spawns",
    "derived": "derived_from", "derived_from": "derived_from",
    "yield": "yields", "yields": "yields",
    "prove": "proves", "proves": "proves",
    "related": "related_to", "related_to": "related_to",
    "block": "blocks", "blocks": "blocks",
}

_SECOND_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
                 "org.au", "co.jp", "com.br", "com.cn", "com.sg", "co.in"}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


_STABLE_DIGESTS: dict[str, str] = {}
_STABLE_DIGEST_LIMIT = 8192


def _stable(prefix: str, *parts: Any, length: int = 12) -> str:
    raw = "|".join("" if p is None else str(p) for p in parts)
    digest = _STABLE_DIGESTS.get(raw)
    if digest is None:
        digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()
        if len(_STABLE_DIGESTS) >= _STABLE_DIGEST_LIMIT:
            _STABLE_DIGESTS.clear()
        _STABLE_DIGESTS[raw] = digest
    return f"{prefix}-{digest[:length]}"


def _loads(raw: Any, default: Any = None) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if not raw:
        return {} if default is None else default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return {} if default is None else default


def _dumps(value: Any) -> str:
    return json.dumps(value or {}, sort_keys=True, separators=(",", ":"), default=str)


def _host_port(value: str, scheme: str = "http") -> tuple[str, int]:
    default = 443 if scheme == "https" else 80
    text = str(value or "").strip()
    if "://" in text:
        parsed = urlsplit(text)
        try:
            port = int(parsed.port or default)
        except ValueError:
            port = default
        return (parsed.hostname or "").lower().rstrip("."), port
    if text.startswith("[") and "]" in text:
        host = text[1:text.find("]")]
        rest = text[text.find("]") + 1:]
        if rest.startswith(":") and rest[1:].isdigit():
            return host.lower(), int(rest[1:])
        return host.lower(), default
    if text.count(":") == 1:
        host, maybe_port = text.rsplit(":", 1)
        if maybe_port.isdigit():
            return host.strip().lower().rstrip("."), int(maybe_port)
    return text.split("/", 1)[0].strip().lower().rstrip("."), default


_IP_CHARS = frozenset("0123456789abcdefABCDEF.:")
_IP_CACHE: dict[str, bool] = {}
_IP_CACHE_LIMIT = 4096


def _is_ip(host: str) -> bool:
    text = (host or "").strip("[]")
    cached = _IP_CACHE.get(text)
    if cached is not None:
        return cached
    # Fast reject: without a zone id ('%'), an IP literal can only contain hex
    # digits, dots and colons. Zone-id forms fall through to ipaddress.
    if not text or ("%" not in text and any(ch not in _IP_CHARS for ch in text)):
        result = False
    else:
        try:
            ipaddress.ip_address(text)
            result = True
        except ValueError:
            result = False
    if len(_IP_CACHE) >= _IP_CACHE_LIMIT:
        _IP_CACHE.clear()
    _IP_CACHE[text] = result
    return result


def normalise_ip(value: str) -> str:
    text = str(value or "").strip().strip("[]")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.lower().rstrip(".")


def subdomain_of(host: str) -> str:
    host = str(host or "").strip().lower().strip("[]").rstrip(".")
    return host


def root_domain_of(host: str) -> str:
    host = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not host or _is_ip(host) or host == "localhost":
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts) >= 3 and ".".join(parts[-2:]) in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _normalise_url(value: str, default_scheme: str = "http") -> tuple[str, str, str, int, str]:
    text = str(value or "").strip()
    if not text:
        return "", "", "", 0, ""
    if "://" not in text:
        text = f"{default_scheme}://{text}"
    parsed = urlsplit(text)
    scheme = (parsed.scheme or default_scheme).lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if host and _is_ip(host):
        host = normalise_ip(host)
    try:
        port = int(parsed.port or (443 if scheme == "https" else 80))
    except ValueError:
        port = 443 if scheme == "https" else 80
    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    query = ("?" + parsed.query) if parsed.query else ""
    return scheme, host, path + query, port, parsed.fragment


def _canonical_asset(kind: str, value: Any, metadata: dict | None = None) -> tuple[str, str, dict]:
    """Return ``(key, display_value, metadata)`` deterministically normalised."""
    meta = dict(metadata or {})
    kind = (kind or "").strip().lower()
    if kind not in ASSET_KINDS:
        raise ValueError(f"unknown asset kind {kind!r}; expected one of {ASSET_KINDS}")
    if kind == "root_domain":
        host = str(value or "").strip().lower()
        if "://" in host:
            host = urlsplit(host).hostname or ""
        host = host.split("/", 1)[0].split(":", 1)[0].strip("[]").rstrip(".")
        root = root_domain_of(host)
        return root, root, meta
    if kind == "subdomain":
        host = str(value or "").strip().lower()
        if "://" in host:
            host = urlsplit(host).hostname or ""
        host = host.split("/", 1)[0].split(":", 1)[0].strip("[]").rstrip(".")
        host = subdomain_of(host)
        return host, host, meta
    if kind == "ip":
        ip = normalise_ip(str(value or ""))
        return ip, ip, meta
    if kind == "service":
        if isinstance(value, dict):
            meta = {**value, **meta}
            host = str(meta.get("host") or "").strip().lower()
            port = int(meta.get("port") or 0)
            proto = str(meta.get("proto") or meta.get("protocol") or "tcp").lower()
            service = str(meta.get("service") or meta.get("name") or "").lower()
        else:
            text = str(value or "").strip().lower()
            host = str(meta.get("host") or "").strip().lower()
            proto = str(meta.get("proto") or meta.get("protocol") or "tcp").lower()
            port = int(meta.get("port") or 0)
            service = str(meta.get("service") or "").lower()
            if "/" in text and text.split("/", 1)[0].isdigit():
                port_text, proto = text.split("/", 1)
                port = port or int(port_text)
            elif ":" in text and text.count(":") == 1:
                left, right = text.rsplit(":", 1)
                if right.isdigit():
                    host, port = left.strip("[]"), int(right)
                elif right in ("tcp", "udp"):
                    port = int(left) if left.isdigit() else 0
                    proto = right
            elif text.isdigit():
                port = int(text)
            elif text:
                meta.setdefault("raw", text)
        if not port and meta.get("port"):
            try:
                port = int(meta["port"])
            except (TypeError, ValueError):
                port = 0
        if host and _is_ip(host):
            host = normalise_ip(host)
        key = f"{host}|{port}/{proto}"
        display = f"{host}:{port}/{proto}" if host else f"{port}/{proto}"
        if service:
            meta.setdefault("service", service)
        meta.update({"port": port, "proto": proto, "service": service})
        return key, display, meta
    if kind == "app":
        if isinstance(value, dict):
            meta = {**value, **meta}
            value = meta.get("url") or meta.get("value") or ""
        scheme, host, path, port, _frag = _normalise_url(str(value or ""))
        base_path = path.split("?", 1)[0]
        if base_path != "/":
            base_path = "/" + base_path.split("/", 1)[1] if base_path.count("/") > 1 and False else base_path
        url = urlunsplit((scheme, _authority(host, scheme, port), base_path, "", ""))
        key = url
        meta.update({"scheme": scheme, "host": host, "port": port, "url": url})
        return key, url, meta
    # endpoint
    method = str(meta.get("method") or "").strip().upper()
    text = str(value or "").strip()
    if isinstance(value, dict):
        meta = {**value, **meta}
        method = str(meta.get("method") or method).strip().upper()
        text = str(meta.get("url") or meta.get("path") or "")
    if "://" in text:
        scheme, host, path, port, _frag = _normalise_url(text)
        url = urlunsplit((scheme, _authority(host, scheme, port), path, "", ""))
        key = f"{method} {url}".strip()
        display = key
        meta.update({"url": url, "path": path, "host": host, "port": port,
                     "scheme": scheme, "method": method or "GET"})
        return key, display, meta
    path = text or "/"
    if not path.startswith("/"):
        path = "/" + path
    base = str(meta.get("base_url") or meta.get("app") or "").rstrip("/")
    if base:
        url = f"{base}{path}"
        key = f"{method} {url}".strip()
    else:
        key = f"{method} {path}".strip()
    meta.update({"path": path, "method": method or "GET"})
    if base:
        meta["url"] = url
    return key, key, meta


def _authority(host: str, scheme: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default = 443 if scheme == "https" else 80
    return host if port == default else f"{host}:{port}"


class AssetGraph:
    """Project-scoped deterministic asset graph."""

    def __init__(self, db, project_id: str = ""):
        self.db = db
        self.project_id = project_id

    # ---- reads ----
    @staticmethod
    def _asset_row(row: dict | None) -> dict | None:
        if not row:
            return None
        out = dict(row)
        out["metadata"] = _loads(out.get("metadata_json"), {})
        return out

    def nodes(self, kind: str | None = None, limit: int = 5000) -> list[dict]:
        sql = "SELECT * FROM asset_nodes WHERE project_id=?"
        params: list[Any] = [self.project_id]
        if kind:
            sql += " AND kind=?"
            params.append(str(kind).lower())
        sql += " ORDER BY created LIMIT ?"
        params.append(int(limit))
        return [self._asset_row(r) for r in self.db.query(sql, params)]

    def node(self, asset_id: str) -> dict | None:
        return self._asset_row(self.db.query_one(
            "SELECT * FROM asset_nodes WHERE id=? AND project_id=?",
            (asset_id, self.project_id)))

    def find(self, kind: str, value: Any, metadata: dict | None = None,
             project_id: str | None = None) -> dict | None:
        pid = project_id if project_id is not None else self.project_id
        key, _display, _meta = _canonical_asset(kind, value, metadata)
        return self._asset_row(self.db.query_one(
            "SELECT * FROM asset_nodes WHERE project_id=? AND kind=? AND key=?",
            (pid, kind, key)))

    def edges(self, limit: int = 10000) -> list[dict]:
        rows = self.db.query(
            "SELECT * FROM asset_edges WHERE project_id=? ORDER BY created LIMIT ?",
            (self.project_id, int(limit)))
        for row in rows:
            row["metadata"] = _loads(row.get("metadata_json"), {})
        return rows

    # ---- writes ----
    def upsert(self, kind: str, value: Any, *, metadata: dict | None = None,
               label: str = "", parent: str | None = None,
               project_id: str | None = None) -> dict:
        # One upsert can cascade: an endpoint infers an app, which infers a
        # service and subdomain, which infers a root domain, and each level
        # links. Batch the whole cascade into a single durable commit rather
        # than one WAL sync per node and per edge.
        with self.db.batch():
            return self._upsert(kind, value, metadata=metadata, label=label,
                                parent=parent, project_id=project_id)

    def _upsert(self, kind: str, value: Any, *, metadata: dict | None = None,
                label: str = "", parent: str | None = None,
                project_id: str | None = None) -> dict:
        pid = project_id if project_id is not None else self.project_id
        key, display, meta = _canonical_asset(kind, value, metadata)
        if not key:
            raise ValueError(f"{kind} value is required")
        node_id = _stable("as", pid, kind, key)
        stamp = utcnow()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM asset_nodes WHERE project_id=? AND kind=? AND key=?",
                (pid, kind, key)).fetchone()
            if existing:
                merged = {**_loads(existing["metadata_json"], {}), **meta}
                node_label = label or existing["label"] or display[-80:]
                merged_json = _dumps(merged)
                conn.execute(
                    "UPDATE asset_nodes SET value=?, label=?, metadata_json=?, updated=? "
                    "WHERE id=?",
                    (display, node_label, merged_json, stamp, existing["id"]))
                node_id = existing["id"]
                node = {
                    "id": node_id, "project_id": pid, "kind": kind, "key": key,
                    "value": display, "label": node_label,
                    "metadata_json": merged_json, "created": existing["created"],
                    "updated": stamp, "metadata": merged,
                }
            else:
                node_meta_json = _dumps(meta)
                conn.execute(
                    "INSERT INTO asset_nodes(id,project_id,kind,key,value,label,"
                    "metadata_json,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                    (node_id, pid, kind, key, display, label or display[-80:],
                     node_meta_json, stamp, stamp))
                # Built from the values just written, never re-read in a second
                # committing transaction.
                node = {
                    "id": node_id, "project_id": pid, "kind": kind, "key": key,
                    "value": display, "label": label or display[-80:],
                    "metadata_json": node_meta_json, "created": stamp, "updated": stamp,
                    "metadata": _loads(node_meta_json, {}),
                }
        # The links below read nodes back, including ones created moments ago in
        # this same batch. Those reads run on the same SQLite connection, which
        # sees its own uncommitted rows, so no per-upsert WAL commit is needed:
        # the surrounding ``batch()`` commits the whole write-back once.
        if parent:
            self.link(parent, node_id, self._parent_edge_kind(kind))
        elif kind != "root_domain" and not meta.get("_no_infer"):
            inferred = self._infer_parent(node, meta)
            if inferred:
                self.link(inferred, node_id, self._parent_edge_kind(kind))
        return node

    @staticmethod
    def _parent_edge_kind(kind: str) -> str:
        return {
            "subdomain": "contains", "ip": "resolves_to", "service": "exposes",
            "app": "hosts", "endpoint": "has_endpoint",
        }.get(kind, "related_to")

    def _infer_parent(self, node: dict, meta: dict) -> str | None:
        kind = node["kind"]
        value = node["value"]
        pid = node["project_id"]
        if kind == "subdomain":
            root = root_domain_of(value)
            if root and root != value and not _is_ip(root):
                parent = self.upsert("root_domain", root, project_id=pid)
                return parent["id"]
        if kind == "service":
            host = str(meta.get("host") or "").split("|", 1)[0]
            if host:
                if _is_ip(host):
                    return self.upsert("ip", normalise_ip(host), project_id=pid)["id"]
                return self.upsert("subdomain", host, project_id=pid)["id"]
        if kind == "app":
            host = str(meta.get("host") or "")
            if host:
                if _is_ip(host):
                    host_node = self.upsert("ip", normalise_ip(host), project_id=pid)
                else:
                    host_node = self.upsert("subdomain", host, project_id=pid)
                port = int(meta.get("port") or 0)
                if port:
                    service = self.upsert("service", {
                        "host": host, "port": port, "proto": "tcp",
                        "service": "http" if port in (80, 8080) else
                        ("https" if port in (443, 8443) else "unknown"),
                    }, project_id=pid)
                    self.link(host_node["id"], service["id"], "exposes")
                    self.link(service["id"], node["id"], "hosts")
                return host_node["id"]
        if kind == "endpoint":
            url = meta.get("url")
            if url and "://" in str(url):
                app = self.upsert("app", url, project_id=pid)
                return app["id"]
        return None

    def find_or_create(self, kind: str, value: Any, **kwargs: Any) -> dict:
        return self.upsert(kind, value, **kwargs)

    def link(self, source: str, target: str, kind: str = "related_to") -> dict:
        kind = str(kind or "related_to").lower().replace("_", "_")
        if source == target:
            raise ValueError("cannot link an asset to itself")
        with self.db.transaction() as conn:
            # Both endpoints are validated in one indexed lookup; the project
            # boundary check below uses the same rows.
            rows = conn.execute(
                "SELECT id, project_id FROM asset_nodes WHERE id IN (?, ?)",
                (source, target)).fetchall()
            projects = {r["id"]: r["project_id"] for r in rows}
            pid = projects.get(source)
            if pid is None or target not in projects:
                raise KeyError("asset endpoint not found")
            if projects[target] != pid or (self.project_id and pid != self.project_id):
                raise ValueError("asset link crosses project boundary")
            edge_id = _stable("ae", source, target, kind)
            created = utcnow()
            conn.execute(
                "INSERT OR IGNORE INTO asset_edges(id,project_id,source,target,kind,"
                "metadata_json,created) VALUES(?,?,?,?,?,?,?)",
                (edge_id, pid, source, target, kind, "{}", created))
        # Synthesised from the values just written: this call only adds an edge
        # with an empty payload, so a pre-existing row carries the same data.
        return {"id": edge_id, "project_id": pid, "source": source, "target": target,
                "kind": kind, "metadata_json": "{}", "created": created}

    def upsert_edge(self, source: str, target: str, kind: str = "related_to") -> dict:
        return self.link(source, target, kind)

    def remove(self, asset_id: str) -> None:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT project_id FROM asset_nodes WHERE id=?", (asset_id,)).fetchone()
            if row is None:
                return
            if self.project_id and row["project_id"] != self.project_id:
                raise ValueError("asset belongs to another project")
            conn.execute("DELETE FROM asset_edges WHERE source=? OR target=?", (asset_id, asset_id))
            conn.execute("DELETE FROM asset_anchors WHERE asset_node_id=?", (asset_id,))
            conn.execute("DELETE FROM asset_nodes WHERE id=?", (asset_id,))


class ExplorationGraph:
    """Campaign-scoped lineage graph of goals, intents, facts, findings, hints."""

    def __init__(self, db, project_id: str = "", campaign_id: str = ""):
        self.db = db
        self.project_id = project_id
        self.campaign_id = campaign_id

    @staticmethod
    def _row(row: dict | None) -> dict | None:
        if not row:
            return None
        out = dict(row)
        out["metadata"] = _loads(out.get("metadata_json"), {})
        return out

    def nodes(self, campaign_id: str | None = None, kind: str | None = None,
              limit: int = 5000) -> list[dict]:
        campaign = self.campaign_id if campaign_id is None else campaign_id
        sql = "SELECT * FROM exploration_nodes WHERE project_id=?"
        params: list[Any] = [self.project_id]
        if campaign:
            sql += " AND campaign_id=?"
            params.append(campaign)
        if kind:
            sql += " AND kind=?"
            params.append(str(kind).lower())
        sql += " ORDER BY created LIMIT ?"
        params.append(int(limit))
        return [self._row(r) for r in self.db.query(sql, params)]

    def node(self, node_id: str) -> dict | None:
        return self._row(self.db.query_one(
            "SELECT * FROM exploration_nodes WHERE id=? AND project_id=?",
            (node_id, self.project_id)))

    def find(self, kind: str, key: str, campaign_id: str | None = None) -> dict | None:
        campaign = self.campaign_id if campaign_id is None else campaign_id
        return self._row(self.db.query_one(
            "SELECT * FROM exploration_nodes WHERE project_id=? AND campaign_id=? "
            "AND kind=? AND key=?", (self.project_id, campaign or "", kind, key)))

    def edges(self, campaign_id: str | None = None, limit: int = 10000) -> list[dict]:
        campaign = self.campaign_id if campaign_id is None else campaign_id
        sql = "SELECT * FROM exploration_edges WHERE project_id=?"
        params: list[Any] = [self.project_id]
        if campaign:
            sql += " AND campaign_id=?"
            params.append(campaign)
        sql += " ORDER BY created LIMIT ?"
        params.append(int(limit))
        return self.db.query(sql, params)

    def upsert(self, kind: str, key: str, *, title: str = "", body: str = "",
               campaign_id: str | None = None, metadata: dict | None = None,
               status: str = "open", confidence: str = "observed",
               project_id: str | None = None, node_id: str | None = None) -> dict:
        kind = str(kind or "").strip().lower()
        if kind not in EXPLORATION_KINDS:
            raise ValueError(f"unknown exploration kind {kind!r}")
        pid = project_id if project_id is not None else self.project_id
        campaign = self.campaign_id if campaign_id is None else campaign_id
        campaign = campaign or ""
        key = str(key or "").strip()
        if not key:
            raise ValueError("exploration node key is required")
        nid = node_id or _stable("xn", pid, campaign, kind, key)
        stamp = utcnow()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM exploration_nodes WHERE id=?", (nid,)).fetchone()
            meta_text = _dumps(metadata)
            if existing:
                if self.project_id and existing["project_id"] != self.project_id:
                    # ``node()`` below used to filter by project and fail the
                    # assert; keep refusing to touch another project's node.
                    raise AssertionError
                merged = {**_loads(existing["metadata_json"], {}), **(metadata or {})}
                merged_json = _dumps(merged)
                node_title = title or existing["title"]
                node_body = body if body is not None else existing["body"]
                node_status = status or existing["status"]
                node_conf = confidence or existing["confidence"]
                conn.execute(
                    "UPDATE exploration_nodes SET title=?, body=?, status=?, confidence=?,"
                    " metadata_json=?, updated=? WHERE id=?",
                    (node_title, node_body, node_status, node_conf,
                     merged_json, stamp, nid))
                return {
                    "id": nid, "project_id": existing["project_id"],
                    "campaign_id": existing["campaign_id"], "kind": existing["kind"],
                    "key": existing["key"], "title": node_title, "body": node_body,
                    "status": node_status, "confidence": node_conf,
                    "metadata_json": merged_json, "created": existing["created"],
                    "updated": stamp, "metadata": merged,
                }
            conn.execute(
                "INSERT INTO exploration_nodes(id,project_id,campaign_id,kind,key,title,"
                "body,status,confidence,metadata_json,created,updated) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (nid, pid, campaign, kind, key, title or key, body, status,
                 confidence or "observed", meta_text, stamp, stamp))
        # Built from the values just written: no follow-up read of our own row.
        return {
            "id": nid, "project_id": pid, "campaign_id": campaign or "", "kind": kind,
            "key": key, "title": title or key, "body": body, "status": status,
            "confidence": confidence or "observed", "metadata_json": meta_text,
            "created": stamp, "updated": stamp,
            "metadata": _loads(meta_text, {}),
        }

    def link(self, source: str, target: str, kind: str = "related_to") -> dict:
        kind = str(kind or "related_to").strip().lower()
        kind = _LINEAGE_ALIASES.get(kind, kind)
        if source == target:
            raise ValueError("cannot link an exploration node to itself")
        with self.db.transaction() as conn:
            a = conn.execute("SELECT * FROM exploration_nodes WHERE id=?", (source,)).fetchone()
            b = conn.execute("SELECT * FROM exploration_nodes WHERE id=?", (target,)).fetchone()
            if not a or not b:
                raise KeyError("exploration endpoint not found")
            if (a["project_id"] != b["project_id"]
                    or a["campaign_id"] != b["campaign_id"]
                    or (self.project_id and a["project_id"] != self.project_id)):
                raise ValueError("exploration link crosses project or campaign boundary")
            edge_id = _stable("xe", source, target, kind)
            conn.execute(
                "INSERT OR IGNORE INTO exploration_edges(id,project_id,campaign_id,source,"
                "target,kind,label,created) VALUES(?,?,?,?,?,?,?,?)",
                (edge_id, a["project_id"], a["campaign_id"], source, target, kind,
                 kind, utcnow()))
        row = self.db.query_one("SELECT * FROM exploration_edges WHERE id=?", (edge_id,))
        assert row is not None
        return row


class DualGraph:
    """Facade over both graphs plus anchors, coverage and lineage queries."""

    def __init__(self, db, project_id: str = "", campaign_id: str = ""):
        self.db = db
        self.project_id = project_id
        self.campaign_id = campaign_id
        self.assets = AssetGraph(db, project_id)
        self.exploration = ExplorationGraph(db, project_id, campaign_id)

    # ---- passthrough writes ----
    def upsert_asset(self, kind: str, value: Any, **kwargs: Any) -> dict:
        return self.assets.upsert(kind, value, **kwargs)

    def link_assets(self, source: str, target: str, kind: str = "related_to") -> dict:
        return self.assets.link(source, target, kind)

    def upsert_exploration(self, kind: str, key: str, **kwargs: Any) -> dict:
        kwargs.setdefault("campaign_id", self.campaign_id)
        return self.exploration.upsert(kind, key, **kwargs)

    def link_exploration(self, source: str, target: str, kind: str = "related_to") -> dict:
        return self.exploration.link(source, target, kind)

    # ---- anchors ----
    def anchor(self, exploration_node_id: str, asset_node_id: str, *,
               kind: str = "observes", campaign_id: str | None = None,
               intent_id: str = "", attempt_id: str = "", finding_id: str = "",
               exchange_id: str = "", note: str = "",
               project_id: str | None = None) -> dict:
        pid = project_id if project_id is not None else self.project_id
        campaign = self.campaign_id if campaign_id is None else campaign_id
        kind = str(kind or "observes").strip().lower()
        # Validate the endpoints in lookups that never commit: a pure read
        # must not pay for a WAL file sync. One reading scope with both selects
        # keeps the validation atomic without opening two transactions.
        with self.db.reading() as conn:
            ex = conn.execute(
                "SELECT id,project_id,campaign_id FROM exploration_nodes WHERE id=?",
                (exploration_node_id,)).fetchone()
            if ex is None:
                raise KeyError(f"exploration node not found: {exploration_node_id}")
            asset = conn.execute("SELECT id,project_id FROM asset_nodes WHERE id=?",
                                 (asset_node_id,)).fetchone()
        if asset is None:
            raise KeyError(f"asset node not found: {asset_node_id}")
        if ex["project_id"] != asset["project_id"]:
            raise ValueError("anchor endpoints belong to different projects")
        pid = ex["project_id"]
        campaign = campaign if campaign is not None else (ex["campaign_id"] or "")
        created = utcnow()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO asset_anchors(project_id,exploration_node_id,asset_node_id,"
                "campaign_id,kind,intent_id,attempt_id,finding_id,exchange_id,note,created) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(exploration_node_id,asset_node_id,kind) DO UPDATE SET "
                "campaign_id=excluded.campaign_id, intent_id=CASE WHEN excluded.intent_id!='' "
                "THEN excluded.intent_id ELSE asset_anchors.intent_id END, "
                "attempt_id=CASE WHEN excluded.attempt_id!='' THEN excluded.attempt_id "
                "ELSE asset_anchors.attempt_id END, finding_id=CASE WHEN "
                "excluded.finding_id!='' THEN excluded.finding_id ELSE asset_anchors.finding_id END, "
                "exchange_id=CASE WHEN excluded.exchange_id!='' THEN excluded.exchange_id "
                "ELSE asset_anchors.exchange_id END, note=CASE WHEN excluded.note!='' "
                "THEN excluded.note ELSE asset_anchors.note END",
                (pid, exploration_node_id, asset_node_id, campaign or "", kind,
                 intent_id or "", attempt_id or "", finding_id or "", exchange_id or "",
                 note or "", created))
            row = conn.execute(
                "SELECT * FROM asset_anchors WHERE exploration_node_id=? AND asset_node_id=? "
                "AND kind=?", (exploration_node_id, asset_node_id, kind)).fetchone()
        return dict(row)

    def link_anchor(self, exploration_node_id: str, asset_node_id: str, **kwargs: Any) -> dict:
        return self.anchor(exploration_node_id, asset_node_id, **kwargs)

    def anchors_for_asset(self, asset_node_id: str, limit: int = 500) -> list[dict]:
        rows = self.db.query(
            "SELECT an.*, n.kind AS exploration_kind, n.title AS exploration_title, "
            "n.key AS exploration_key, a.kind AS asset_kind, a.value AS asset_value "
            "FROM asset_anchors an "
            "JOIN exploration_nodes n ON n.id=an.exploration_node_id "
            "JOIN asset_nodes a ON a.id=an.asset_node_id "
            "WHERE an.asset_node_id=? ORDER BY an.created DESC LIMIT ?",
            (asset_node_id, int(limit)))
        return rows

    def anchors_for_exploration(self, exploration_node_id: str, limit: int = 500) -> list[dict]:
        return self.db.query(
            "SELECT an.*, n.kind AS exploration_kind, n.title AS exploration_title, "
            "a.kind AS asset_kind, a.value AS asset_value "
            "FROM asset_anchors an "
            "JOIN exploration_nodes n ON n.id=an.exploration_node_id "
            "JOIN asset_nodes a ON a.id=an.asset_node_id "
            "WHERE an.exploration_node_id=? ORDER BY an.created DESC LIMIT ?",
            (exploration_node_id, int(limit)))

    def reverse_lookup(self, asset_node_id: str) -> dict:
        return self.asset_activity(asset_node_id)

    def forward_lookup(self, exploration_node_id: str) -> list[dict]:
        return self.anchors_for_exploration(exploration_node_id)

    def asset_activity(self, asset_node_id: str) -> dict:
        """Single consolidated lookup of intents/findings/evidence touching an asset."""
        anchors = self.anchors_for_asset(asset_node_id, limit=1000)
        intent_ids = {a["intent_id"] for a in anchors if a.get("intent_id")}
        finding_ids = {a["finding_id"] for a in anchors if a.get("finding_id")}
        exchange_ids = {a["exchange_id"] for a in anchors if a.get("exchange_id")}
        # Also include exploration nodes of those kinds anchored to the asset.
        for a in anchors:
            if a.get("exploration_kind") == "intent":
                intent_ids.add(a["exploration_node_id"])
            elif a.get("exploration_kind") == "finding":
                finding_ids.add(a["exploration_node_id"])
        intents: list[dict] = []
        if intent_ids:
            marks = ",".join("?" for _ in intent_ids)
            intents = self.db.query(
                f"SELECT * FROM campaign_intents WHERE id IN ({marks}) ORDER BY created",
                tuple(intent_ids))
        findings: list[dict] = []
        if finding_ids:
            marks = ",".join("?" for _ in finding_ids)
            # finding exploration keys are the finding id; ids may also match keys.
            findings = self.db.query(
                f"SELECT * FROM findings WHERE id IN ({marks}) ORDER BY ts DESC",
                tuple(finding_ids))
            missing = finding_ids - {f["id"] for f in findings}
            if missing:
                marks2 = ",".join("?" for _ in missing)
                findings += self.db.query(
                    f"SELECT * FROM findings WHERE id IN (SELECT key FROM exploration_nodes "
                    f"WHERE id IN ({marks2})) ORDER BY ts DESC", tuple(missing))
        exchanges: list[dict] = []
        if exchange_ids:
            marks = ",".join("?" for _ in exchange_ids)
            exchanges = self.db.query(
                f"SELECT id,method,url,host,status,started,finished,duration_ms,"
                f"request_sha256,response_sha256 FROM traffic_exchanges "
                f"WHERE id IN ({marks}) ORDER BY started DESC", tuple(exchange_ids))
        return {
            "asset": self.assets.node(asset_node_id),
            "anchors": anchors,
            "intents": intents,
            "findings": findings,
            "evidence": exchanges,
        }

    # ---- coverage ----
    def coverage(self, project_id: str | None = None, campaign_id: str | None = None,
                 limit: int = 200) -> dict:
        pid = project_id if project_id is not None else self.project_id
        campaign = campaign_id
        # Counters are what the workspace, the API and reports ask for on every
        # refresh. They are cached until the next write through this module, so
        # a refresh does not re-scan the tables on the UI thread.
        key = (_db_key(self.db), pid, campaign)
        token = _counters_token(self.db, pid)
        counters = _coverage_cached(key, token)
        if counters is None:
            by_kind = {row["kind"]: int(row["n"]) for row in self.db.query(
                "SELECT kind, COUNT(*) AS n FROM asset_nodes WHERE project_id=? "
                "GROUP BY kind", (pid,))}
            if campaign is not None:
                # Anchors carry their campaign id, so this stays an index scan and
                # never joins the whole asset table just to count tested assets.
                tested = int(self.db.query_one(
                    "SELECT COUNT(DISTINCT asset_node_id) AS n FROM asset_anchors "
                    "WHERE campaign_id=?", (campaign,))["n"] or 0)
                findings_total = int(self.db.query_one(
                    "SELECT COUNT(DISTINCT id) AS n FROM exploration_nodes "
                    "WHERE project_id=? AND campaign_id=? AND kind='finding'",
                    (pid, campaign,))["n"] or 0)
            else:
                tested = int(self.db.query_one(
                    "SELECT COUNT(DISTINCT asset_node_id) AS n FROM asset_anchors an "
                    "JOIN asset_nodes a ON a.id=an.asset_node_id WHERE a.project_id=?",
                    (pid,))["n"] or 0)
                findings_total = int(self.db.query_one(
                    "SELECT COUNT(*) AS n FROM exploration_nodes WHERE project_id=? "
                    "AND kind='finding'", (pid,))["n"] or 0)
            counters = {"total": sum(by_kind.values()), "by_kind": by_kind,
                        "tested": tested, "findings": findings_total}
            _coverage_store(key, token, counters)
        by_kind = dict(counters["by_kind"])
        total = int(counters["total"])
        tested = int(counters["tested"])
        findings_total = int(counters["findings"])
        if campaign is not None:
            anchor_filter, params = "AND an.campaign_id=? ", [campaign, pid]
        else:
            anchor_filter, params = "", [pid]
        page = max(1, min(5000, int(limit)))
        # Repeat refreshes with identical shape are served from the validated
        # payload cache, so the UI refresh costs three index counts, not a scan.
        page_key = (_db_key(self.db), pid, campaign, page)
        cached_payload = _coverage_cached(page_key, token)
        if cached_payload is not None:
            return cached_payload
        rows = self.db.query(
            "SELECT a.id, a.kind, a.key, a.value, a.label, a.metadata_json, "
            "COALESCE(t.nodes,0) AS exploration_nodes, COALESCE(t.intents,0) AS intents, "
            "COALESCE(t.findings,0) AS findings, COALESCE(t.evidence,0) AS evidence, "
            "t.last_touched AS last_touched "
            "FROM asset_nodes a LEFT JOIN ("
            "  SELECT an.asset_node_id AS aid, COUNT(DISTINCT n.id) AS nodes, "
            "    COUNT(DISTINCT CASE WHEN n.kind='intent' THEN n.id END) AS intents, "
            "    COUNT(DISTINCT CASE WHEN n.kind='finding' THEN n.id END) AS findings, "
            "    COUNT(DISTINCT CASE WHEN an.exchange_id != '' THEN an.exchange_id END) AS evidence, "
            "    MAX(an.created) AS last_touched "
            "  FROM asset_anchors an JOIN exploration_nodes n ON n.id=an.exploration_node_id "
            "  WHERE 1=1 " + anchor_filter +
            "  GROUP BY an.asset_node_id) t ON t.aid=a.id "
            "WHERE a.project_id=? ORDER BY a.kind, a.value LIMIT ?",
            [*params, page])
        items = []
        for row in rows:
            item = dict(row)
            item["tested"] = bool(item["exploration_nodes"])
            item["metadata"] = _loads(item.get("metadata_json"), {})
            items.append(item)
        payload = {
            "project_id": pid, "campaign_id": campaign or "",
            "total": total, "tested": tested, "untested": total - tested,
            "coverage_percent": round(100.0 * tested / total, 2) if total else 0.0,
            "findings": findings_total, "returned": len(items),
            "truncated": len(items) < total, "limit": page,
            "by_kind": by_kind, "assets": items,
        }
        _coverage_store(page_key, token, payload)
        return payload

    def untested_assets(self, project_id: str | None = None, limit: int = 500,
                        campaign_id: str | None = None) -> list[dict]:
        pid = project_id if project_id is not None else self.project_id
        if campaign_id is not None:
            rows = self.db.query(
                "SELECT a.* FROM asset_nodes a WHERE a.project_id=? AND NOT EXISTS ("
                "SELECT 1 FROM asset_anchors an WHERE an.asset_node_id=a.id "
                "AND an.campaign_id=?) ORDER BY a.kind, a.value LIMIT ?",
                (pid, campaign_id, max(1, int(limit))))
        else:
            rows = self.db.query(
                "SELECT a.* FROM asset_nodes a WHERE a.project_id=? AND NOT EXISTS ("
                "SELECT 1 FROM asset_anchors an WHERE an.asset_node_id=a.id) "
                "ORDER BY a.kind, a.value LIMIT ?", (pid, max(1, int(limit))))
        items = []
        for row in rows:
            item = dict(row)
            item["metadata"] = _loads(item.get("metadata_json"), {})
            items.append(item)
        return items

    # ---- lineage / integrity / export ----
    def lineage(self, campaign_id: str) -> dict:
        campaign = self.db.query_one("SELECT * FROM campaigns WHERE id=?", (campaign_id,))
        nodes = self.exploration.nodes(campaign_id=campaign_id)
        edges = self.exploration.edges(campaign_id=campaign_id)
        anchors = self.db.query(
            "SELECT an.*, n.kind AS exploration_kind, n.title AS exploration_title, "
            "n.key AS exploration_key, a.kind AS asset_kind, a.value AS asset_value "
            "FROM asset_anchors an "
            "JOIN exploration_nodes n ON n.id=an.exploration_node_id "
            "JOIN asset_nodes a ON a.id=an.asset_node_id "
            "WHERE an.campaign_id=? ORDER BY an.created", (campaign_id,))
        adjacency: dict[str, list[str]] = {}
        for edge in edges:
            adjacency.setdefault(edge["source"], []).append(edge["target"])
        starts = [n["id"] for n in nodes if n["kind"] == "goal"] or \
                 [n["id"] for n in nodes if not any(e["target"] == n["id"] for e in edges)]
        paths: list[list[str]] = []
        for start in starts[:10]:
            stack: list[tuple[str, list[str]]] = [(start, [start])]
            while stack and len(paths) < 50:
                current, path = stack.pop()
                children = [c for c in adjacency.get(current, []) if c not in path]
                if not children:
                    if len(path) > 1:
                        paths.append(path)
                    continue
                for child in children:
                    stack.append((child, path + [child]))
        return {
            "campaign": campaign, "nodes": nodes, "edges": edges, "anchors": anchors,
            "paths": paths, "generated": utcnow(),
        }

    def integrity(self) -> dict:
        problems: list[str] = []
        pid = self.project_id
        checks = [
            ("asset edge source", "SELECT e.id FROM asset_edges e LEFT JOIN asset_nodes n "
             "ON n.id=e.source WHERE e.project_id=? AND n.id IS NULL LIMIT 100"),
            ("asset edge target", "SELECT e.id FROM asset_edges e LEFT JOIN asset_nodes n "
             "ON n.id=e.target WHERE e.project_id=? AND n.id IS NULL LIMIT 100"),
            ("exploration edge source", "SELECT e.id FROM exploration_edges e LEFT JOIN "
             "exploration_nodes n ON n.id=e.source WHERE e.project_id=? AND n.id IS NULL LIMIT 100"),
            ("exploration edge target", "SELECT e.id FROM exploration_edges e LEFT JOIN "
             "exploration_nodes n ON n.id=e.target WHERE e.project_id=? AND n.id IS NULL LIMIT 100"),
            ("anchor asset", "SELECT an.id FROM asset_anchors an LEFT JOIN asset_nodes n "
             "ON n.id=an.asset_node_id WHERE an.project_id=? AND n.id IS NULL LIMIT 100"),
            ("anchor exploration", "SELECT an.id FROM asset_anchors an LEFT JOIN "
             "exploration_nodes n ON n.id=an.exploration_node_id WHERE an.project_id=? "
             "AND n.id IS NULL LIMIT 100"),
            ("anchor project mismatch", "SELECT an.id FROM asset_anchors an JOIN asset_nodes a "
             "ON a.id=an.asset_node_id JOIN exploration_nodes n ON n.id=an.exploration_node_id "
             "WHERE an.project_id=? AND (a.project_id!=an.project_id OR "
             "n.project_id!=an.project_id) LIMIT 100"),
        ]
        for label, sql in checks:
            for row in self.db.query(sql, (pid,)):
                problems.append(f"{label}: {row['id']}")
        orphans = self.db.query(
            "SELECT a.id FROM asset_nodes a WHERE a.project_id=? AND NOT EXISTS "
            "(SELECT 1 FROM asset_edges e WHERE e.source=a.id OR e.target=a.id) "
            "AND NOT EXISTS (SELECT 1 FROM asset_anchors an WHERE an.asset_node_id=a.id) "
            "LIMIT 100", (pid,))
        return {"ok": not problems, "problems": problems,
                "orphan_assets": [r["id"] for r in orphans],
                "checked": len(checks), "project_id": pid}

    def export(self, campaign_id: str | None = None) -> dict:
        campaign = self.campaign_id if campaign_id is None else campaign_id
        return {
            "project_id": self.project_id,
            "generated": utcnow(),
            "assets": self.assets.nodes(),
            "asset_edges": self.assets.edges(),
            "exploration": self.exploration.nodes(campaign_id=campaign),
            "exploration_edges": self.exploration.edges(campaign_id=campaign),
            "anchors": self.db.query(
                "SELECT * FROM asset_anchors WHERE project_id=? ORDER BY created LIMIT 5000",
                (self.project_id,)),
            "coverage": self.coverage(project_id=self.project_id, campaign_id=campaign),
        }


# ---------------------------------------------------------------------------
# Automatic write-back hooks used by scans, traffic capture, workers and findings

def _host_only(value: Any) -> str:
    """Extract a bare lowercase host from a URL, host:port or bracketed IPv6."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = urlsplit(text).hostname or ""
    elif text.startswith("["):
        text = text[1:].split("]", 1)[0]
    elif "/" in text:
        text = text.split("/", 1)[0]
        if text.count(":") == 1:
            text = text.split(":", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip("[]").lower().rstrip(".")


def _asset_for_target(graph: DualGraph, target: Any, project_id: str) -> list[dict]:
    """Upsert the asset chain for a target host/URL, returning created nodes."""
    nodes: list[dict] = []
    url = ""
    scheme = "http"
    if hasattr(target, "host"):
        host = str(getattr(target, "host") or "")
        url = str(getattr(target, "url", "") or "")
        scheme = str(getattr(target, "scheme", "http") or "http")
    elif isinstance(target, dict):
        host = str(target.get("host") or "")
        url = str(target.get("url") or "")
        scheme = str(target.get("scheme", "http") or "http")
    else:
        raw = str(target or "").strip()
        if "://" in raw:
            url = raw
            parsed = urlsplit(raw)
            host = parsed.hostname or ""
            scheme = parsed.scheme or "http"
        else:
            host = raw
    if host and "://" in host:
        parsed = urlsplit(host)
        host = parsed.hostname or ""
        scheme = parsed.scheme or scheme
    if host:
        host = _host_only(host)
    if not host and url:
        host = _host_only(url)
    if url:
        scheme = urlsplit(url).scheme or scheme
    if not host:
        return nodes
    if _is_ip(host):
        node = graph.upsert_asset("ip", normalise_ip(host), project_id=project_id)
        nodes.append(node)
    else:
        root = graph.upsert_asset("root_domain", root_domain_of(host),
                                  project_id=project_id)
        nodes.append(root)
        sub = graph.upsert_asset("subdomain", host, project_id=project_id,
                                 parent=root["id"])
        nodes.append(sub)
    if url:
        app = graph.upsert_asset("app", url, project_id=project_id)
        nodes.append(app)
    return nodes


def auto_hook_scan(db, project_id: str, target: Any, result: Any, *,
                   campaign_id: str = "", intent_id: str = "",
                   goal_id: str = "") -> dict:
    """Write scan results into the asset and exploration graphs."""
    pid = project_id or _first_project(db)
    if not pid:
        return {}
    graph = DualGraph(db, pid, campaign_id)
    nodes = _asset_for_target(graph, target, pid)
    host = (getattr(target, "host", None) if not isinstance(target, dict)
            else target.get("host")) or getattr(target, "host", None) or str(target or "")
    host = _host_only(host)
    findings = getattr(result, "findings", None)
    ports = getattr(result, "ports", None)
    if isinstance(result, dict):
        findings = result.get("findings", findings)
        ports = result.get("ports", ports)
    findings = findings or []
    if not ports:
        ports = [f.get("port") for f in findings if isinstance(f, dict) and f.get("port")]
    anchor_nodes: list[dict] = list(nodes)
    service_nodes: list[dict] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        port = int(finding.get("port") or 0)
        if not port:
            continue
        proto = str(finding.get("proto") or "tcp").lower()
        service_name = str(finding.get("service") or "unknown")
        svc = graph.upsert_asset("service", {
            "host": host, "port": port, "proto": proto, "service": service_name,
            "product": finding.get("product", ""), "version": finding.get("version", ""),
        }, project_id=pid)
        service_nodes.append(svc)
        if service_name in ("http", "https", "http-alt", "ssl/http") or port in (80, 443, 8080, 8443):
            scheme = "https" if service_name in ("https", "ssl/http") or port in (443, 8443) else "http"
            app = graph.upsert_asset("app", f"{scheme}://{host}:{port}/", project_id=pid)
            anchor_nodes.append(app)
    if not anchor_nodes and host:
        # Even a scan with no open ports still has to cover its target.
        if _is_ip(host):
            anchor_nodes.append(graph.upsert_asset("ip", normalise_ip(host), project_id=pid))
        else:
            anchor_nodes.append(graph.upsert_asset("subdomain", host, project_id=pid))
    fact_key = f"scan:{campaign_id}:{intent_id}:{host}:{','.join(map(str, sorted(ports)))}"
    fact = graph.upsert_exploration(
        "fact", fact_key, title=f"Scan of {host}: {len(ports)} open port(s)",
        body=f"ports={sorted(ports)}", campaign_id=campaign_id,
        metadata={"target": host, "ports": sorted(ports), "scan_output":
                  str(getattr(result, "output", ""))[:2000]},
        status="observed", confidence="observed", project_id=pid)
    if campaign_id and intent_id:
        intent_node = _intent_node(graph, intent_id, campaign_id)
        if intent_node:
            try:
                graph.link_exploration(intent_node["id"], fact["id"], "yields")
            except Exception:
                pass
    _anchor_intent(graph, intent_id, [a["id"] for a in anchor_nodes + service_nodes],
                   campaign_id)
    anchored = []
    for asset in anchor_nodes + service_nodes:
        anchored.append(graph.anchor(fact["id"], asset["id"], kind="scanned",
                                     campaign_id=campaign_id, intent_id=intent_id,
                                     project_id=pid))
    result_data = {"host": host, "ports": sorted(int(p) for p in ports if p) if ports else [],
                   "fact_id": fact["id"],
                   "anchors": [a["id"] for a in anchored],
                   "assets": [a["id"] for a in anchor_nodes + service_nodes]}
    if not campaign_id:
        # Workbook-facing scans also write the legacy asset table for reports.
        try:
            db.add_asset(pid, host, kind="host", label=host)
        except Exception:
            pass
    return result_data


def auto_hook_traffic(db, project_id: str, exchange: dict, *,
                      campaign_id: str = "", intent_id: str = "", goal_id: str = "",
                      finding_id: str = "") -> dict:
    """Write an HTTP exchange into the dual graph and anchor evidence."""
    # One exchange writes a dozen graph rows; make them durable once, not once
    # per row, and keep the anchor inside the same unit of work.
    with db.batch():
        return _auto_hook_traffic(db, project_id, exchange, campaign_id=campaign_id,
                                  intent_id=intent_id, goal_id=goal_id,
                                  finding_id=finding_id)


def _auto_hook_traffic(db, project_id: str, exchange: dict, *,
                       campaign_id: str = "", intent_id: str = "", goal_id: str = "",
                       finding_id: str = "") -> dict:
    pid = project_id or exchange.get("project_id") or _first_project(db)
    if not pid:
        return {}
    graph = DualGraph(db, pid, campaign_id or exchange.get("campaign_id") or "")
    url = str(exchange.get("url") or "")
    host = str(exchange.get("host") or "")
    if not host and url:
        host = urlsplit(url).hostname or ""
    host = host.strip("[]").lower()
    nodes: list[dict] = []
    if host:
        if _is_ip(host):
            nodes.append(graph.upsert_asset("ip", normalise_ip(host), project_id=pid))
        else:
            root = graph.upsert_asset("root_domain", root_domain_of(host),
                                      project_id=pid)
            nodes.append(root)
            nodes.append(graph.upsert_asset("subdomain", host, project_id=pid,
                                            parent=root["id"]))
    scheme = str(exchange.get("scheme") or ("https" if url.startswith("https://") else "http"))
    port = int(exchange.get("port") or (443 if scheme == "https" else 80))
    service_name = "https" if scheme == "https" or port in (443, 8443) else "http"
    if host:
        svc = graph.upsert_asset("service", {
            "host": host, "port": port, "proto": "tcp", "service": service_name,
        }, project_id=pid)
        nodes.append(svc)
    app_url = url
    if not app_url and host:
        app_url = f"{scheme}://{host}:{port}/"
    app = None
    if app_url:
        app = graph.upsert_asset("app", app_url, project_id=pid)
        nodes.append(app)
    method = str(exchange.get("method") or "GET").upper()
    endpoint = None
    if url:
        endpoint = graph.upsert_asset("endpoint", url, project_id=pid,
                                      metadata={"method": method})
        nodes.append(endpoint)
    exchange_id = str(exchange.get("id") or "")
    campaign = campaign_id or exchange.get("campaign_id") or ""
    intent = intent_id or exchange.get("intent_id") or ""
    fact = graph.upsert_exploration(
        "fact", f"exchange:{exchange_id}",
        title=f"HTTP {method} {url[:160]} -> {exchange.get('status', 0)}",
        body=(str(exchange.get("response_body") or "")[:1000]),
        campaign_id=campaign,
        metadata={"exchange_id": exchange_id, "method": method, "url": url,
                  "status": int(exchange.get("status") or 0),
                  "finding_id": finding_id},
        status="observed", confidence="observed", project_id=pid)
    if campaign and intent:
        intent_node = _intent_node(graph, intent, campaign)
        if intent_node:
            try:
                graph.link_exploration(intent_node["id"], fact["id"], "yields")
            except Exception:
                pass
    anchors = []
    for asset in nodes:
        anchors.append(graph.anchor(
            fact["id"], asset["id"], kind="observed",
            campaign_id=campaign, intent_id=intent, finding_id=finding_id,
            exchange_id=exchange_id, project_id=pid))
    if campaign and intent:
        _anchor_intent(graph, intent, [a["id"] for a in nodes], campaign)
    # If a finding is already attached, link its exploration node to this fact.
    if finding_id:
        finding_node = graph.exploration.find("finding", str(finding_id),
                                             campaign_id=campaign)
        if finding_node is None:
            finding_node = _ensure_finding_nodes(graph, db, pid, finding_id,
                                                 campaign=campaign)
        if finding_node:
            try:
                graph.link_exploration(finding_node["id"], fact["id"], "derived_from")
            except Exception:
                pass
            for asset in nodes:
                graph.anchor(finding_node["id"], asset["id"], kind="proves",
                             campaign_id=campaign, intent_id=intent,
                             finding_id=finding_id, exchange_id=exchange_id,
                             project_id=pid)
    return {"fact_id": fact["id"], "anchors": [a["id"] for a in anchors],
            "assets": [a["id"] for a in nodes]}


def _intent_node(graph: DualGraph, intent_id: str, campaign: str = "") -> dict | None:
    """Resolve an intent exploration node by node id or campaign intent id."""
    if not intent_id:
        return None
    campaign = campaign or graph.campaign_id
    row = graph.db.query_one(
        "SELECT * FROM exploration_nodes WHERE project_id=? AND campaign_id=? "
        "AND kind='intent' AND (id=? OR key=?) LIMIT 1",
        (graph.project_id, campaign or "", intent_id, intent_id))
    if row:
        return ExplorationGraph._row(row)
    return graph.exploration.node(intent_id)


def _anchor_intent(graph: DualGraph, intent_id: str, asset_ids: list[str],
                   campaign: str = "") -> None:
    node = _intent_node(graph, intent_id, campaign)
    if not node:
        return
    for asset_id in asset_ids:
        try:
            graph.anchor(node["id"], asset_id, kind="targets",
                         campaign_id=campaign, intent_id=intent_id,
                         project_id=graph.project_id)
        except Exception:
            pass


def _first_project(db) -> str:
    try:
        row = db.query_one("SELECT id FROM projects ORDER BY created LIMIT 1")
        return str(row["id"]) if row else ""
    except Exception:
        return ""


def _ensure_finding_nodes(graph: DualGraph, db, project_id: str, finding_id: str,
                          campaign: str = "") -> dict | None:
    row = db.query_one("SELECT * FROM findings WHERE id=?", (finding_id,))
    if not row:
        return None
    pid = row.get("project_id") or project_id
    if not pid:
        return None
    local = DualGraph(db, pid, campaign)
    node = local.exploration.find("finding", str(finding_id), campaign_id=campaign)
    if node:
        return node
    node = local.upsert_exploration(
        "finding", str(finding_id), title=row.get("title") or "Finding",
        body=row.get("description") or "", campaign_id=campaign,
        metadata={"finding_id": finding_id, "severity": row.get("severity", "info"),
                  "asset": row.get("asset", "")},
        status="open", confidence="observed", project_id=pid)
    return node


def auto_hook_finding(db, finding_id: str, project_id: str, asset: str, title: str,
                      severity: str = "info", description: str = "") -> dict:
    """Write a newly created finding into both graphs and anchor it."""
    pid = project_id or _first_project(db)
    if not pid:
        return {}
    graph = DualGraph(db, pid)
    node = graph.upsert_exploration(
        "finding", str(finding_id), title=title or "Finding", body=description or "",
        metadata={"finding_id": finding_id, "severity": severity, "asset": asset},
        status="open", confidence="observed", project_id=pid)
    assets: list[dict] = []
    if asset:
        assets = _asset_for_target(graph, asset, pid)
        if not assets:
            # Unknown asset format: keep it as an endpoint-like asset value.
            try:
                assets = [graph.upsert_asset("endpoint", str(asset), project_id=pid)]
            except ValueError:
                assets = []
    anchors = [graph.anchor(node["id"], a["id"], kind="finding",
                            finding_id=finding_id, project_id=pid)
               for a in assets]
    # If traffic evidence already links to this finding, anchor it too.
    for link in db.query("SELECT * FROM evidence_links WHERE finding_id=?",
                         (finding_id,)):
        ex = db.query_one("SELECT * FROM traffic_exchanges WHERE id=?",
                          (link["exchange_id"],))
        if ex:
            auto_hook_traffic(db, pid, ex, finding_id=finding_id)
    return {"node_id": node["id"], "assets": [a["id"] for a in assets],
            "anchors": [a["id"] for a in anchors]}


def hook_evidence_link(db, project_id: str, finding_id: str, exchange_id: str,
                       excerpt: str = "") -> dict:
    """Ensure a linked exchange is anchored to the finding's exploration node."""
    ex = db.query_one("SELECT * FROM traffic_exchanges WHERE id=?", (exchange_id,))
    if not ex:
        return {}
    pid = project_id or ex.get("project_id") or _first_project(db)
    result = auto_hook_traffic(db, pid, ex, finding_id=finding_id)
    return result


__all__ = [
    "ASSET_KINDS", "EXPLORATION_KINDS", "LINEAGE_KINDS", "ASSET_EDGE_KINDS",
    "AssetGraph", "ExplorationGraph", "DualGraph", "auto_hook_scan",
    "auto_hook_traffic", "auto_hook_finding", "hook_evidence_link",
    "normalise_ip", "root_domain_of", "subdomain_of",
]
