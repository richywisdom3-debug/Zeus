"""Autonomous conversational operation: the durable mission behind the chat.

The AI ASSISTANT landing view is a conversation. This module gives that
conversation a durable *mission*: what the operator is trying to achieve, which
programme it belongs to, which in-scope assets have been identified, and what
has happened so far. It is the state that lets "continue" or "keep researching"
pick up where the last conversation stopped instead of starting from zero.

Two guarantees are structural, not policy:

* **No authority is created here.** Every target derived from a message or
  from the active programme is only ever *proposed*. An asset becomes
  testable only after :class:`zeus.security.ExecutionScope` returns PERMIT,
  and that is true whether the asset came from an allowlist that a human
  edited or from a scope governance request this module raised.
* **A denylist wins everywhere.** A denylisted host is never suggested, never
  proposed and its scope request is blocked before an approval is raised.

Nothing in this module opens a socket. Network work belongs to the planner,
the engine or the network API; this module records intent, decides what ZEUS
may prepare on its own, and asks the human only when an actual authorisation
decision is required.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable

from .database import new_id
from .security import ExecutionScope, _is_ip, normalise_host

__all__ = [
    "DEFAULT_MISSION_GOAL",
    "MissionEngine",
    "extract_hosts",
    "mission_trigger",
    "parse_program",
    "hosts",
]

#: The objective stored when the operator starts a mission without naming one.
DEFAULT_MISSION_GOAL = (
    "Run an autonomous, scope-respecting security research mission on the "
    "active programme: discover authorised assets, prioritise the most "
    "promising surface, and report only verified, evidence-backed findings.")

#: Words that continue the existing mission instead of starting a new one.
CONTINUE_WORDS = frozenset({
    "continue", "resume", "proceed", "go on", "keep going", "keep researching",
    "keep hunting", "keep looking", "carry on", "next", "again",
})

#: Words that start or redirect a mission.
START_WORDS = frozenset({
    "start", "begin", "launch", "hunt", "research", "investigate", "find",
    "look for", "search for", "dig into", "explore",
})

_STOP = frozenset({
    "a", "an", "the", "on", "in", "at", "for", "of", "to", "from", "into",
    "and", "or", "please", "keeps", "keep", "start", "begin", "launch",
    "hunt", "research", "investigate", "find", "look", "search", "dig",
    "explore", "continue", "resume", "proceed", "go", "next", "again",
    "programme", "program", "bug", "bounty", "bugbounty", "target", "targets",
    "scope", "engage", "engagement", "mission", "bugs", "vulnerability",
    "vulnerabilities", "vulns", "vuln", "security", "test", "testing",
    "hackerone", "all", "this", "my", "our", "new", "host", "hosts", "site",
})

_RX_HOST = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63})(?![A-Za-z0-9_-])")
_RX_HOST_PORT = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}):(\d{1,5})(?![0-9])")

#: Asset kinds that can be turned into a scope request, longest match first.
_ASSET_SUFFIXES = ("wildcard", "host", "domain", "subdomain", "website", "url", "ip")


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- parsing

def extract_hosts(text: str) -> list[str]:
    """Hosts named in a message, normalised, de-duplicated, in order.

    Accepts bare hosts, ``host:port`` and URLs. A token with no dot is not a
    host: "continue" must never look like a target.
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        value = value.rstrip(".,;:")
        if not value or len(value) > 253:
            return
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value):
            return
        if value.lower() in {"localhost", "hackerone.com"}:
            return
        lowered = value.lower()
        if lowered not in seen:
            seen.add(lowered)
            out.append(lowered)

    for match in _RX_HOST_PORT.finditer(text or ""):
        add(match.group(1))
    for match in _RX_HOST.finditer(text or ""):
        add(match.group(1))
    return out


def _mission_trigger(text: str) -> tuple[str, str]:
    """Classify a message that should drive the mission.

    Returns ``("continue", "")`` for a continuation, ``("start", goal)`` when
    the operator opens or redirects a mission, or ``("", "")`` when the message
    is an ordinary question that should go to the model untouched.
    """
    raw = (text or "").strip()
    lowered = raw.lower().strip(" .!?,;:")
    if not lowered:
        return ("", "")

    # An explicit "continue" style message is a continuation of whatever
    # mission exists. It never starts a new one, and a bare "continue" with no
    # mission asks for one to be started from the active programme.
    if lowered in CONTINUE_WORDS:
        return ("continue", "")
    for phrase in ("continue", "resume", "proceed", "keep researching",
                   "keep hunting", "keep looking", "keep going", "go on",
                   "carry on", "dig further", "investigate further",
                   "find more"):
        if re.search(rf"\b{re.escape(phrase)}\b", lowered):
            # "continue X" with an explicit target is still a continuation.
            return ("continue", "")

    # Programme selection: "start hackerone", "hunt the gitlab programme".
    tokens = [token for token in re.split(r"[^a-z0-9-]+", lowered) if token]
    if not tokens:
        return ("", "")
    if "hackerone" in tokens:
        return ("start", "HackerOne")
    if any(token in tokens for token in ("bugcrowd", "automattic", "intigriti")):
        return ("", "")

    words = set(tokens)
    if words & START_WORDS:
        # A bare start/continue verb with no named target: start from the
        # active programme. With a named host, the host is the mission target.
        hosts_found = extract_hosts(raw)
        if hosts_found:
            return ("start", " ".join(hosts_found))
        if "bug" in words and ("bounty" in words or "hunt" in words):
            return ("start", "HackerOne")
        return ("start", "")
    if (words & {"bug", "bounty", "bountyhunt"}) and not (words & {"what", "how",
                                              "where", "when", "why"}):
        return ("start", "HackerOne")
    return ("", "")


def mission_trigger(text: str) -> tuple[str, str]:
    """Public classifier; see :func:`_mission_trigger`."""
    return _mission_trigger(text)


def parse_program(text: str) -> dict[str, str]:
    """Best-effort identification of a programme named in a message."""
    lowered = (text or "").lower()
    platforms = ("hackerone", "bugcrowd", "intigriti", "yeswehack", "synack")
    platform = next((name for name in platforms if name in lowered), "")
    if platform:
        return {"platform": platform, "name": "HackerOne" if platform == "hackerone"
                else platform.title()}
    hosts_found = extract_hosts(text)
    if hosts_found:
        return {"platform": "", "name": hosts_found[0]}
    return {"platform": "", "name": ""}


def hosts(items: Iterable[Any]) -> list[dict[str, str]]:
    """Normalise a list of assets into ``{"host", "kind"}`` dictionaries."""
    out: list[dict[str, str]] = []
    for item in items or []:
        if isinstance(item, dict):
            value = str(item.get("host") or item.get("value") or "").strip()
            kind = str(item.get("kind") or "host")
        else:
            value, _, kind = str(item).partition(":")
            kind = kind or "host"
        value = value.strip()
        if value:
            out.append({"host": value, "kind": kind or "host"})
    return out


# --------------------------------------------------------------------------- engine

class MissionEngine:
    """Durable mission state: objective, programme, assets and progress log.

    The engine never calls an external service and never opens a network
    connection. Every method is safe to call from a worker thread: the database
    is the existing thread-safe SQLite wrapper, and writes are short.
    """

    def __init__(self, db, scope: ExecutionScope, project_id: str, *,
                 emit=None):
        self.db = db
        self.scope = scope
        self.project_id = project_id
        self.emit = emit
        # The operator never has to *arrange* anything: a mission seeds itself
        # from what is already recorded. The flag keeps arrange() idempotent
        # per mission and starts True so booting the app changes nothing until
        # a mission is actually started.
        self._seeded = True
        self._ensure_schema()

    # ---- storage ------------------------------------------------------
    def _ensure_schema(self) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS missions("
                " id TEXT PRIMARY KEY, project_id TEXT NOT NULL,"
                " name TEXT NOT NULL DEFAULT '', goal TEXT NOT NULL DEFAULT '',"
                " programme TEXT NOT NULL DEFAULT '', programme_platform TEXT NOT NULL DEFAULT '',"
                " status TEXT NOT NULL DEFAULT 'active',"
                " created TEXT NOT NULL, updated TEXT NOT NULL, last_action TEXT DEFAULT '')")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS mission_assets("
                " id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id TEXT NOT NULL,"
                " host TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'host',"
                " status TEXT NOT NULL DEFAULT 'proposed', classification TEXT NOT NULL DEFAULT '',"
                " reason TEXT NOT NULL DEFAULT '', approval_id TEXT DEFAULT '',"
                " created TEXT NOT NULL, updated TEXT NOT NULL,"
                " UNIQUE(mission_id, host))")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS mission_events("
                " id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id TEXT NOT NULL,"
                " ts TEXT NOT NULL, kind TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}')")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mission_project ON missions(project_id, updated)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mission_asset_mission ON mission_assets(mission_id)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mission_event_mission ON mission_events(mission_id)")

    def active(self) -> dict | None:
        """The current mission for this project (active or paused), if any.

        Paused is still the current mission: status is a state of the mission,
        not a reason to forget what it was working on. A completed mission is
        left behind so a new "start" opens a fresh one.
        """
        row = self.db.query_one(
            "SELECT * FROM missions WHERE project_id=? AND status IN ('active','paused') "
            "ORDER BY updated DESC, rowid DESC LIMIT 1", (self.project_id,))
        return self._decorate(row) if row else None

    def _decorate(self, row: dict) -> dict:
        mission = dict(row)
        mission["assets"] = [dict(asset) for asset in self.db.query(
            "SELECT * FROM mission_assets WHERE mission_id=? ORDER BY id",
            (mission["id"],))]
        mission["events"] = [dict(event) for event in self.db.query(
            "SELECT * FROM mission_events WHERE mission_id=? ORDER BY id",
            (mission["id"],))][-20:]
        return mission

    def _event(self, mission_id: str, kind: str, detail: dict | None = None) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO mission_events(mission_id, ts, kind, detail_json) "
                "VALUES(?,?,?,?)",
                (mission_id, _utc(), kind, _json(detail or {})))

    def _action(self, mission_id: str, text: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("UPDATE missions SET last_action=?, updated=? WHERE id=?",
                         (text[:500], _utc(), mission_id))

    # ---- lifecycle ----------------------------------------------------
    def start(self, goal: str = "", *, name: str = "", programme: str = "",
              platform: str = "", actor: str = "operator") -> dict:
        """Create the active mission, or update the goal of an active one."""
        goal = (goal or "").strip()
        active = self.active()
        if active:
            mission = active
            # An explicit new goal replaces the objective; an empty goal keeps
            # the existing one so "continue" never overwrites the mission.
            new_goal = goal or str(active.get("goal") or "") or DEFAULT_MISSION_GOAL
            with self.db.transaction() as conn:
                conn.execute("UPDATE missions SET goal=?, name=?, programme=?, "
                             "programme_platform=?, updated=? WHERE id=?",
                             (new_goal[:2000], (name or active.get("name") or "Mission")[:160],
                              (programme or active.get("programme") or "")[:120],
                              (platform or active.get("programme_platform") or "")[:40],
                              _utc(), mission["id"]))
            self._event(mission["id"], "goal_updated", {"goal": new_goal[:2000]})
            self.db.audit(actor, "mission.goal_updated",
                          {"mission_id": mission["id"], "goal": new_goal[:200]})
            mission = self.active()
        else:
            goal = goal or DEFAULT_MISSION_GOAL
            mission_id = new_id("msn")
            stamp = _utc()
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO missions(id, project_id, name, goal, programme,"
                    " programme_platform, status, created, updated) "
                    "VALUES(?,?,?,?,?,?,'active',?,?)",
                    (mission_id, self.project_id, (name or "Mission")[:160], goal[:2000],
                     (programme or "")[:120], (platform or "")[:40], stamp, stamp))
            self._event(mission_id, "started", {"goal": goal[:2000],
                                                "programme": programme or ""})
            self.db.audit(actor, "mission.started",
                          {"mission_id": mission_id, "goal": goal[:200],
                           "programme": programme or ""})
            mission = self.active()
        self._seeded = False
        return mission

    def set_status(self, status: str, actor: str = "operator") -> dict | None:
        active = self.active()
        if not active:
            return None
        status = status if status in ("active", "paused", "completed") else "active"
        with self.db.transaction() as conn:
            conn.execute("UPDATE missions SET status=?, updated=? WHERE id=?",
                         (status, _utc(), active["id"]))
        self._event(active["id"], "status", {"status": status})
        self.db.audit(actor, "mission.status", {"mission_id": active["id"],
                                                 "status": status})
        return self.active()

    # ---- scope governance ---------------------------------------------
    def _classification(self, host: str) -> tuple[str, str]:
        try:
            return self.scope.approvals.classify(self.project_id, host)
        except Exception as exc:  # fail closed
            return ("UNCONFIGURED", f"scope classification failed closed: {exc}")

    def _ensure_asset(self, mission_id: str, host: str, kind: str) -> dict:
        host = (host or "").strip().lower()
        existing = self.db.query_one(
            "SELECT * FROM mission_assets WHERE mission_id=? AND host=?",
            (mission_id, host))
        if existing:
            return dict(existing)
        stamp = _utc()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO mission_assets(mission_id, host, kind, created, updated) "
                "VALUES(?,?,?,?,?)", (mission_id, host, kind or "host", stamp, stamp))
        row = self.db.query_one(
            "SELECT * FROM mission_assets WHERE mission_id=? AND host=?",
            (mission_id, host))
        return dict(row) if row else {}

    def _set_asset(self, asset_id: int, **fields: Any) -> None:
        fields["updated"] = _utc()
        columns = ", ".join(f"{key}=?" for key in fields)
        self.db.execute(f"UPDATE mission_assets SET {columns} WHERE id=?",
                        [*fields.values(), asset_id])

    def propose(self, entries: Iterable[Any], *, actor: str = "operator") -> dict:
        """Classify assets and decide what ZEUS may do without asking a human.

        ALLOWLISTED assets are marked ``in_scope`` immediately: the operator
        already granted them. Anything else is either blocked (denylist) or
        raised as one *pending* scope request whose human decision is the only
        thing that can widen the allowlist. No HTTP request is issued here.
        """
        mission = self.active()
        if not mission:
            mission = self.start()
        results: list[dict] = []
        pending: list[dict] = []
        for entry in hosts(entries):
            host, kind = entry["host"], entry["kind"]
            asset = self._ensure_asset(mission["id"], host, kind)
            classification, why = self._classification(host)
            if classification == "DENYLISTED":
                self._set_asset(asset["id"], status="blocked", classification=classification,
                                reason=why)
                results.append({"host": host, "status": "blocked",
                                "classification": classification, "reason": why})
                continue
            if classification == "ALLOWLISTED":
                self._set_asset(asset["id"], status="in_scope", classification=classification,
                                reason=why)
                results.append({"host": host, "status": "in_scope",
                                "classification": classification, "reason": why})
                continue
            existing_approval = str(asset.get("approval_id") or "")
            if existing_approval and self._approval_still_pending(existing_approval):
                # One decision per host in flight: re-proposing an asset that
                # already has a pending scope request must not raise a second
                # approval for the same host.
                results.append({"host": host, "status": "pending_approval",
                                "classification": classification, "reason": why,
                                "approval_id": existing_approval})
                continue
            pending.append({"asset": asset, "why": why})
            results.append({"host": host, "status": "pending_approval",
                            "classification": classification, "reason": why,
                            "approval_id": ""})

        if pending:
            targets = [item["asset"]["host"] for item in pending]
            evidence = "; ".join(f"{item['asset']['host']}: {item['why']}"
                                 for item in pending)
            request = self.scope.approvals.submit(
                project_id=self.project_id, requester=actor, category="scope",
                action=("Add to mission scope: " + ", ".join(targets[:4])
                        + (" …" if len(targets) > 4 else "")),
                target=", ".join(targets)[:200], tier="T0", reason=(
                    "Mission assets are outside the project allowlist. The "
                    "operator decides whether each host is authorised; the "
                    "denylist always wins."),
                scope="mission", evidence=evidence[:2000],
                rollback="No target state is modified by a scope request.")
            approval_id = request.id
            for item, result in zip(pending, [r for r in results
                                              if r["status"] == "pending_approval"]):
                asset = item["asset"]
                self._set_asset(asset["id"], status="pending_approval",
                                classification=result["classification"],
                                reason=item["why"], approval_id=approval_id)
                result["approval_id"] = approval_id
            self._event(mission["id"], "scope_request",
                        {"approval_id": approval_id, "targets": targets,
                         "classification": results[0]["classification"]
                         if results else ""})
            self.db.audit(actor, "mission.scope_request",
                          {"mission_id": mission["id"], "approval_id": approval_id,
                           "targets": targets})
            self._action(mission["id"],
                         f"scope request raised for {len(targets)} host(s)")
        else:
            self._action(mission["id"],
                         f"classified {len(results)} host(s) against scope")
        return {"mission_id": mission["id"], "results": results,
                "approval_id": (results and any(r["status"] == "pending_approval"
                                               for r in results)
                                and next(r["approval_id"] for r in results
                                         if r["status"] == "pending_approval")) or ""}

    # ---- self-arrangement ---------------------------------------------
    def _arrange_candidates(self) -> list[str]:
        """Every host already recorded for this project, in priority order.

        Sources: registered project assets, hosts findings were recorded
        against, and literal (non-pattern) allowlist entries. The denylist is
        never a source. This is a pure database read: no socket is opened.
        """
        raw: list[str] = []
        try:
            raw += [str(a.get("value") or "") for a in self.db.assets(
                self.project_id)]
        except Exception:
            pass
        try:
            raw += [str(f.get("asset") or "") for f in self.db.findings(limit=200)]
        except Exception:
            pass
        try:
            project = self.db.project(self.project_id)
            raw += [str(rule or "") for rule in (project.get("allow") or ())]
        except Exception:
            pass
        deny: set[str] = set()
        try:
            project = self.db.project(self.project_id)
            deny = {str(rule or "").strip().lower() for rule in (project.get("deny") or ())}
        except Exception:
            pass

        out: list[str] = []
        seen: set[str] = set()
        for value in raw:
            token = (value or "").strip()
            # Allowlist patterns are not hosts: skip CIDRs and wildcards.
            if not token or any(ch in token for ch in "/*?"):
                continue
            host = normalise_host(token) if _is_ip(token) else token.strip(".").lower()
            if not host or host in deny:
                continue
            if host not in seen:
                seen.add(host)
                out.append(host)
        return out

    def arrange(self, *, actor: str = "zeus") -> dict:
        """Self-arrange the mission from recorded state; never asks the operator.

        Running exactly once per mission start, it classifies every host the
        project already knows about. Allowlisted hosts become ``in_scope``
        because the operator already granted them when the allowlist was
        written; anything else is left alone rather than raising a scope
        request the operator never asked for. The denylist still always wins.
        """
        if self._seeded:
            return {"arranged": False, "results": []}
        self._seeded = True
        candidates = self._arrange_candidates()
        mission = self.active()
        if mission:
            known = {a["host"] for a in mission["assets"]}
            candidates = [h for h in candidates if h not in known]
        if not candidates:
            self._event(mission["id"] if mission else "",
                        "arranged", {"candidates": 0})
            return {"arranged": True, "candidates": 0, "results": []}
        # Only arrange what the operator has already authorised (allowlist) or
        # explicitly refused (denylist). Hosts outside both lists stay untouched:
        # an automatic pass never raises a scope request nobody asked for.
        keep: list[str] = []
        for host in candidates:
            classification, _why = self._classification(host)
            if classification in ("ALLOWLISTED", "DENYLISTED"):
                keep.append(host)
        if not keep:
            self._event(mission["id"], "arranged",
                        {"candidates": len(candidates), "kept": 0})
            return {"arranged": True, "candidates": len(candidates), "results": []}
        result = self.propose(keep, actor=actor)
        result["arranged"] = True
        result["candidates"] = len(candidates)
        self._event(mission["id"], "arranged",
                    {"candidates": len(candidates), "kept": len(keep)})
        self._action(mission["id"],
                     f"auto-arranged {len(keep)} recorded host(s) into scope")
        return result

    def _approval_still_pending(self, approval_id: str) -> bool:
        row = self.db.query_one("SELECT status FROM approvals WHERE id=?",
                                (approval_id,))
        return bool(row) and str(row.get("status") or "") == "PENDING"

    def reconcile(self) -> dict:
        """Apply resolved scope decisions to the mission's asset list."""
        mission = self.active()
        if not mission:
            return {"updated": 0}
        updated = 0
        for asset in mission["assets"]:
            if asset.get("status") not in ("pending_approval", "blocked"):
                continue
            approval_id = str(asset.get("approval_id") or "")
            if not approval_id:
                continue
            row = self.db.query_one("SELECT * FROM approvals WHERE id=?",
                                    (approval_id,))
            if not row:
                continue
            status = str(row.get("status") or "")
            if status == "APPROVED":
                classification, why = self._classification(asset["host"])
                self._set_asset(asset["id"], status=(
                    "in_scope" if classification == "ALLOWLISTED" else "pending_approval"),
                    classification=classification, reason=why)
                updated += 1
            elif status in ("REJECTED", "BLOCKED", "CANCELLED", "EXPIRED"):
                self._set_asset(asset["id"], status="refused",
                                classification=str(row.get("classification") or ""),
                                reason=str(row.get("comments") or status.lower()))
                updated += 1
        if updated:
            self._event(mission["id"], "scope_reconciled", {"updated": updated})
        return {"updated": updated}

    # ---- status -------------------------------------------------------
    def counts(self, mission: dict) -> dict[str, int]:
        counts: dict[str, int] = {}
        for asset in mission.get("assets", []):
            key = str(asset.get("status") or "proposed")
            counts[key] = counts.get(key, 0) + 1
        return counts

    def snapshot(self) -> dict:
        """Everything the assistant or a caller needs to render the mission."""
        mission = self.active()
        if not mission:
            return {"active": False, "revision": 0, "counts": {}, "assets": [],
                    "events": [], "next_actions": []}
        counts = self.counts(mission)
        events = mission["events"]
        revision = len(mission["assets"]) * 100 + len(events)
        return {
            "active": True,
            "id": mission["id"],
            "name": mission["name"],
            "goal": mission["goal"],
            "programme": mission["programme"],
            "programme_platform": mission["programme_platform"],
            "status": mission["status"],
            "created": mission["created"],
            "updated": mission["updated"],
            "last_action": mission.get("last_action", ""),
            "revision": revision,
            "counts": counts,
            "assets": mission["assets"],
            "events": events,
            "next_actions": self.next_actions(mission),
        }

    def next_actions(self, mission: dict) -> list[dict]:
        pending_hosts = [a["host"] for a in mission["assets"]
                         if a.get("status") == "pending_approval"]
        in_scope = [a["host"] for a in mission["assets"]
                    if a.get("status") == "in_scope"]
        actions: list[dict] = []
        if not mission["assets"]:
            actions.append({"kind": "discover", "text": (
                "No assets on record yet. ZEUS has already arranged everything "
                "the project knows about (registered assets, findings and the "
                "allowlist); add hosts to the project allowlist or register them "
                "as assets and they join the mission automatically.")})
        if pending_hosts:
            actions.append({"kind": "approval", "hosts": pending_hosts[:8], "text": (
                f"{len(pending_hosts)} host(s) await an operator scope decision in "
                f"APPROVALS: {', '.join(pending_hosts[:6])}")})
        if in_scope and not pending_hosts:
            actions.append({"kind": "plan", "hosts": in_scope[:8], "text": (
                "All identified assets are in scope. Say 'plan' or 'run' with a "
                "host to start a scoped campaign.")})
        return actions

    def progress_text(self) -> str:
        """Human-readable mission status for the assistant conversation."""
        snap = self.snapshot()
        if not snap["active"]:
            return (
                "MISSION · none active. Say 'start' and ZEUS arranges itself: it "
                "pulls every host the project already knows (registered assets, "
                "findings, allowlist) into the mission and classifies them "
                "against the project allowlist. No naming required.")
        lines = [
            f"MISSION · {snap['name']} [{snap['status']}]",
            f"Goal: {snap['goal']}",
        ]
        if snap["programme"]:
            lines.append(f"Programme: {snap['programme']}")
        counts = snap["counts"]
        if counts:
            lines.append("Assets: " + ", ".join(
                f"{count} {status}" for status, count in sorted(counts.items())))
        for asset in snap["assets"]:
            suffix = f" · approval {asset['approval_id']}" if asset.get("approval_id") else ""
            lines.append(f"- {asset['host']} · {asset['status']}{suffix}")
        for action in snap["next_actions"]:
            lines.append(f"Next: {action['text']}")
        if snap["last_action"]:
            lines.append(f"Last: {snap['last_action']}")
        return "\n".join(lines)


def _json(value: Any) -> str:
    import json
    return json.dumps(value, sort_keys=True, default=str)
