"""Durable, fail-closed planner -> intent -> worker campaigns.

The planner is deliberately deterministic: it observes explicit HTTP URLs and
may enqueue same-host links. It never interprets response text as instructions.
Every network action passes through ExecutionScope immediately before use.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

from .database import new_id, utcnow
from .dual_graph import DualGraph
from .security import BLOCK, PERMIT, PROMPT, normalise_host
from .traffic import TrafficStore

_ACTIVE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_FORBIDDEN_REQUEST_HEADERS = frozenset({
    "host", "content-length", "connection", "transfer-encoding",
    "proxy-connection", "upgrade", "te", "trailer",
})
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$")
_TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,31})\s*\}\}")
_VAR_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")


def _json(value, default):
    try:
        parsed = json.loads(value or "")
        return parsed if isinstance(parsed, type(default)) else default
    except (TypeError, ValueError):
        return default


def _row(row):
    if not row:
        return None
    out = dict(row)
    for source, target in (("params_json", "params"), ("depends_on_json", "depends_on"),
                           ("result_json", "result"), ("budget_json", "budget"),
                           ("usage_json", "usage"), ("criteria_json", "criteria")):
        if source in out:
            out[target] = _json(out[source], [] if target == "depends_on" else {})
    return out


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.links.append(value)


class _Forms(HTMLParser):
    """Collect same-page HTML forms and their fillable fields."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._current = None

    def _flush(self):
        if self._current is not None:
            self.forms.append(self._current)
            self._current = None

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        pairs = {str(k).lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._flush()
            self._current = {
                "action": pairs.get("action", ""),
                "method": (pairs.get("method") or "get").lower(),
                "enctype": (pairs.get("enctype") or "").lower(),
                "fields": [],
            }
            return
        if self._current is None or tag not in ("input", "textarea", "select"):
            return
        if tag == "input":
            kind = (pairs.get("type") or "text").lower()
            if kind in ("submit", "button", "reset", "image", "file"):
                return
            if kind in ("checkbox", "radio") and "checked" not in pairs:
                return
            value = pairs.get("value", "")
            if kind == "password" and not value:
                value = "ZeusProbe!2026"
            elif kind in ("text", "email", "search", "url", "tel", "number") and not value:
                value = "zeusprobe"
        else:
            kind = tag
            value = ""
        name = pairs.get("name", "").strip()
        if not name or len(name) > 128:
            return
        if any(f["name"] == name for f in self._current["fields"]):
            return
        if len(self._current["fields"]) >= 12:
            return
        self._current["fields"].append(
            {"name": name, "type": kind, "value": value[:512]})

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._flush()

    def close(self):
        super().close()
        self._flush()


def _same_origin_url(response_url: str, href: str) -> str:
    """Resolve ``href`` only when it stays on the exact response origin."""
    try:
        origin = urlsplit(response_url)
        url = urljoin(response_url, (href or "").split("#", 1)[0])
        parsed = urlsplit(url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.hostname != origin.hostname
                or parsed.scheme != origin.scheme
                or (parsed.port or (443 if parsed.scheme == "https" else 80))
                != (origin.port or (443 if origin.scheme == "https" else 80))):
            return ""
        # Explicit userinfo is removed before it can reach the capture store.
        clean = parsed._replace(netloc=parsed.hostname or "")
        if ":" in (parsed.hostname or ""):
            clean = clean._replace(netloc=f"[{parsed.hostname}]")
        port = parsed.port
        if port and port != (443 if parsed.scheme == "https" else 80):
            clean = clean._replace(netloc=f"{clean.netloc}:{port}")
        return clean.geturl()
    except ValueError:
        return ""


class Planner:
    """Offline planner: literal same-origin links and non-destructive form probes."""

    def initial(self, goal, target):
        return [("observe_http", target, [])]

    def follow_up(self, response_url, content_type, body, seen, remaining):
        if remaining <= 0 or "html" not in content_type.lower():
            return []
        parser = _Links()
        try:
            parser.feed(body)
        except Exception:
            return []
        result = []
        for href in parser.links:
            value = _same_origin_url(response_url, href)
            if not value:
                continue
            if value not in seen:
                seen.add(value)
                result.append(("observe_http", value, []))
                if len(result) >= remaining:
                    break
        return result

    def forms(self, response_url, content_type, body, seen, remaining):
        """Propose one bounded form submission per discovered same-origin form."""
        if remaining <= 0 or "html" not in content_type.lower():
            return []
        parser = _Forms()
        try:
            parser.feed(body or "")
            parser.close()
        except Exception:
            return []
        result = []
        for form in parser.forms:
            if form["method"] not in ("get", "post"):
                continue
            url = _same_origin_url(response_url, form["action"] or response_url)
            if not url:
                continue
            fields = {}
            for field in form["fields"]:
                fields[field["name"]] = field["value"]
            if not fields:
                continue
            method = form["method"].upper()
            key = f"form:{method}:{url}"
            if key in seen:
                continue
            seen.add(key)
            params = {"method": method, "fields": fields}
            if form["enctype"]:
                params["enctype"] = form["enctype"]
            result.append(("http_form", url, [], params))
            if len(result) >= remaining:
                break
        return result


class CampaignManager:
    """Durable queue with atomic leases, cancellation and bounded workers."""

    _runners = {}
    _runners_lock = threading.RLock()
    _controls: dict[str, dict[str, Any]] = {}

    def __init__(self, db, scope, project_id, *, planner=None, sender=None,
                 request_sender=None, body_limit=65536,
                 lease_seconds=120, engine=None):
        self.db, self.scope, self.project_id = db, scope, project_id
        self.planner = planner or Planner()
        # A model-assisted planner advertises how many model calls one campaign
        # may spend. A deterministic planner has no such budget and is never
        # budgeted, so its behaviour is unchanged.
        self.ai_plan_calls = max(0, int(getattr(self.planner, "call_budget", 0) or 0))
        self.sender = sender or self._send
        self.request_sender = request_sender or self._send_request
        # The engine that actually touches a target. When present it re-checks
        # scope and permissions immediately before execution, so an approved
        # campaign is still refused if the grant or allowlist changed meanwhile.
        self.engine = engine
        # Callbacks fired when a verified finding is recorded, so the Findings
        # Ledger refreshes itself instead of waiting for the operator to look.
        self.finding_hooks: list = []
        self.body_limit = min(65536, max(1024, int(body_limit)))
        # A claim is a lease: another worker may only recover it once it is stale.
        self.lease_seconds = max(1, int(lease_seconds))
        self.traffic = TrafficStore(db, project_id, body_limit=self.body_limit)

    @classmethod
    def _control(cls, cid: str) -> dict[str, Any]:
        """Process-wide per-campaign control flags shared across manager instances."""
        with cls._runners_lock:
            ctrl = cls._controls.get(cid)
            if ctrl is None:
                ctrl = {"pause": threading.Event(), "stop": threading.Event(),
                        "thread": None}
                cls._controls[cid] = ctrl
            return ctrl

    def create(self, goal, target, *, name="Validation campaign", max_steps=4,
               budget_seconds=60, max_attempts=2, actor="operator"):
        goal, target = str(goal).strip(), str(target).strip()
        if not goal or not target:
            raise ValueError("goal and target are required")
        # A proposed campaign is gated at creation time, not when a worker
        # happens to start: that is what puts it in front of the operator.
        classification, why = self.scope.approvals.classify(self.project_id, target)
        if classification == "DENYLISTED":
            raise PermissionError(f"blocked: {why}")
        gated = classification != "ALLOWLISTED"
        max_steps = min(32, max(1, int(max_steps)))
        budget_seconds = min(300, max(1, int(budget_seconds)))
        stamp, cid, gid, iid = utcnow(), new_id("cmp"), new_id("goal"), new_id("int")
        params = {"initial_target": target, "classification": classification}
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO campaigns(id,project_id,name,goal,status,budget_json,"
                         "usage_json,criteria_json,params_json,created,updated) "
                         "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                         (cid, self.project_id, name[:160], goal[:2000],
                          "waiting_approval" if gated else "pending",
                          json.dumps({"max_steps": max_steps, "seconds": budget_seconds}),
                          "{}", "{}", json.dumps(params), stamp, stamp))
            conn.execute("INSERT INTO campaign_goals(id,campaign_id,project_id,title,"
                         "description,status,created,updated) VALUES(?,?,?,?,?,?,?,?)",
                         (gid, cid, self.project_id, goal[:160], goal[:2000], "open", stamp, stamp))
            self._insert_intent(conn, cid, gid, iid, "observe_http", target, [],
                                max_attempts, stamp)
            self._event(conn, cid, "created", {"goal_id": gid, "intent_id": iid,
                                               "gated": gated, "reason": why}, actor)
        graph = DualGraph(self.db, self.project_id, cid)
        goal_node = graph.upsert_exploration("goal", gid, title=goal[:160], body=goal[:2000])
        intent_node = graph.upsert_exploration("intent", iid, title=f"Observe {target}",
                                               metadata={"url": target, "action": "observe_http"})
        graph.link_exploration(goal_node["id"], intent_node["id"], "spawns")
        if gated:
            # ``campaign.execute`` is the capability an approval carries. The
            # proposal is still announced under its historical name so audit
            # consumers and policies written against ``campaign.validate`` keep
            # working; it never grants anything on its own.
            decision = self.scope.authorise(
                self.project_id, target, "campaign.execute", "T0",
                requester=actor, category="campaign",
                reason="Run the proposed passive campaign", campaign_id=cid)
            self.db.audit(actor, "campaign.validate", {
                "campaign_id": cid, "target": target, "requested": "campaign.execute",
                "approval_id": decision.detail.get("approval_id") or ""})
            if decision.decision == BLOCK:
                self._set_status(cid, "stopped", decision.reason)
                raise PermissionError(decision.reason)
        return self.get(cid)

    def _insert_intent(self, conn, cid, gid, iid, action, target, dependencies, attempts, stamp,
                       params=None):
        conn.execute("INSERT INTO campaign_intents(id,campaign_id,project_id,goal_id,kind,"
                     "action,target,params_json,status,depends_on_json,dedup_key,"
                     "max_attempts,created,updated) "
                     "VALUES(?,?,?,?,?,?,?,?,'pending',?,?,?,?,?)",
                     (iid, cid, self.project_id, gid, "http", action[:80], target[:2048],
                      json.dumps(params or {}, default=str), json.dumps(dependencies), iid,
                      max(1, min(3, int(attempts))), stamp, stamp))

    def add_goal(self, campaign_id, goal, target, *, depends_on=None, max_attempts=2,
                 params=None, action="observe_http"):
        # Only the status is needed to validate the enqueue; loading the full
        # campaign here would parse every intent and attempt on each goal.
        campaign = self.db.query_one(
            "SELECT status FROM campaigns WHERE id=? AND project_id=?",
            (campaign_id, self.project_id))
        if not campaign:
            raise KeyError("campaign not found")
        if campaign["status"] not in ("pending", "completed"):
            raise ValueError("goals can only be added before start or after completion")
        if action not in ("observe_http", "http_request", "http_form"):
            raise ValueError(f"unsupported campaign action: {action}")
        dependencies = list(depends_on or [])
        if len(set(dependencies)) != len(dependencies):
            raise ValueError("duplicate dependency")
        if dependencies:
            marks = ",".join("?" for _ in dependencies)
            rows = self.db.query(f"SELECT id FROM campaign_intents WHERE campaign_id=? "
                                 f"AND id IN ({marks})", [campaign_id, *dependencies])
            if len(rows) != len(set(dependencies)):
                raise ValueError("dependency is outside this campaign")
        gid, iid, stamp = new_id("goal"), new_id("int"), utcnow()
        # Goal row, intent row, event and the two exploration nodes with their
        # lineage edge are one logical enqueue: commit them together, not in
        # five separate WAL syncs.
        with self.db.batch() as conn:
            conn.execute("INSERT INTO campaign_goals(id,campaign_id,project_id,title,description,"
                         "status,created,updated) VALUES(?,?,?,?,?,?,?,?)",
                         (gid, campaign_id, self.project_id, goal[:160], goal[:2000], "open", stamp, stamp))
            self._insert_intent(conn, campaign_id, gid, iid, action, target,
                                dependencies, max_attempts, stamp, params=params)
            self._event(conn, campaign_id, "goal_added", {"goal_id": gid}, "operator")
            graph = DualGraph(self.db, self.project_id, campaign_id)
            goal_node = graph.upsert_exploration("goal", gid, title=goal[:160])
            intent_node = graph.upsert_exploration("intent", iid,
                                                   title=f"Request {target}")
            graph.link_exploration(goal_node["id"], intent_node["id"], "spawns")
        return self.get(campaign_id)

    def get(self, campaign_id):
        campaign = _row(self.db.query_one(
            "SELECT * FROM campaigns WHERE id=? AND project_id=?", (campaign_id, self.project_id)))
        if not campaign:
            raise KeyError("campaign not found")
        campaign["intents"] = [_row(r) for r in self.db.query(
            "SELECT * FROM campaign_intents WHERE campaign_id=? ORDER BY created,rowid",
            (campaign_id,))]
        campaign["attempts"] = [_row(r) for r in self.db.query(
            "SELECT * FROM campaign_attempts WHERE campaign_id=? ORDER BY started,id", (campaign_id,))]
        return campaign

    def list(self):
        return [_row(r) for r in self.db.query(
            "SELECT * FROM campaigns WHERE project_id=? ORDER BY created DESC LIMIT 200",
            (self.project_id,))]

    def timeline(self, campaign_id):
        self.get(campaign_id)
        return [{**r, "detail": _json(r["detail_json"], {})} for r in self.db.query(
            "SELECT * FROM campaign_events WHERE campaign_id=? ORDER BY id", (campaign_id,))]

    def _event(self, conn, cid, event, detail, actor):
        conn.execute("INSERT INTO campaign_events(ts,campaign_id,event,detail_json,actor) "
                     "VALUES(?,?,?,?,?)",
                     (utcnow(), cid, event, json.dumps(detail, default=str), actor))

    def _set_status(self, cid, status, error=""):
        finished = utcnow() if status in ("completed", "failed", "stopped") else ""
        self.db.execute("UPDATE campaigns SET status=?,error=?,finished=CASE WHEN ?!='' THEN ? "
                        "ELSE finished END,updated=? WHERE id=? AND project_id=?",
                        (status, error[:1000], finished, finished, utcnow(), cid, self.project_id))
        with self.db.transaction() as conn:
            self._event(conn, cid, status, {"error": error[:1000]}, "worker")
        self._stamp_execution(cid, status, error)

    # ---- approval <-> engine handoff -----------------------------------
    def approval_for_campaign(self, cid: str):
        """The newest approval this campaign raised, or ``None``."""
        row = self.db.query_one(
            "SELECT * FROM approvals WHERE campaign_id=? AND project_id=? "
            "ORDER BY ts DESC, rowid DESC LIMIT 1", (cid, self.project_id))
        return row

    def _stamp_execution(self, cid: str, status: str, detail: str = "") -> None:
        """Publish the engine's progress on the approval the gate displays.

        The gate owns the decision; this writes the execution outcome next to it
        so the operator sees what the engine did with what they approved.
        """
        row = self.approval_for_campaign(cid)
        if not row:
            return
        mapped = {"pending": "queued", "running": "running",
                  "waiting_approval": "awaiting_approval", "paused": "paused",
                  "stopping": "stopping", "completed": "completed",
                  "failed": "failed", "stopped": "stopped"}.get(status, status)
        note = (detail or "").strip()
        if mapped in ("completed", "failed", "stopped"):
            counts = self.db.query_one(
                "SELECT COUNT(*) AS n, SUM(CASE WHEN status='succeeded' THEN 1 ELSE 0 END) AS ok "
                "FROM campaign_intents WHERE campaign_id=?", (cid,)) or {}
            intents = int(counts.get("n") or 0)
            succeeded = int(counts.get("ok") or 0)
            findings_row = self.db.query_one(
                "SELECT COUNT(*) AS n FROM findings f JOIN evidence_links l "
                "ON l.finding_id=f.id JOIN traffic_exchanges t ON t.id=l.exchange_id "
                "WHERE t.campaign_id=?", (cid,)) or {}
            findings = int(findings_row.get("n") or 0)
            summary = f"{succeeded}/{intents} steps verified, {findings} finding(s) recorded"
            note = f"{note} · {summary}" if note else summary
        try:
            self.scope.approvals.record_execution(row["id"], mapped, note)
        except Exception:
            # The approval row is the gate's ledger; losing the status note must
            # never abort an execution that is otherwise healthy.
            pass

    def _planned_hosts_allowed(self, host: str) -> bool:
        """Whether a planner may propose this host beyond the campaign target.

        Fail-closed: no approval engine, no project, a denylist hit or any error
        all mean "no". Only a positively allowlisted host is accepted, and the
        worker still raises its own per-host approval before touching it.
        """
        try:
            approvals = getattr(self.scope, "approvals", None)
            if approvals is None:
                return False
            return bool(approvals.within_allowlist(self.project_id, host, None, self.db))
        except Exception:
            return False

    def _plan_extra(self, cid: str, campaign: dict, target: str, seen: set,
                    *, remaining: int, observations: list[dict]) -> list[tuple]:
        """Ask a model-assisted planner for extra steps; never fail the campaign.

        Runs in the campaign worker thread only. A planner that is unavailable,
        slow, or answers with something policy forbids simply contributes
        nothing, leaving the deterministic plan exactly as it was.
        """
        plan = getattr(self.planner, "plan_http", None) or getattr(self.planner, "plan", None)
        if not callable(plan) or remaining <= 0:
            return []
        try:
            steps = plan(goal=campaign.get("goal") or "", target=target,
                         seen=tuple(seen), observations=observations,
                         remaining=remaining, permit_host=self._planned_hosts_allowed)
        except Exception as exc:
            try:
                self.db.audit("agent:planner", "campaign.plan.failed",
                              {"campaign_id": cid,
                               "error": f"{type(exc).__name__}: {exc}"[:300]})
            except Exception:
                pass
            return []
        accepted: list[tuple] = []
        for step in steps or []:
            if len(step) == 4:
                action, url, dependencies, params = step
            elif len(step) == 3:
                action, url, dependencies = step
                params = {}
            else:
                continue
            action = str(action or "")
            if action not in ("observe_http", "http_request") or not url:
                continue
            params = dict(params or {})
            if action == "observe_http":
                if url in seen:
                    continue
                seen.add(url)
            else:
                method = str(params.get("method") or "GET").upper()
                if method not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                params["method"] = method
                key = f"http_request:{method}:{url}"
                if key in seen:
                    continue
                seen.add(key)
            accepted.append((action, url, list(dependencies or []), params))
            if len(accepted) >= remaining:
                break
        if accepted:
            try:
                with self.db.transaction() as conn:
                    self._event(conn, cid, "planned",
                                {"steps": [url for _a, url, _d, _p in accepted],
                                 "by": "ai-planner"}, "agent:planner")
            except Exception:
                pass
        return accepted

    def _ensure_approval(self, cid: str, host: str) -> dict | None:
        """Reuse the campaign's own decision, or raise one exactly once.

        Called before a worker waits, so a campaign created earlier, or whose
        worker died before the human answered, resumes against the same request
        instead of raising a second one. A request that was decided *against*
        is never re-raised: the campaign stops, because a human already said no.
        """
        row = self.approval_for_campaign(cid)
        if row is not None:
            status = str(row.get("status") or "")
            if status in ("PENDING", "APPROVED"):
                return {"id": row["id"], "status": status,
                        "target": host,
                        "reviewer": row.get("reviewer") or "",
                        "comments": row.get("comments") or ""}
            if status in ("REJECTED", "CANCELLED", "EXPIRED", "BLOCKED"):
                # A reversed grant must stop the work, not quietly raise a new
                # request it never asked for. This is the "orphaned campaign"
                # path: parked at waiting_approval after its grant was withdrawn.
                self._finish_intents(cid, "stopped")
                self._set_status(cid, "stopped",
                                 f"approval {status.lower()} for this campaign; not re-raised")
                return None
        decision = self.scope.authorise(
            self.project_id, host, "campaign.execute", "T0",
            requester="agent:campaign", category="campaign",
            reason="Run approved passive campaign", campaign_id=cid)
        approval_id = decision.detail.get("approval_id") or ""
        if decision.decision == BLOCK:
            self._stamp_execution(cid, "blocked", decision.reason)
            self._set_status(cid, "stopped", decision.reason)
            return None
        if decision.decision == PERMIT and not approval_id:
            # Allowlisted target: no human gate is involved, nothing to record.
            return {"id": "", "status": "APPROVED", "target": host,
                    "reviewer": "policy", "comments": decision.reason}
        return {"id": approval_id, "status": "PENDING", "target": host,
                "reviewer": "", "comments": ""}

    def _grant_for(self, cid: str, host: str, *, campaign_granted: bool,
                   tier: str = "T0", action: str = "observe_http") -> dict:
        """The grant covering one host/action tier.

        A human who approves the campaign's target has approved following it
        within the session for low-risk (T0/T1) work. Same-host links inherit
        that grant; any other host needs its own decision, raised at most once
        per host per campaign. Intrusive T2+ requests are never inherited from
        the campaign grant: each needs its own explicit approval.
        """
        if tier in ("T0", "T1") and campaign_granted:
            row = self.approval_for_campaign(cid)
            return {"id": row["id"] if row else "", "status": "APPROVED",
                    "target": host, "reviewer": "", "comments": ""}
        if tier in ("T0", "T1"):
            row = self._approval_for_host(cid, host)
        else:
            row = self._approval_for_host(cid, host, action=action, tier=tier)
        if row is not None:
            status = str(row.get("status") or "")
            if status in ("PENDING", "APPROVED", "REJECTED", "CANCELLED", "EXPIRED"):
                return {"id": row["id"], "status": status, "target": host,
                        "reviewer": row.get("reviewer") or "",
                        "comments": row.get("comments") or ""}
        decision = self.scope.authorise(
            self.project_id, host, action, tier, requester="agent:campaign",
            category="campaign",
            reason=("Bounded active HTTP request" if tier not in ("T0", "T1")
                    else "Bounded HTTP observation"), campaign_id=cid)
        approval_id = decision.detail.get("approval_id") or ""
        if decision.decision == BLOCK:
            return {"id": approval_id, "status": "BLOCKED", "target": host,
                    "reviewer": "", "comments": decision.reason}
        if (decision.decision == PROMPT and not approval_id
                and not self.scope.approvals.within_allowlist(
                    self.project_id, host, None, self.db)):
            # A host that is out of scope and has no decision at all is a denial,
            # not a cancel: the goal could not run, so it failed.
            return {"id": "", "status": "REJECTED", "target": host,
                    "reviewer": "", "comments": decision.reason}
        if decision.decision == PERMIT and not approval_id:
            return {"id": "", "status": "APPROVED", "target": host,
                    "reviewer": "policy", "comments": decision.reason}
        return {"id": approval_id, "status": "PENDING", "target": host,
                "reviewer": "", "comments": ""}

    def _approval_for_host(self, cid: str, host: str, action: str | None = None,
                           tier: str | None = None):
        """The newest matching approval this campaign raised for this host."""
        rows = self.db.query(
            "SELECT * FROM approvals WHERE campaign_id=? AND project_id=? "
            "ORDER BY ts DESC, rowid DESC", (cid, self.project_id))
        for row in rows:
            if normalise_host(row.get("target") or "") != host:
                continue
            if action is not None and str(row.get("action") or "") != action:
                continue
            if tier is not None and str(row.get("tier") or "") != tier:
                continue
            return row
        return None

    def _verify_grant(self, approval: dict, target: str) -> tuple[bool, str]:
        """Re-check a human grant against the engine's scope at execution time."""
        approval_id = approval.get("id") or ""
        if not approval_id:
            return True, "policy permit"
        if str(approval.get("status")) != "APPROVED":
            return False, f"approval is {approval.get('status')}"
        return self.scope.verify_grant(approval_id, self.project_id, target)


    def dispatch(self, request) -> dict:
        """Act on a decision that arrived while no worker was listening.

        This is the gate's route into the engine: an approval taken in the
        APPROVALS workspace resumes the campaign it authorised, and a rejection
        stops it. Returns what happened so the interface can report it honestly.
        """
        cid = str(getattr(request, "campaign_id", "") or "")
        status = str(getattr(request, "status", "") or "")
        if not cid:
            # Not every approval belongs to a campaign: desktop control raises a
            # request per gated call and its waiting caller consumes the verdict
            # itself. Saying "handled" here would claim work that never happened.
            return {"handled": False,
                    "detail": "no campaign is attached to this request"}
        try:
            campaign = self.get(cid)
        except KeyError:
            return {"handled": False, "detail": f"campaign {cid} no longer exists"}
        terminal = campaign["status"] in ("completed", "failed", "stopped")
        if status == "APPROVED":
            if terminal:
                return {"handled": True,
                        "detail": f"campaign {cid} already {campaign['status']}"}
            live = self._control(cid).get("thread")
            if live is not None and live.is_alive():
                return {"handled": True, "detail": f"campaign {cid} already running"}
            self.start(cid)
            return {"handled": True, "detail": f"campaign {cid} handed to the engine"}
        if status in ("REJECTED", "CANCELLED", "EXPIRED", "BLOCKED"):
            if not terminal:
                self._finish_intents(cid, "stopped")
                self._set_status(cid, "stopped",
                                 f"approval {status.lower()} by "
                                 f"{getattr(request, 'reviewer', '') or 'system'}")
            return {"handled": True, "detail": f"campaign {cid} not executed ({status.lower()})"}
        return {"handled": False, "detail": f"approval is {status or 'unknown'}"}

    def start(self, campaign_id, *, wait=False):
        ctrl = self._control(campaign_id)
        with self._runners_lock:
            campaign = self.get(campaign_id)
            # ``waiting_approval`` is resumable on purpose: the decision may have
            # arrived while no worker was alive (app restart, gate used later),
            # and the approved work still has to reach the engine.
            if campaign["status"] not in ("pending", "paused", "waiting_approval"):
                raise ValueError(f"campaign is {campaign['status']}")
            live = ctrl.get("thread")
            if live is not None and live.is_alive():
                if campaign["status"] == "paused":
                    # The paused worker is still unwinding the request it had in
                    # flight. Resume means: let that worker continue. Clearing the
                    # pause gate here is enough; a second worker would race it.
                    ctrl["pause"].clear()
                    self._set_status(campaign_id, "running")
                    # the worker may finish between is_alive() and the unlock;
                    # waiting on it is always safe (join on a dead thread returns)
                    worker = live
                else:
                    raise ValueError("campaign worker is already running")
            else:
                ctrl["pause"].clear()
                ctrl["stop"].clear()
                self._set_status(campaign_id, "running")
                worker = threading.Thread(target=self._run_guarded, args=(campaign_id,),
                                          name=f"zeus-campaign-{campaign_id}", daemon=True)
                ctrl["thread"] = worker
                self._runners[campaign_id] = self
                worker.start()
        if wait:
            worker.join()
        return self.get(campaign_id)

    def run(self, campaign_id):
        self.start(campaign_id, wait=True)
        return self.get(campaign_id)

    def pause(self, campaign_id):
        ctrl = self._control(campaign_id)
        current = self.get(campaign_id)
        ctrl["pause"].set()
        if current["status"] in ("pending", "running", "waiting_approval"):
            self._set_status(campaign_id, "paused")

    def resume(self, campaign_id):
        return self.start(campaign_id)

    def stop(self, campaign_id, *, wait=False):
        self.get(campaign_id)
        ctrl = self._control(campaign_id)
        ctrl["stop"].set()
        current = self.get(campaign_id)
        thread = ctrl.get("thread")
        alive = thread is not None and thread.is_alive()
        if current["status"] in ("running", "waiting_approval", "paused", "pending"):
            if not alive:
                # Paused/pending campaigns have no worker left to observe the flag.
                self._finish_intents(campaign_id, "stopped")
                self._set_status(campaign_id, "stopped")
            else:
                self._set_status(campaign_id, "stopping")
        if wait and alive and thread is not threading.current_thread():
            thread.join(timeout=3.0)
        return self.get(campaign_id)

    def _run_guarded(self, cid):
        try:
            self._run(cid)
        except Exception as exc:
            self._set_status(cid, "failed", f"{type(exc).__name__}: {exc}")

    def _claim(self, cid, worker):
        """Atomically lease one ready intent; only stale leases are recovered first."""
        with self.db.lock:
            conn = self.db.conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                cutoff = (datetime.now(timezone.utc)
                          - timedelta(seconds=self.lease_seconds)).isoformat(timespec="seconds")
                # Recovering every 'running' row would let two concurrent workers
                # claim the same intent, so only empty or expired leases return to
                # the queue.
                conn.execute("UPDATE campaign_intents SET status='pending',claimed_by='',"
                             "claimed_at='' WHERE campaign_id=? AND status='running' "
                             "AND (claimed_at='' OR claimed_at<?)", (cid, cutoff))
                rows = conn.execute("SELECT * FROM campaign_intents WHERE campaign_id=? "
                                    "AND status='pending' ORDER BY created,rowid", (cid,)).fetchall()
                selected = None
                for row in rows:
                    dependencies = _json(row["depends_on_json"], [])
                    if dependencies:
                        marks = ",".join("?" for _ in dependencies)
                        done = conn.execute(f"SELECT COUNT(*) AS n FROM campaign_intents "
                                            f"WHERE campaign_id=? AND status='succeeded' "
                                            f"AND id IN ({marks})", [cid, *dependencies]).fetchone()["n"]
                        if done != len(dependencies):
                            continue
                    selected = row
                    break
                if selected is None:
                    conn.commit()
                    return None
                stamp = utcnow()
                cur = conn.execute("UPDATE campaign_intents SET status='running',claimed_by=?,"
                                   "claimed_at=?,attempts=attempts+1,updated=? WHERE id=? "
                                   "AND status='pending' AND attempts<max_attempts",
                                   (worker, stamp, stamp, selected["id"]))
                if cur.rowcount != 1:
                    conn.rollback()
                    return None
                self._event(conn, cid, "claimed", {"intent_id": selected["id"], "worker": worker}, worker)
                conn.commit()
                return _row(self.db.query_one("SELECT * FROM campaign_intents WHERE id=?", (selected["id"],)))
            except Exception:
                conn.rollback()
                raise

    def _run(self, cid):
        ctrl = self._control(cid)
        pause, stop = ctrl["pause"], ctrl["stop"]
        campaign = self.get(cid)
        budget = campaign["budget"]
        deadline = time.monotonic() + int(budget.get("seconds", 60))
        target = campaign.get("target") or campaign["params"].get("initial_target", "")
        host = normalise_host(target)
        # This is the handoff: the campaign's own approval is reused when it
        # exists, so a decision taken in the gate always reaches the engine.
        approval = self._ensure_approval(cid, host)
        if approval is None:
            return
        granted_target = ""
        if approval["status"] == "PENDING":
            self._set_status(cid, "waiting_approval")
            approval_id = approval["id"]
            while approval["status"] == "PENDING" and not stop.is_set():
                if time.monotonic() >= deadline:
                    self.scope.approvals.cancel(approval_id, "agent:campaign:budget")
                    self._set_status(cid, "stopped", "campaign budget exhausted")
                    return
                time.sleep(0.05)
                # Poll the stored status: approvals.wait(id, 0) would expire the
                # request it is supposed to be waiting for.
                current = self.scope.approvals.get(approval_id)
                if current is None:
                    self._set_status(cid, "failed", "approval disappeared")
                    return
                if current.status != "PENDING":
                    approval = {"id": current.id, "status": current.status,
                                "target": current.target or target,
                                "reviewer": current.reviewer,
                                "comments": current.comments}
            if stop.is_set():
                self.scope.approvals.cancel(approval_id, "agent:campaign:cancelled")
        if stop.is_set():
            self._finish_intents(cid, "stopped")
            self._set_status(cid, "stopped")
            return
        if approval["status"] != "APPROVED":
            self._finish_intents(cid, "stopped")
            self._set_status(cid, "stopped",
                             approval.get("comments") or "campaign not approved")
            return
        # Item 4 of the integration contract: the engine re-validates the grant
        # against the project allowlist and the recorded decision before it runs.
        allowed, why = self._verify_grant(approval, approval["target"] or target)
        if not allowed:
            self._finish_intents(cid, "stopped")
            self._set_status(cid, "failed", f"approval refused at execution time: {why}")
            return
        granted_target = approval["target"] or target
        self._set_status(cid, "running")
        worker = f"worker-{uuid.uuid4().hex[:12]}"
        seen = {i["target"] for i in campaign["intents"]}
        used = 0
        ai_calls = 0
        while used < int(budget.get("max_steps", 4)):
            if stop.is_set() or time.monotonic() >= deadline:
                self._finish_intents(cid, "stopped")
                self._set_status(cid, "stopped", "cancelled or budget exhausted")
                return
            if pause.is_set():
                self._set_status(cid, "paused")
                return
            intent = self._claim(cid, worker)
            if intent is None:
                self._set_status(cid, "completed")
                return
            # A follow-up host is adjudicated once per campaign: the first time
            # it needs a human, it raises exactly one request and the worker
            # waits for that answer instead of re-raising on every revision.
            intent_host = normalise_host(intent["target"])
            intent_tier = self._intent_tier(intent)
            grant = self._grant_for(cid, intent_host,
                                    campaign_granted=intent["target"] == granted_target,
                                    tier=intent_tier, action=intent["action"])
            if grant["status"] in ("REJECTED", "CANCELLED", "EXPIRED", "BLOCKED"):
                self._fail_intent(intent, worker, "scope denied: "
                                  f"approval {grant['status'].lower()} for {intent_host}",
                                  retryable=False)
                self._finish_intents(cid, "stopped")
                self._set_status(cid, "failed",
                                 f"{intent_host} was not approved; campaign stopped")
                return
            if grant["status"] == "PENDING":
                self._set_status(cid, "waiting_approval")
                approval_id = grant["id"]
                while grant["status"] == "PENDING" and not stop.is_set():
                    if time.monotonic() >= deadline:
                        self.scope.approvals.cancel(approval_id, "agent:campaign:budget")
                        self._finish_intents(cid, "stopped")
                        self._set_status(cid, "stopped", "campaign budget exhausted")
                        return
                    # Never spin: this loop must yield like the campaign loop does.
                    time.sleep(0.05)
                    current = self.scope.approvals.get(approval_id)
                    if current is None:
                        grant = {"id": approval_id, "status": "CANCELLED",
                                 "target": intent_host}
                    elif current.status != "PENDING":
                        grant = {"id": current.id, "status": current.status,
                                 "target": current.target or intent_host,
                                 "reviewer": current.reviewer,
                                 "comments": current.comments}
                if stop.is_set():
                    self.scope.approvals.cancel(approval_id, "agent:campaign:cancelled")
                    self._finish_intents(cid, "stopped")
                    self._set_status(cid, "stopped")
                    return
                if grant["status"] != "APPROVED":
                    self._fail_intent(intent, worker, "scope denied: "
                                      f"{intent_host} {grant['status'].lower()}",
                                      retryable=False)
                    self._finish_intents(cid, "stopped")
                    self._set_status(cid, "failed",
                                     grant.get("comments") or
                                     f"{intent_host} was not approved")
                    return
                self._set_status(cid, "running")
            used += 1
            try:
                result = self._execute(intent, worker, grant)
                remaining_steps = int(budget.get("max_steps", 4)) - used
                next_steps = [(a, u, d, {}) for a, u, d in self.planner.follow_up(
                    result["url"], result["content_type"], result["body"], seen,
                    remaining_steps)]
                forms = getattr(self.planner, "forms", None)
                if callable(forms) and len(next_steps) < remaining_steps:
                    next_steps.extend(forms(
                        result["url"], result["content_type"], result["body"], seen,
                        remaining_steps - len(next_steps)))
                # A model-assisted planner may add paths the literal link walker
                # cannot judge. Every proposed URL is re-validated here and then
                # again by ExecutionScope when this worker executes it.
                if ai_calls < self.ai_plan_calls:
                    extra = self._plan_extra(
                        cid, campaign, target, seen,
                        remaining=max(0, remaining_steps - len(next_steps)),
                        observations=[{"url": result["url"],
                                       "status": result["status"]}])
                    if extra:
                        ai_calls += 1
                    next_steps.extend(extra)
                for action, target_url, dependencies, params in next_steps:
                    self._enqueue(cid, intent["goal_id"], action, target_url,
                                  [intent["id"]], params)
                stamp = utcnow()
                with self.db.transaction() as conn:
                    conn.execute("UPDATE campaign_intents SET status='succeeded',result_json=?,"
                                 "claimed_by='',claimed_at='',"
                                 "started=COALESCE(NULLIF(started,''),?),finished=?,updated=? "
                                 "WHERE id=?",
                                 (json.dumps({k: v for k, v in result.items() if k != "body"}),
                                  stamp, stamp, stamp, intent["id"]))
                    self._event(conn, cid, "succeeded",
                                {"intent_id": intent["id"], "status": result["status"]}, worker)
            except Exception as exc:
                self._fail_intent(intent, worker, f"{type(exc).__name__}: {exc}")
                refreshed = self.db.query_one("SELECT status FROM campaign_intents WHERE id=?", (intent["id"],))
                if refreshed and refreshed["status"] == "failed":
                    self._set_status(cid, "failed", intent["error"] or "worker failed")
                    return
        pending = self.db.query_one("SELECT COUNT(*) AS n FROM campaign_intents WHERE campaign_id=? "
                                    "AND status='pending'", (cid,))["n"]
        if not pending:
            self._set_status(cid, "completed")
            return
        self._finish_intents(cid, "stopped")
        self._set_status(cid, "stopped", "campaign step budget exhausted")

    @staticmethod
    def _intent_tier(intent) -> str:
        action = str(intent.get("action") or "").lower()
        params = intent.get("params") or {}
        if action == "observe_http":
            return "T0"
        if action in ("http_request", "http_form"):
            method = str(params.get("method") or
                         ("POST" if action == "http_form" else "GET")).upper()
            if method in ("GET", "HEAD", "OPTIONS"):
                return "T1"
            return "T2"
        return "T1"

    def _variables(self, intent) -> dict[str, str]:
        """Collect values extracted by ancestor intents of this campaign."""
        variables: dict[str, str] = {}
        seen_ids: set[str] = set()

        def walk(intent_id: str, depth: int) -> None:
            if depth > 16 or intent_id in seen_ids:
                return
            seen_ids.add(intent_id)
            row = self.db.query_one(
                "SELECT depends_on_json,result_json FROM campaign_intents "
                "WHERE id=? AND campaign_id=?",
                (intent_id, intent["campaign_id"]))
            if not row:
                return
            for dependency in _json(row.get("depends_on_json"), []):
                walk(str(dependency), depth + 1)
            result = _json(row.get("result_json"), {})
            extracted = result.get("extracted") if isinstance(result, dict) else None
            if isinstance(extracted, dict):
                for key, value in extracted.items():
                    if _VAR_NAME.match(str(key)) and value is not None:
                        variables[str(key)] = str(value)[:512]

        for dependency in (intent.get("depends_on") or []):
            walk(str(dependency), 0)
        return variables

    @staticmethod
    def _render(value, variables: dict[str, str]):
        if isinstance(value, str):
            return _TEMPLATE_RE.sub(
                lambda match: str(variables.get(match.group(1), match.group(0))),
                value)
        if isinstance(value, dict):
            return {str(k): CampaignManager._render(v, variables)
                    for k, v in value.items()}
        if isinstance(value, list):
            return [CampaignManager._render(item, variables) for item in value]
        return value

    def _format_request(self, intent, variables: dict[str, str]):
        """Build one bounded HTTP request from an intent and its state variables."""
        action = str(intent.get("action") or "")
        params = dict(intent.get("params") or {})
        target = self._render(str(intent.get("target") or ""), variables)
        method = str(params.get("method") or
                     ("POST" if action == "http_form" else "GET")).upper()
        if method not in _ACTIVE_METHODS:
            raise ValueError(f"unsupported HTTP method {method!r}")
        body: bytes = b""
        headers: dict[str, str] = {}
        content_type = str(params.get("content_type") or "")
        raw_headers = params.get("headers")
        if isinstance(raw_headers, dict):
            for key, value in list(raw_headers.items())[:16]:
                name = str(key or "").strip()
                if (not _HEADER_NAME.match(name)
                        or name.lower() in _FORBIDDEN_REQUEST_HEADERS):
                    raise ValueError(f"forbidden or invalid header {name!r}")
                text = self._render(str(value), variables)
                if any(c in text for c in "\r\n"):
                    raise ValueError(f"header {name!r} contains a line break")
                headers[name] = text[:2048]
        if action == "http_form":
            fields = params.get("fields") or {}
            if not isinstance(fields, dict) or len(fields) > 32:
                raise ValueError("form fields must be a dict of at most 32 entries")
            encoded = urlencode({str(k): str(self._render(v, variables))
                                 for k, v in fields.items()})
            if method == "GET":
                target += ("&" if "?" in target else "?") + encoded
            else:
                body = encoded.encode("utf-8")
                headers.setdefault("Content-Type",
                                   "application/x-www-form-urlencoded")
        elif action in ("observe_http", "http_request"):
            query = params.get("params")
            if isinstance(query, dict) and query:
                encoded = urlencode({str(k): str(self._render(v, variables))
                                     for k, v in list(query.items())[:32]})
                target += ("&" if "?" in target else "?") + encoded
            raw_body = params.get("body")
            if raw_body is None and isinstance(params.get("json"), (dict, list)):
                raw_body = json.dumps(
                    self._render(params["json"], variables), separators=(",", ":"))
                content_type = content_type or "application/json"
            if isinstance(raw_body, (dict, list)):
                raw_body = json.dumps(self._render(raw_body, variables),
                                      separators=(",", ":"))
                content_type = content_type or "application/json"
            if raw_body is not None:
                body = self._render(str(raw_body), variables).encode("utf-8")[:self.body_limit]
        else:
            raise ValueError(f"unsupported campaign action {action!r}")
        if content_type:
            if any(c in content_type for c in "\r\n"):
                raise ValueError("content_type contains a line break")
            headers.setdefault("Content-Type", content_type[:128])
        if len(body) > self.body_limit:
            raise ValueError("request body exceeds the campaign body limit")
        # A template may only change the path/query on the already-approved
        # origin. A captured value that rewrites the host is refused outright.
        try:
            original = urlsplit(str(intent.get("target") or ""))
            rendered = urlsplit(target)
        except ValueError as exc:
            raise ValueError(f"invalid request URL: {exc}") from exc
        if (rendered.scheme not in ("http", "https") or not rendered.hostname
                or "@" in rendered.netloc):
            raise ValueError("request URL must be a plain http(s) URL")
        original_port = original.port or (443 if original.scheme == "https" else 80)
        rendered_port = rendered.port or (443 if rendered.scheme == "https" else 80)
        if ((rendered.scheme != original.scheme
             or rendered.hostname != original.hostname
             or rendered_port != original_port)):
            raise ValueError("rendered URL left the approved origin")
        return method, target, headers, body

    @staticmethod
    def _extract_variables(intent, raw, text: str) -> dict[str, str]:
        """Extract bounded state variables (headers/cookies/JSON/regex)."""
        params = intent.get("params") or {}
        specs = params.get("extract")
        if not isinstance(specs, dict) or not specs:
            return {}
        headers = {str(k).lower(): str(v)
                   for k, v in (raw.get("headers") or {}).items()}
        set_cookies = list(raw.get("set_cookies") or [])
        if not set_cookies and headers.get("set-cookie"):
            set_cookies = [headers["set-cookie"]]
        parsed_json = None
        out: dict[str, str] = {}
        for name, spec in list(specs.items())[:8]:
            if not _VAR_NAME.match(str(name)):
                continue
            if isinstance(spec, str):
                spec = {"header": spec}
            if not isinstance(spec, dict):
                continue
            value = ""
            try:
                if spec.get("header"):
                    value = headers.get(str(spec["header"]).lower(), "")
                elif spec.get("cookie"):
                    wanted = str(spec["cookie"])
                    for item in set_cookies:
                        for part in str(item).split(";"):
                            key, _sep, val = part.strip().partition("=")
                            if key == wanted:
                                value = val
                                break
                        if value:
                            break
                elif spec.get("json"):
                    if parsed_json is None:
                        parsed_json = json.loads(text)
                    current = parsed_json
                    for part in str(spec["json"]).split("."):
                        if isinstance(current, dict):
                            current = current.get(part)
                        elif isinstance(current, list) and part.isdigit():
                            current = current[int(part)]
                        else:
                            current = None
                            break
                    if current is not None:
                        value = (current if isinstance(current, str)
                                 else json.dumps(current, separators=(",", ":")))
                elif spec.get("regex"):
                    source = (text if str(spec.get("source") or "body") == "body"
                              else "\n".join(f"{k}: {v}" for k, v in headers.items()))
                    match = re.search(str(spec["regex"]), source)
                    if match:
                        try:
                            group = int(spec.get("group", 1))
                        except (TypeError, ValueError):
                            group = 1
                        if group == 0:
                            value = match.group(0)
                        elif group <= (match.lastindex or 0):
                            value = match.group(group)
                elif spec.get("status"):
                    value = str(raw.get("status", ""))
            except Exception:
                value = ""
            if value:
                out[str(name)] = str(value)[:512]
        return out

    @staticmethod
    def _send_request(url, timeout, body_limit, method="GET", headers=None, body=b""):
        merged = {"User-Agent": "ZEUS/10 validation"}
        for key, value in (headers or {}).items():
            if str(key).lower() != "user-agent":
                merged[str(key)] = str(value)
        request = urllib.request.Request(
            url, data=(body or None), headers=merged, method=method.upper())

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(_NoRedirect)

        def _response(response, status):
            return {"url": response.geturl(), "status": int(status),
                    "method": method.upper(),
                    "headers": dict(response.headers.items()),
                    "set_cookies": response.headers.get_all("Set-Cookie") or [],
                    "body_bytes": response.read(body_limit + 1)}

        try:
            with opener.open(request, timeout=timeout) as response:
                return _response(response, response.status)
        except urllib.error.HTTPError as response:
            # HTTP errors are valid observations, not transport failures.
            with response:
                return _response(response, response.code)

    @staticmethod
    def _send(url, timeout, body_limit):
        return CampaignManager._send_request(url, timeout, body_limit, method="GET")

    def _execute(self, intent, worker, approval=None):
        # Scope and permissions are re-checked by the engine immediately before
        # the target is touched, not merely when the campaign was approved.
        self._guard_intent(intent, approval)
        started = datetime.now(timezone.utc)
        variables = self._variables(intent)
        method, url, req_headers, req_body = self._format_request(intent, variables)
        timeout = min(5.0, max(0.1, 5.0))
        if (intent["action"] == "observe_http" and method == "GET"
                and not req_body and not req_headers):
            raw = self.sender(url, timeout, self.body_limit + 1)
        else:
            raw = self.request_sender(
                url, timeout, self.body_limit + 1,
                method=method, headers=req_headers, body=req_body)
        body = raw["body_bytes"]
        truncated = len(body) > self.body_limit
        body = body[:self.body_limit]
        text = body.decode("utf-8", "replace")
        finished = datetime.now(timezone.utc)
        headers = dict(raw.get("headers") or {})
        content_type = next((str(v) for k, v in headers.items()
                             if str(k).lower() == "content-type"), "")
        actual_method = str(raw.get("method") or method).upper()
        request_headers = {"User-Agent": "ZEUS/10 validation", **req_headers}
        if req_body and not any(str(k).lower() == "content-type"
                                for k in request_headers):
            request_headers["Content-Type"] = "application/octet-stream"
        attempt_id = new_id("att")
        exchange = self.traffic.record(actual_method, raw["url"],
            status=raw["status"], request_headers=request_headers,
            request_body=req_body or b"", response_headers=headers,
            response_body=body, campaign_id=intent["campaign_id"],
            intent_id=intent["id"], source="campaign", started=started.isoformat(),
            finished=finished.isoformat(), duration_ms=(finished-started).total_seconds()*1000)
        self.db.execute("INSERT INTO campaign_attempts(id,campaign_id,intent_id,attempt_no,worker_id,"
                        "status,output_json,started,finished,duration_ms) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (attempt_id, intent["campaign_id"], intent["id"], intent["attempts"],
                         worker, "succeeded", json.dumps({"exchange_id": exchange["id"]}),
                         started.isoformat(), finished.isoformat(),
                         (finished-started).total_seconds()*1000))
        result = {"url": raw["url"], "status": raw["status"],
                  "method": actual_method,
                  "content_type": content_type,
                  "body": text, "exchange_id": exchange["id"],
                  "truncated": truncated}
        extracted = self._extract_variables(intent, raw, text)
        if extracted:
            result["extracted"] = extracted
        # A recorded exchange is the evidence: only now can a finding be called
        # verified, and only verified results may reach the ledger or a report.
        finding_ids = self._capture_findings(intent, exchange, result, raw)
        if finding_ids:
            result["finding_id"] = finding_ids[0]
            result["finding_ids"] = finding_ids
            for finding_id in finding_ids:
                # The ledger must not stay stale while the engine is producing it.
                self._announce_finding(finding_id)
        return result

    def _announce_finding(self, finding_id: str) -> None:
        """Tell the interface a new verified finding exists."""
        self.db.audit("agent:campaign", "finding.available", {"id": finding_id})
        for callback in list(getattr(self, "finding_hooks", ()) or ()):
            try:
                callback(finding_id)
            except Exception:
                # A UI callback must never abort an execution.
                pass

    def _guard_intent(self, intent, approval=None) -> None:
        """Refuse the request unless scope and tier approval still allow it.

        T0/T1 work may use the allowlist or a live grant for this host. A T2+
        active request always needs its own APPROVED grant (or an explicit
        auto-approval policy evaluated here), even on an allowlisted host.
        """
        from .security import ScopeDenied

        host = normalise_host(intent["target"])
        if self.engine is not None and self.engine.scope is None:
            raise ScopeDenied(f"{host}: no execution scope is installed")
        try:
            classification, why = self.scope.approvals.classify(self.project_id, host)
        except Exception as exc:
            raise ScopeDenied(f"{host}: scope check failed closed: {exc}") from exc
        if classification == "DENYLISTED":
            raise ScopeDenied(f"{host}: blocked: {why}; a denylist always wins")
        tier = self._intent_tier(intent)
        if tier in ("T0", "T1"):
            allowed = self.scope.approvals.within_allowlist(
                self.project_id, host, None, self.db)
            if not allowed and approval and approval.get("id"):
                allowed, why = self.scope.verify_grant(
                    approval["id"], self.project_id, host)
                if not allowed:
                    raise ScopeDenied(f"{host}: approval no longer valid ({why})")
            if not allowed:
                raise ScopeDenied(f"{host}: not covered by the allowlist or an approval")
            return
        if not approval or approval.get("status") != "APPROVED":
            raise ScopeDenied(f"{host}: {tier} request requires explicit approval")
        if approval.get("id"):
            allowed, why = self.scope.verify_grant(
                approval["id"], self.project_id, host)
            if not allowed:
                raise ScopeDenied(f"{host}: approval no longer valid ({why})")
            return
        evaluation = self.scope.approvals.evaluate(
            self.project_id, host, tier, "campaign", None, "agent:campaign",
            intent["action"])
        if evaluation.decision != PERMIT:
            raise ScopeDenied(f"{host}: {tier} request requires explicit approval")

    def _record_campaign_finding(self, host: str, title: str, severity: str,
                                 confidence: float, description: str, evidence: str,
                                 exchange: dict, status: int,
                                 campaign_id: str) -> str:
        existing = self.db.query_one(
            "SELECT id FROM findings WHERE project_id=? AND asset=? AND title=? LIMIT 1",
            (self.project_id, host, title))
        if existing:
            return str(existing["id"])
        finding_id = self.db.add_finding(
            asset=host, title=title, severity=severity, confidence=confidence,
            description=description, evidence=evidence, project_id=self.project_id,
            verification="verified")
        try:
            self.traffic.link_evidence(finding_id, exchange["id"], excerpt=evidence[:300],
                                       relation="observed_in")
        except Exception:
            # The finding itself is durable; a missing link must not lose it.
            pass
        self.db.audit("agent:campaign", "finding.verified", {
            "id": finding_id, "asset": host, "campaign_id": campaign_id,
            "exchange_id": exchange["id"], "status": status, "title": title})
        return finding_id

    # Conservative deterministic signatures: each one describes an observed
    # response fact, never an unproven exploit claim.
    _ERROR_SIGNATURES = re.compile(
        r"(traceback \(most recent call last\)|"
        r"you have an error in your sql syntax|sql syntax.*error|"
        r"ORA-\d{5}|warning:\s*mysql|fatal error:|uncaught exception|"
        r"exception in thread|System\.NullReferenceException|"
        r"whoops,\s*looks like something went wrong|"
        r"File \"[^\"]+\", line \d+|at\s+[a-z0-9_.]+\([^)]*\.java:\d+\))",
        re.I)

    def _analyse_response(self, intent, exchange, result, raw=None):
        """Derive honest findings from a recorded response."""
        raw = raw or {}
        host = normalise_host(intent["target"]) or intent["target"]
        status = int(result.get("status") or 0)
        url = str(exchange.get("url") or result.get("url") or intent["target"])
        body = str(result.get("body") or "")
        body_lower = body.lower()
        raw_headers = exchange.get("response_headers") or raw.get("headers") or {}
        headers = ({str(k).lower(): str(v) for k, v in raw_headers.items()}
                   if isinstance(raw_headers, dict) else {})
        content_type = str(result.get("content_type") or
                           headers.get("content-type", ""))
        path = (urlsplit(url).path or "").lower()
        findings: list[tuple[str, str, float, str]] = []

        def add(title, severity, confidence, description):
            findings.append((title, severity, confidence, description))

        if status == 200:
            if (path.endswith("/.env") or path.endswith(".env")) and re.search(
                    r"(?m)^[A-Z][A-Z0-9_]{2,40}=", body):
                add("Exposed environment file", "high", 0.9,
                    "The response body contains KEY=value environment entries at an "
                    "environment-file path.")
            if ".git/head" in path and body.lstrip().startswith("ref: "):
                add("Exposed git metadata", "high", 0.9,
                    "The .git/HEAD file is served and contains a git ref.")
            if (path.endswith((".key", ".pem")) or path.endswith("id_rsa")) and \
                    "private key" in body_lower and "begin" in body_lower:
                add("Exposed private key material", "high", 0.9,
                    "The response contains a PEM private-key block at a key path.")
            if path.endswith((".sql", ".dump", ".bak")) and (
                    "insert into" in body_lower or "create table" in body_lower):
                add("Exposed database dump", "high", 0.9,
                    "The response contains SQL dump statements at a backup path.")
            if "phpinfo" in path and ("php version" in body_lower or
                                      "phpinfo()" in body_lower):
                add("PHP information disclosure", "medium", 0.85,
                    "phpinfo output is exposed on this path.")
            if "server-status" in path and "apache server status" in body_lower:
                add("Apache server-status exposed", "medium", 0.85,
                    "The Apache server-status handler is publicly readable.")
            if "actuator" in path and re.search(
                    r'"(?:propertySources|systemProperties|activeProfiles)"', body):
                add("Spring Boot actuator environment exposed", "medium", 0.85,
                    "Actuator environment properties are readable.")
            if "directory listing" in body_lower or re.search(
                    r"<title>\s*(?:index of /|directory listing for)", body, re.I):
                add("Directory listing enabled", "low", 0.8,
                    "The server returned an HTML directory index.")

        match = self._ERROR_SIGNATURES.search(body)
        if match:
            add("Application error or stack trace disclosed", "medium", 0.8,
                f"The response contains a technical error signature ({match.group(0)[:80]!r}).")

        cookies = list(raw.get("set_cookies") or [])
        if not cookies and headers.get("set-cookie"):
            cookies = [headers["set-cookie"]]
        if cookies:
            weak: list[str] = []
            for cookie in cookies:
                first = str(cookie).split(";", 1)[0]
                name = first.split("=", 1)[0].strip() or "cookie"
                lowered = str(cookie).lower()
                missing = []
                if "httponly" not in lowered:
                    missing.append("HttpOnly")
                if "samesite" not in lowered:
                    missing.append("SameSite")
                if url.lower().startswith("https://") and "secure" not in lowered:
                    missing.append("Secure")
                if missing:
                    weak.append(f"{name} missing {', '.join(missing)}")
            if weak:
                add("Cookie missing security attributes", "medium", 0.9,
                    "; ".join(weak[:5]))

        acao = headers.get("access-control-allow-origin", "")
        if acao == "*":
            add("Wildcard CORS policy", "info", 0.85,
                "Access-Control-Allow-Origin is '*' (any origin can read the response "
                "if it needs no credentials).")

        is_html = ("html" in content_type.lower() or
                   body.lstrip().lower().startswith(("<!doctype html", "<html")))
        if is_html and status and 200 <= status < 400:
            required = ["content-security-policy", "x-content-type-options",
                        "x-frame-options", "referrer-policy"]
            if url.lower().startswith("https://"):
                required.append("strict-transport-security")
            missing = [h for h in required if h not in headers]
            if len(missing) >= 2:
                add("Missing HTTP security headers", "low", 0.85,
                    "Response is missing: " + ", ".join(missing))

        # Reflected request values: report only an observed reflection, not XSS.
        params = intent.get("params") or {}
        candidates: list[str] = []
        query = parse_qs(urlsplit(url).query)
        for values in list(query.values())[:8]:
            candidates.extend(str(v) for v in values[:4])
        if isinstance(params.get("fields"), dict):
            candidates.extend(str(v) for v in list(params["fields"].values())[:8])
        if isinstance(params.get("params"), dict):
            candidates.extend(str(v) for v in list(params["params"].values())[:8])
        seen_values: set[str] = set()
        for value in candidates:
            if value in seen_values or len(value) < 4 or len(value) > 128:
                continue
            seen_values.add(value)
            if value not in body:
                continue
            if any(ch in value for ch in "<>\"'"):
                add("Reflected input with HTML metacharacters observed", "medium", 0.75,
                    "A request value containing HTML metacharacters appears verbatim "
                    "in the response body (reflection, not proof of script execution).")
            elif is_html:
                add("Input value reflected in HTML response", "info", 0.7,
                    "A request parameter value appears verbatim in the HTML response.")
            if len(seen_values) >= 4:
                break
        return findings

    def _capture_findings(self, intent, exchange, result, raw=None) -> list[str]:
        """Turn one verified observation into ledger findings with evidence."""
        host = normalise_host(intent["target"]) or intent["target"]
        status = int(result.get("status") or 0)
        raw_headers = exchange.get("response_headers") or {}
        headers = ({str(k).lower(): str(v) for k, v in raw_headers.items()}
                   if isinstance(raw_headers, dict) else {})
        server = headers.get("server", "")
        title = f"HTTP {status} response observed on {host}"
        content_type = result.get("content_type") or headers.get("content-type", "")
        versioned = bool(re.search(r"\d+\.\d+", server))
        method = str(exchange.get("method") or result.get("method") or "GET").upper()
        evidence = "\n".join(filter(None, [
            f"{method} {exchange.get('url') or result.get('url')}",
            f"status: {status}",
            f"server: {server}" if server else "",
            f"content-type: {content_type}" if content_type else "",
            f"bytes: {len(result.get('body') or '')}",
            f"exchange: {exchange.get('id')}",
        ]))
        description = (f"The engine observed an HTTP {status} response from {host} "
                       f"during campaign {intent['campaign_id']}.")
        if server:
            description += f" Server header: {server}."
        ids = [self._record_campaign_finding(
            host, title, "low" if versioned else "info", 0.95,
            description, evidence, exchange, status, intent["campaign_id"])]
        try:
            analysis = self._analyse_response(intent, exchange, result, raw)
        except Exception:
            analysis = []
        for title2, severity, confidence, description2 in analysis:
            evidence2 = "\n".join(filter(None, [
                f"{method} {exchange.get('url') or result.get('url')}",
                f"status: {status}",
                f"finding: {title2}",
                f"exchange: {exchange.get('id')}",
            ]))
            ids.append(self._record_campaign_finding(
                host, title2, severity, confidence, description2, evidence2,
                exchange, status, intent["campaign_id"]))
        # Preserve insertion order while removing duplicates (base + analysis).
        return list(dict.fromkeys(ids))


    def _fail_intent(self, intent, worker, error, *, retryable: bool = True):
        # A denied action is terminal: retrying it would only ask the same human
        # the same question, so a scope refusal is recorded as failed outright.
        retry = retryable and intent["attempts"] < intent["max_attempts"]
        self.db.execute("UPDATE campaign_intents SET status=?,error=?,claimed_by='',finished=?,"
                        "updated=? WHERE id=?", ("pending" if retry else "failed", error[:1000],
                        utcnow(), utcnow(), intent["id"]))
        if not retry:
            self._set_status(intent["campaign_id"], "failed", error)

    def _enqueue(self, cid, gid, action, target, dependencies, params=None):
        iid, stamp = new_id("int"), utcnow()
        with self.db.transaction() as conn:
            self._insert_intent(conn, cid, gid, iid, action, target, dependencies, 1,
                                stamp, params=params)
            self._event(conn, cid, "planned", {"intent_id": iid}, "planner")
        graph = DualGraph(self.db, self.project_id, cid)
        node = graph.upsert_exploration("intent", iid, title=f"Request {target}")
        parent = graph.exploration.find("intent", dependencies[0], campaign_id=cid) if dependencies else None
        if parent:
            graph.link_exploration(parent["id"], node["id"], "spawns")

    def _finish_intents(self, cid, status):
        self.db.execute("UPDATE campaign_intents SET status='cancelled',claimed_by='',finished=?,"
                        "updated=? WHERE campaign_id=? AND status IN ('pending','running')",
                        (utcnow(), utcnow(), cid))

    @classmethod
    def shutdown_all(cls):
        with cls._runners_lock:
            controls = list(cls._controls.values())
            cls._runners.clear()
            cls._controls.clear()
        for ctrl in controls:
            ctrl["stop"].set()
