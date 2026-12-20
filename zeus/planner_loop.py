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
from urllib.parse import urljoin, urlsplit

from .database import new_id, utcnow
from .dual_graph import DualGraph
from .security import BLOCK, PERMIT, PROMPT, normalise_host
from .traffic import TrafficStore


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


class Planner:
    """Offline planning only; no model, scanner, plugin or payload execution."""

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
        origin = urlsplit(response_url)
        for href in parser.links:
            try:
                url = urljoin(response_url, href.split("#", 1)[0])
                parsed = urlsplit(url)
                if (parsed.scheme not in ("http", "https") or not parsed.hostname
                        or parsed.hostname != origin.hostname
                        or (parsed.port or (443 if parsed.scheme == "https" else 80))
                        != (origin.port or (443 if origin.scheme == "https" else 80))):
                    continue
                # Explicit userinfo is removed before it can reach the capture store.
                clean = parsed._replace(netloc=parsed.hostname or "")
                if ":" in (parsed.hostname or ""):
                    clean = clean._replace(netloc=f"[{parsed.hostname}]")
                port = parsed.port
                if port and port != (443 if parsed.scheme == "https" else 80):
                    clean = clean._replace(netloc=f"{clean.netloc}:{port}")
                value = clean.geturl()
            except ValueError:
                continue
            if value not in seen:
                seen.add(value)
                result.append(("observe_http", value, []))
                if len(result) >= remaining:
                    break
        return result


class CampaignManager:
    """Durable queue with atomic leases, cancellation and bounded workers."""

    _runners = {}
    _runners_lock = threading.RLock()
    _controls: dict[str, dict[str, Any]] = {}

    def __init__(self, db, scope, project_id, *, planner=None, sender=None, body_limit=65536,
                 lease_seconds=120, engine=None):
        self.db, self.scope, self.project_id = db, scope, project_id
        self.planner = planner or Planner()
        # A model-assisted planner advertises how many model calls one campaign
        # may spend. A deterministic planner has no such budget and is never
        # budgeted, so its behaviour is unchanged.
        self.ai_plan_calls = max(0, int(getattr(self.planner, "call_budget", 0) or 0))
        self.sender = sender or self._send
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

    def _insert_intent(self, conn, cid, gid, iid, action, target, dependencies, attempts, stamp):
        conn.execute("INSERT INTO campaign_intents(id,campaign_id,project_id,goal_id,kind,"
                     "action,target,status,depends_on_json,dedup_key,max_attempts,created,updated) "
                     "VALUES(?,?,?,?,?,?,?,'pending',?,?,?,?,?)",
                     (iid, cid, self.project_id, gid, "http", action[:80], target[:2048],
                      json.dumps(dependencies), iid,
                      max(1, min(3, int(attempts))), stamp, stamp))

    def add_goal(self, campaign_id, goal, target, *, depends_on=None, max_attempts=2):
        # Only the status is needed to validate the enqueue; loading the full
        # campaign here would parse every intent and attempt on each goal.
        campaign = self.db.query_one(
            "SELECT status FROM campaigns WHERE id=? AND project_id=?",
            (campaign_id, self.project_id))
        if not campaign:
            raise KeyError("campaign not found")
        if campaign["status"] not in ("pending", "completed"):
            raise ValueError("goals can only be added before start or after completion")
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
            self._insert_intent(conn, campaign_id, gid, iid, "observe_http", target,
                                dependencies, max_attempts, stamp)
            self._event(conn, campaign_id, "goal_added", {"goal_id": gid}, "operator")
            graph = DualGraph(self.db, self.project_id, campaign_id)
            goal_node = graph.upsert_exploration("goal", gid, title=goal[:160])
            intent_node = graph.upsert_exploration("intent", iid, title=f"Observe {target}")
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
        plan = getattr(self.planner, "plan", None)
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
        for action, url, dependencies in steps or []:
            if action != "observe_http" or not url or url in seen:
                continue
            seen.add(url)
            accepted.append((action, url, list(dependencies or [])))
            if len(accepted) >= remaining:
                break
        if accepted:
            try:
                with self.db.transaction() as conn:
                    self._event(conn, cid, "planned",
                                {"steps": [url for _a, url, _d in accepted],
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

    def _grant_for(self, cid: str, host: str, *, campaign_granted: bool) -> dict:
        """The grant covering one host: the campaign's, or that host's own.

        A human who approves the campaign's target has approved following it
        within the session. Same-host links inherit that grant; any other host
        needs its own decision, raised at most once per host per campaign.
        """
        if campaign_granted:
            row = self.approval_for_campaign(cid)
            return {"id": row["id"] if row else "", "status": "APPROVED",
                    "target": host, "reviewer": "", "comments": ""}
        row = self._approval_for_host(cid, host)
        if row is not None:
            status = str(row.get("status") or "")
            if status in ("PENDING", "APPROVED", "REJECTED", "CANCELLED", "EXPIRED"):
                return {"id": row["id"], "status": status, "target": host,
                        "reviewer": row.get("reviewer") or "",
                        "comments": row.get("comments") or ""}
        decision = self.scope.authorise(
            self.project_id, host, "observe_http", "T0", requester="agent:campaign",
            category="campaign", reason="Bounded HTTP observation", campaign_id=cid)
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

    def _approval_for_host(self, cid: str, host: str):
        """The newest approval this campaign raised for this host, if any."""
        rows = self.db.query(
            "SELECT * FROM approvals WHERE campaign_id=? AND project_id=? "
            "ORDER BY ts DESC, rowid DESC", (cid, self.project_id))
        for row in rows:
            if normalise_host(row.get("target") or "") == host:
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
            grant = self._grant_for(cid, intent_host,
                                    campaign_granted=intent["target"] == granted_target)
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
                next_steps = list(self.planner.follow_up(
                    result["url"], result["content_type"], result["body"], seen,
                    int(budget.get("max_steps", 4)) - used))
                # A model-assisted planner may add paths the literal link walker
                # cannot judge. Every proposed URL is re-validated here and then
                # again by ExecutionScope when this worker executes it.
                if ai_calls < self.ai_plan_calls:
                    extra = self._plan_extra(
                        cid, campaign, target, seen,
                        remaining=int(budget.get("max_steps", 4)) - used,
                        observations=[{"url": result["url"],
                                       "status": result["status"]}])
                    if extra:
                        ai_calls += 1
                    next_steps.extend(extra)
                for action, target_url, dependencies in next_steps:
                    self._enqueue(cid, intent["goal_id"], action, target_url, [intent["id"]])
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
    def _send(url, timeout, body_limit):
        request = urllib.request.Request(url, headers={"User-Agent": "ZEUS/10 passive-validation"})

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=timeout) as response:
                return {"url": response.geturl(), "status": int(response.status),
                        "headers": dict(response.headers.items()),
                        "body_bytes": response.read(body_limit + 1)}
        except urllib.error.HTTPError as response:
            # HTTP errors are valid observations, not transport failures.
            with response:
                return {"url": response.geturl(), "status": int(response.code),
                        "headers": dict(response.headers.items()),
                        "body_bytes": response.read(body_limit + 1)}

    def _execute(self, intent, worker, approval=None):
        # Scope and permissions are re-checked by the engine immediately before
        # the target is touched, not merely when the campaign was approved.
        self._guard_intent(intent, approval)
        started = datetime.now(timezone.utc)
        raw = self.sender(intent["target"], min(5.0, max(0.1, 5.0)), self.body_limit + 1)
        body = raw["body_bytes"]
        truncated = len(body) > self.body_limit
        body = body[:self.body_limit]
        text = body.decode("utf-8", "replace")
        finished = datetime.now(timezone.utc)
        headers = dict(raw["headers"])
        attempt_id = new_id("att")
        exchange = self.traffic.record(intent["action"].upper(), raw["url"],
            status=raw["status"], request_headers={"User-Agent": "ZEUS/10 passive-validation"},
            response_headers=headers, response_body=body, campaign_id=intent["campaign_id"],
            intent_id=intent["id"], source="campaign", started=started.isoformat(),
            finished=finished.isoformat(), duration_ms=(finished-started).total_seconds()*1000)
        self.db.execute("INSERT INTO campaign_attempts(id,campaign_id,intent_id,attempt_no,worker_id,"
                        "status,output_json,started,finished,duration_ms) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (attempt_id, intent["campaign_id"], intent["id"], intent["attempts"],
                         worker, "succeeded", json.dumps({"exchange_id": exchange["id"]}),
                         started.isoformat(), finished.isoformat(),
                         (finished-started).total_seconds()*1000))
        result = {"url": raw["url"], "status": raw["status"],
                  "content_type": headers.get("Content-Type", ""),
                  "body": text, "exchange_id": exchange["id"],
                  "truncated": truncated}
        # A recorded exchange is the evidence: only now can a finding be called
        # verified, and only verified results may reach the ledger or a report.
        finding_id = self._capture_findings(intent, exchange, result)
        if finding_id:
            result["finding_id"] = finding_id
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
        """Refuse the observation unless scope or a live grant still allows it.

        The engine's own guard is allowlist-only, so an approved out-of-scope
        target is authorised here by re-verifying the exact recorded decision:
        same project, same target, still APPROVED, never reversed.
        """
        from .security import ScopeDenied

        host = normalise_host(intent["target"])
        if self.engine is not None and self.engine.scope is None:
            raise ScopeDenied(f"{host}: no execution scope is installed")
        allowed = self.scope.approvals.within_allowlist(
            self.project_id, host, None, self.db)
        if not allowed and approval and approval.get("id"):
            allowed, why = self.scope.verify_grant(approval["id"], self.project_id, host)
            if not allowed:
                raise ScopeDenied(f"{host}: approval no longer valid ({why})")
        if not allowed:
            raise ScopeDenied(f"{host}: not covered by the allowlist or an approval")

    def _capture_findings(self, intent, exchange, result) -> str:
        """Turn one verified observation into a ledger finding with evidence."""
        host = normalise_host(intent["target"]) or intent["target"]
        status = int(result.get("status") or 0)
        raw_headers = exchange.get("response_headers") or {}
        headers = ({str(k).lower(): str(v) for k, v in raw_headers.items()}
                   if isinstance(raw_headers, dict) else {})
        server = headers.get("server", "")
        title = f"HTTP {status} response observed on {host}"
        existing = self.db.query_one(
            "SELECT id FROM findings WHERE project_id=? AND asset=? AND title=? LIMIT 1",
            (self.project_id, host, title))
        if existing:
            return str(existing["id"])
        content_type = result.get("content_type") or headers.get("content-type", "")
        versioned = bool(re.search(r"\d+\.\d+", server))
        evidence = "\n".join(filter(None, [
            f"GET {exchange.get('url') or result.get('url')}",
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
        finding_id = self.db.add_finding(
            asset=host, title=title, severity="low" if versioned else "info",
            confidence=0.95, description=description, evidence=evidence,
            project_id=self.project_id, verification="verified")
        try:
            self.traffic.link_evidence(finding_id, exchange["id"], excerpt=evidence[:300],
                                       relation="observed_in")
        except Exception:
            # The finding itself is durable; a missing link must not lose it.
            pass
        self.db.audit("agent:campaign", "finding.verified", {
            "id": finding_id, "asset": host, "campaign_id": intent["campaign_id"],
            "exchange_id": exchange["id"], "status": status})
        return finding_id


    def _fail_intent(self, intent, worker, error, *, retryable: bool = True):
        # A denied action is terminal: retrying it would only ask the same human
        # the same question, so a scope refusal is recorded as failed outright.
        retry = retryable and intent["attempts"] < intent["max_attempts"]
        self.db.execute("UPDATE campaign_intents SET status=?,error=?,claimed_by='',finished=?,"
                        "updated=? WHERE id=?", ("pending" if retry else "failed", error[:1000],
                        utcnow(), utcnow(), intent["id"]))
        if not retry:
            self._set_status(intent["campaign_id"], "failed", error)

    def _enqueue(self, cid, gid, action, target, dependencies):
        iid, stamp = new_id("int"), utcnow()
        with self.db.transaction() as conn:
            self._insert_intent(conn, cid, gid, iid, action, target, dependencies, 1, stamp)
            self._event(conn, cid, "planned", {"intent_id": iid}, "planner")
        graph = DualGraph(self.db, self.project_id, cid)
        node = graph.upsert_exploration("intent", iid, title=f"Observe {target}")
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
