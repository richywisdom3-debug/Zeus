"""Durable, fail-closed planner -> intent -> worker campaigns.

The planner is deliberately deterministic: it observes explicit HTTP URLs and
may enqueue same-host links. It never interprets response text as instructions.
Every network action passes through ExecutionScope immediately before use.
"""
from __future__ import annotations

import json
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
from .security import PERMIT, PROMPT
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
                 lease_seconds=120):
        self.db, self.scope, self.project_id = db, scope, project_id
        self.planner = planner or Planner()
        self.sender = sender or self._send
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
        # Campaign creation is itself a consequential operation. Per-action
        # checks below are still mandatory; this grant never covers another URL.
        decision = self.scope.authorise(self.project_id, target, "campaign.validate", "T0",
                                        requester=actor, category="campaign",
                                        reason="Create a bounded passive HTTP validation campaign")
        if decision.decision not in (PERMIT, PROMPT):
            raise PermissionError(decision.reason)
        max_steps = min(32, max(1, int(max_steps)))
        budget_seconds = min(300, max(1, int(budget_seconds)))
        stamp, cid, gid, iid = utcnow(), new_id("cmp"), new_id("goal"), new_id("int")
        params = {"initial_target": target}
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO campaigns(id,project_id,name,goal,status,budget_json,"
                         "usage_json,criteria_json,params_json,created,updated) "
                         "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                         (cid, self.project_id, name[:160], goal[:2000], "pending",
                          json.dumps({"max_steps": max_steps, "seconds": budget_seconds}),
                          "{}", "{}", json.dumps(params), stamp, stamp))
            conn.execute("INSERT INTO campaign_goals(id,campaign_id,project_id,title,"
                         "description,status,created,updated) VALUES(?,?,?,?,?,?,?,?)",
                         (gid, cid, self.project_id, goal[:160], goal[:2000], "open", stamp, stamp))
            self._insert_intent(conn, cid, gid, iid, "observe_http", target, [],
                                max_attempts, stamp)
            self._event(conn, cid, "created", {"goal_id": gid, "intent_id": iid}, actor)
        graph = DualGraph(self.db, self.project_id, cid)
        goal_node = graph.upsert_exploration("goal", gid, title=goal[:160], body=goal[:2000])
        intent_node = graph.upsert_exploration("intent", iid, title=f"Observe {target}",
                                               metadata={"url": target, "action": "observe_http"})
        graph.link_exploration(goal_node["id"], intent_node["id"], "spawns")
        return self.get(cid)

    def _insert_intent(self, conn, cid, gid, iid, action, target, dependencies, attempts, stamp):
        conn.execute("INSERT INTO campaign_intents(id,campaign_id,project_id,goal_id,kind,"
                     "action,target,status,depends_on_json,dedup_key,max_attempts,created,updated) "
                     "VALUES(?,?,?,?,?,?,?,'pending',?,?,?,?,?)",
                     (iid, cid, self.project_id, gid, "http", action[:80], target[:2048],
                      json.dumps(dependencies), iid,
                      max(1, min(3, int(attempts))), stamp, stamp))

    def add_goal(self, campaign_id, goal, target, *, depends_on=None, max_attempts=2):
        campaign = self.get(campaign_id)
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
        with self.db.transaction() as conn:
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

    def start(self, campaign_id, *, wait=False):
        ctrl = self._control(campaign_id)
        with self._runners_lock:
            campaign = self.get(campaign_id)
            if campaign["status"] not in ("pending", "paused"):
                raise ValueError(f"campaign is {campaign['status']}")
            live = ctrl.get("thread")
            if live is not None and live.is_alive():
                raise ValueError("campaign worker is already running")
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
        approved = self.scope.authorise(self.project_id, campaign["target"] if campaign.get("target") else
                                        campaign["params"].get("initial_target", ""),
                                        "campaign.execute", "T0", requester="agent:campaign",
                                        category="campaign", reason="Run approved passive campaign")
        granted_target = ""
        if approved.decision == PROMPT:
            self._set_status(cid, "waiting_approval")
            approval_id = approved.detail.get("approval_id")
            while approved.decision == PROMPT and not stop.is_set():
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
                    approved = current
            if stop.is_set():
                self.scope.approvals.cancel(approval_id, "agent:campaign:cancelled")
        if stop.is_set():
            self._finish_intents(cid, "stopped")
            self._set_status(cid, "stopped")
            return
        if getattr(approved, "decision", None) == PERMIT:
            granted_target = campaign.get("target") or campaign["params"].get("initial_target", "")
        elif getattr(approved, "status", "") == "APPROVED":
            # ApprovalEngine only ever sets APPROVED from a human reviewer (agent
            # identities are refused), so a granted campaign approval is a human
            # decision. It covers this exact target and nothing else.
            granted_target = approved.target or (campaign.get("target")
                                                or campaign["params"].get("initial_target", ""))
        else:
            self._finish_intents(cid, "stopped")
            self._set_status(cid, "stopped",
                             getattr(approved, "comments", "campaign not approved"))
            return
        self._set_status(cid, "running")
        worker = f"worker-{uuid.uuid4().hex[:12]}"
        seen = {i["target"] for i in campaign["intents"]}
        used = 0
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
            # Every other URL is adjudicated on its own merits: the campaign grant
            # is only ever valid for the one target a human approved.
            if intent["target"] != granted_target:
                decision = self.scope.authorise(self.project_id, intent["target"], intent["action"],
                                                "T0", requester=worker, category="campaign",
                                                reason="Bounded HTTP observation")
                if decision.decision != PERMIT:
                    self._fail_intent(intent, worker, "scope denied: " + decision.reason)
                    refreshed = self.db.query_one("SELECT status FROM campaign_intents WHERE id=?",
                                                  (intent["id"],))
                    if refreshed and refreshed["status"] == "failed":
                        # A denied action is terminal for the campaign; never fall
                        # through to the "nothing pending -> completed" path.
                        self._set_status(cid, "failed", intent["error"] or "scope denied")
                        return
                    continue
            used += 1
            try:
                result = self._execute(intent, worker)
                next_steps = self.planner.follow_up(result["url"], result["content_type"],
                                                    result["body"], seen,
                                                    int(budget.get("max_steps", 4)) - used)
                for action, target, dependencies in next_steps:
                    self._enqueue(cid, intent["goal_id"], action, target, [intent["id"]])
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

    def _execute(self, intent, worker):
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
        return {"url": raw["url"], "status": raw["status"], "content_type": headers.get("Content-Type", ""),
                "body": text if not truncated else text, "exchange_id": exchange["id"],
                "truncated": truncated}

    def _fail_intent(self, intent, worker, error):
        retry = intent["attempts"] < intent["max_attempts"]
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
