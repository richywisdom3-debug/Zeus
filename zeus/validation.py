"""Integrated local-only traffic, campaign and coverage service facade.

This is the one place where an approval becomes engine work. The gate records a
human decision; :meth:`ValidationService.on_approval_resolved` is the consumer
installed on ``ApprovalEngine`` that hands the approved campaign to the same
``CampaignManager`` the workspace controls, so approving actually runs it.
"""
from __future__ import annotations

import logging

from .database import Database
from .dual_graph import DualGraph
from .planner_loop import CampaignManager
from .traffic import TrafficRecorder

log = logging.getLogger("zeus.validation")


class ValidationService:
    def __init__(self, db: Database, scope, project_id: str, *, engine=None,
                 approvals=None, planner=None):
        self.db, self.scope, self.project_id = db, scope, project_id
        self.engine = engine
        self.approvals = approvals if approvals is not None else getattr(scope, "approvals", None)
        self.recorder = TrafficRecorder(db, project_id, scope=scope)
        # ``planner`` is the campaign planner: the deterministic one by default,
        # or a model-assisted planner that can only propose, never permit.
        self.manager = CampaignManager(db, scope, project_id, engine=engine,
                                       planner=planner)

    def install(self) -> None:
        """Make this service a consumer of every resolved approval."""
        if self.approvals is not None:
            self.approvals.attach_consumer(self.on_approval_resolved)

    def attach(self, extra) -> None:
        """Register one more consumer of resolved approvals, beside the engine.

        The engine consumer keeps running and ``extra`` (the desktop approval
        channel) is appended, so one decision reaches both. Consumers live on
        the gate, not on this service, so a later ``install()`` from another
        project cannot unhook either of them.
        """
        if self.approvals is None:
            return
        self.approvals.attach_consumer(self.on_approval_resolved)
        if extra is None:
            return
        # The approval engine passes every resolved request to its consumers
        # as ``consumer(request)``. The desktop channel is a callable that
        # *raises and waits on* an approval (``__call__(capability, ...)``),
        # so registering the object itself would call the wrong method: the
        # parked desktop call would never see its decision. Register its
        # ``observe(request)`` hook instead, which is what actually resolves
        # the waiting event.
        observer = getattr(extra, "observe", None)
        self.approvals.attach_consumer(observer if callable(observer) else extra)

    def on_finding_recorded(self, callback) -> None:
        """Register a listener told whenever the engine verifies a new finding."""
        hooks = self.manager.finding_hooks
        if callback not in hooks:
            hooks.append(callback)

    def for_project(self, project_id):
        if not project_id or project_id == self.project_id:
            return self
        service = ValidationService(self.db, self.scope, project_id, engine=self.engine,
                                    approvals=self.approvals,
                                    planner=self.manager.planner)
        for callback in list(self.manager.finding_hooks):
            service.on_finding_recorded(callback)
        return service

    # ---- approval -> engine handoff -------------------------------------
    def on_approval_resolved(self, request) -> dict:
        """Route a gate decision to the campaign engine that must act on it."""
        project_id = str(getattr(request, "project_id", "") or self.project_id)
        service = self.for_project(project_id)
        approval_id = str(getattr(request, "id", "") or "")
        campaign_id = str(getattr(request, "campaign_id", "") or "")
        try:
            outcome = service.manager.dispatch(request)
        except Exception as exc:
            note = f"engine handoff failed: {type(exc).__name__}: {exc}"
            log.warning("approval %s: %s", approval_id or "?", note)
            self.db.audit("system", "campaign.dispatch.failed", {
                "approval_id": approval_id, "campaign_id": campaign_id, "error": note})
            if self.approvals is not None and approval_id:
                try:
                    self.approvals.record_execution(approval_id, "error", note)
                except Exception:
                    pass
            return {"handled": False, "detail": note}
        if outcome.get("handled") and self.approvals is not None and approval_id:
            status = str(getattr(request, "status", "") or "")
            mapped = "queued" if status == "APPROVED" else "stopped"
            try:
                self.approvals.record_execution(approval_id, mapped,
                                                outcome.get("detail", ""))
            except Exception:
                pass
        return outcome

    # ---- traffic --------------------------------------------------------
    def traffic_list(self, limit=200):
        return self.recorder.store.list(project_id=self.project_id, limit=limit)

    # ---- campaigns ------------------------------------------------------
    def campaign_create(self, params, actor="operator"):
        return self.manager.create(params.get("goal", "Passive validation"),
                                   params.get("target", ""),
                                   name=params.get("name", "Validation campaign"),
                                   max_steps=params.get("max_steps", 4),
                                   budget_seconds=params.get("budget_seconds", 60),
                                   max_attempts=params.get("max_attempts", 2), actor=actor)

    def campaign_action(self, campaign_id, action):
        manager = self.manager
        if action == "start":
            return manager.start(campaign_id)
        if action == "stop":
            return manager.stop(campaign_id)
        if action == "pause":
            manager.pause(campaign_id)
        elif action == "resume":
            manager.resume(campaign_id)
        elif action != "pause":
            raise ValueError("unknown campaign action")
        return manager.get(campaign_id)

    def campaign_list(self):
        return self.manager.list()

    def campaign_timeline(self, campaign_id):
        return self.manager.timeline(campaign_id)

    def verified_findings(self, campaign_id: str, limit: int = 500) -> list[dict]:
        """Findings backed by a recorded exchange from a succeeded campaign step."""
        return self.db.query(
            "SELECT DISTINCT f.* FROM findings f "
            "JOIN evidence_links l ON l.finding_id=f.id "
            "JOIN traffic_exchanges t ON t.id=l.exchange_id "
            "JOIN campaign_intents i ON i.id=t.intent_id "
            "WHERE t.campaign_id=? AND i.status='succeeded' AND f.verification='verified' "
            "ORDER BY f.ts LIMIT ?", (campaign_id, int(limit)))

    def coverage(self):
        return DualGraph(self.db, self.project_id).coverage()

    def close(self):
        self.recorder.stop()
        CampaignManager.shutdown_all()
