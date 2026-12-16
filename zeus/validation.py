"""Integrated local-only traffic, campaign and coverage service facade."""
from __future__ import annotations

from .database import Database
from .dual_graph import DualGraph
from .planner_loop import CampaignManager
from .traffic import TrafficRecorder


class ValidationService:
    def __init__(self, db: Database, scope, project_id: str):
        self.db, self.scope, self.project_id = db, scope, project_id
        self.recorder = TrafficRecorder(db, project_id, scope=scope)

    def for_project(self, project_id):
        if not project_id or project_id == self.project_id:
            return self
        return ValidationService(self.db, self.scope, project_id)

    def traffic_list(self, limit=200):
        return self.recorder.store.list(project_id=self.project_id, limit=limit)

    def campaign_create(self, params, actor="operator"):
        manager = CampaignManager(self.db, self.scope, self.project_id)
        return manager.create(params.get("goal", "Passive validation"), params.get("target", ""),
                              name=params.get("name", "Validation campaign"),
                              max_steps=params.get("max_steps", 4),
                              budget_seconds=params.get("budget_seconds", 60),
                              max_attempts=params.get("max_attempts", 2), actor=actor)

    def campaign_action(self, campaign_id, action):
        manager = CampaignManager(self.db, self.scope, self.project_id)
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
        return CampaignManager(self.db, self.scope, self.project_id).list()

    def campaign_timeline(self, campaign_id):
        return CampaignManager(self.db, self.scope, self.project_id).timeline(campaign_id)

    def coverage(self):
        return DualGraph(self.db, self.project_id).coverage()

    def close(self):
        self.recorder.stop()
        CampaignManager.shutdown_all()
