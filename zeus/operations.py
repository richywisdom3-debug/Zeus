"""Background operation pipeline: authorize -> scan -> plan -> gated execution."""
from __future__ import annotations

import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .constants import TIER_ORDER
from .database import Database, new_id, utcnow
from .engine_service import EngineService
from .performance import AdaptiveConcurrency, Metrics, TaskScheduler, Timer
from .security import ApprovalEngine, PERMIT

TERMINAL_STATES = {"completed", "failed", "stopped", "planned"}


@dataclass
class OperationContext:
    operation_id: str
    project_id: str
    raw_target: str
    target: Any = None
    findings: list[dict] = field(default_factory=list)
    tasks: list = field(default_factory=list)
    plan_text: str = ""


class OperationController:
    def __init__(self, db: Database, engine: EngineService, approvals: ApprovalEngine,
                 sink: Callable[[str, Any], None] | None = None, scope=None):
        self.db = db
        self.engine = engine
        self.approvals = approvals
        self.scope = scope
        self.sink = sink
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.context: OperationContext | None = None
        self.current_operation_id = ""
        self._pending_ids: set[str] = set()
        self.metrics = Metrics()
        self.concurrency = AdaptiveConcurrency(minimum=2, maximum=3,
                                               metrics=self.metrics)
        self.parallel = True
        self.scheduler = TaskScheduler(self.concurrency, self.metrics,
                                       name="zeus-exec")

    def _emit(self, topic: str, payload: Any = "") -> None:
        if self.sink:
            try:
                self.sink(topic, payload)
            except Exception:
                pass

    def busy(self) -> bool:
        with self.lock:
            return bool(self.thread and self.thread.is_alive())

    def plan(self, project_id: str, raw_target: str) -> str:
        return self._start(project_id, raw_target, "plan")

    def run(self, project_id: str, raw_target: str) -> str:
        return self._start(project_id, raw_target, "run")

    def _start(self, project_id: str, raw_target: str, mode: str) -> str:
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise RuntimeError("an operation is already running")
            self.stop_event = threading.Event()
            op_id = self.db.create_operation(project_id, raw_target, mode)
            self.current_operation_id = op_id
            self.thread = threading.Thread(
                target=self._worker, args=(op_id, project_id, raw_target, mode),
                name=f"zeus-op-{op_id[-6:]}", daemon=True)
            self.thread.start()
            return op_id

    def stop(self) -> None:
        self.stop_event.set()
        with self.lock:
            pending = list(self._pending_ids)
        for approval_id in pending:
            try:
                self.approvals.cancel(approval_id, "operator:stop")
            except Exception:
                pass
        self._emit("log", "[stop] cancellation requested")

    def _gate(self, project_id: str, target: str, tier: str, action: str,
              reason: str, evidence: str = "", category: str = "operation",
              ips: list[str] | None = None):
        """Adjudicate one action through the scope guard.

        In-scope targets are permitted with no extra decision, preserving the
        existing fast path. An out-of-allowlist target needs a human decision
        for that exact target before anything runs, and the decision is made
        here so the operation stops cleanly if it is refused.
        """
        if self.stop_event.is_set():
            return None
        scope = getattr(self, "scope", None)
        if scope is not None:
            decision = scope.gate(
                project_id, target=target, tier=tier, action=action, reason=reason,
                evidence=evidence, category=category, ips=ips,
                poll=self.stop_event.is_set)
            self._emit("scope", decision)
            if decision.decision == PERMIT:
                return decision
            self._emit("log", f"[blocked] {target}: {decision.reason}")
            return None
        # No guard installed (tests without a scope): fall back to the approval
        # matrix alone, which still prompts for anything out of scope.
        req = self.approvals.submit(
            project_id=project_id, requester="operator", category=category,
            action=action, target=target, tier=tier, reason=reason,
            evidence=evidence, rollback="No target changes are rolled back automatically; "
                                        "review artifacts and reverse manually.",
            ips=ips)
        self._emit("approval", req)
        if req.status in ("BLOCKED", "REJECTED"):
            self._emit("log", f"[blocked] {req.comments or req.reason}")
            return None
        if req.status == "PENDING":
            self._pending_ids.add(req.id)
            while not self.stop_event.is_set():
                current = self.approvals.wait(req.id, 0.5)
                if current and current.status != "PENDING":
                    self._pending_ids.discard(req.id)
                    self._emit("approval-resolved", current)
                    if current.status == "APPROVED":
                        return current
                    return None
            self.approvals.cancel(req.id, "operator:stop")
            self._pending_ids.discard(req.id)
            return None
        return req

    def _worker(self, op_id: str, project_id: str, raw_target: str, mode: str) -> None:
        started = datetime.now(timezone.utc)
        try:
            self._emit("operation", {"id": op_id, "status": "working", "target": raw_target})
            target = self.engine.normalize(raw_target)
            self._emit("log", f"[target] {target.host} -> {', '.join(target.ips) or 'unresolved'}")
            cached = self._cached_context(project_id, raw_target)
            if cached:
                self.context = cached
                self._emit("plan", cached.plan_text)
                self.db.update_operation(op_id, status="executing", plan=cached.plan_text)
                tasks = cached.tasks
                target = cached.target
            else:
                gate = self._gate(
                    project_id, target.host, "T1",
                    f"TCP connect scan + OSINT against {target.host} "
                    f"({', '.join(target.ips) or 'no resolved IP'})",
                    "Active enumeration needs a scope decision before packets are sent.",
                    evidence=f"Target: {target.origin}\nScanner: native TCP connect + nmap if installed\n"
                             f"Ports: 1-1024 plus known service ports",
                    category="assessment", ips=target.ips)
                if gate is None:
                    self._finish(op_id, "stopped", started, "authorization denied or stopped")
                    return
                self.db.update_operation(op_id, status="scanning")
                self._emit("log", f"[scan] starting against {target.host}")
                scan = self.engine.scan(
                    raw_target, progress=lambda done, total, port: self._emit(
                        "progress", {"done": done, "total": total, "port": port}))
                target = scan.target
                self._emit("log", f"[scan] {scan.output}")
                for finding in scan.findings:
                    self.db.add_finding(
                        asset=target.host,
                        title=f"Open {finding.get('service', 'tcp')}/{finding.get('port')}",
                        severity="info", confidence=0.9,
                        description=f"TCP port {finding.get('port')} accepted a connection.",
                        evidence=scan.output, project_id=project_id, operation_id=op_id)
                tasks = self.engine.plan(target, scan.findings)
                plan_text = self.engine.render_plan(target, tasks)
                context = OperationContext(op_id, project_id, raw_target, target,
                                           scan.findings, tasks, plan_text)
                self.context = context
                self.db.update_operation(op_id, status="planning", plan=plan_text)
                self._emit("plan", plan_text)
            if mode == "plan":
                self._finish(op_id, "planned", started,
                             f"{len(tasks)} actions planned; no intrusive action executed.")
                return
            if not tasks:
                self._finish(op_id, "completed", started, "No executable rules matched.")
                return
            self.db.update_operation(op_id, status="executing")
            approved: list[tuple[int, Any, str, str]] = []
            for index, task in enumerate(tasks, 1):
                if self.stop_event.is_set():
                    break
                tier = self.engine.task_tier(task)
                action = " ".join(str(a) for a in getattr(task, "argv", []))
                self._emit("log", f"[{index}/{len(tasks)}] {task.name} ({tier})")
                gate = self._gate(
                    self.context.project_id, self.context.target.host, tier,
                    f"{task.name}: {action}",
                    getattr(task, "rationale", "") or "Planner-selected action.",
                    evidence=f"MITRE: {getattr(task, 'mitre', '')}\n"
                             f"Port: {getattr(task, 'port', '')}\n"
                             f"Command: {action}",
                    category="assessment", ips=self.context.target.ips)
                if gate is None:
                    self._emit("log", f"[skip] {task.name} was not approved")
                    continue
                approval_id = str((getattr(gate, "detail", {}) or {}).get(
                    "approval_id", "") or "")
                approved.append((index, task, tier, approval_id))

            results: list[dict] = []
            # Independent read-only actions run concurrently once each has an
            # approval; the gate itself stays strictly sequential so every
            # decision is a single, attributable operator choice.
            if (self.parallel and len(approved) > 1
                    and all(tier == "T1" for _i, _t, tier, _aid in approved)):
                results = self._run_parallel(op_id, approved, len(tasks))
            else:
                for index, task, tier, approval_id in approved:
                    if self.stop_event.is_set():
                        break
                    results.append(self._execute_task(op_id, index, len(tasks),
                                                      task, tier, approval_id))
            summary = {
                "target": self.context.target.host,
                "total": len(tasks), "executed": len(results),
                "hits": sum(1 for r in results if r["status"] == "hit"),
                "failed": sum(1 for r in results if r["status"] == "fail"),
                "stopped": self.stop_event.is_set(),
                "results": results,
                "performance": self.metrics.snapshot(),
            }
            self._emit("metrics", self.metrics.snapshot())
            self._finish(op_id, "stopped" if self.stop_event.is_set() else "completed",
                         started, json.dumps(summary, default=str))
        except Exception as exc:
            self._emit("error", f"operation failed: {exc}")
            self._finish(op_id, "failed", started, str(exc))

    # ---- execution ------------------------------------------------------
    def _execute_task(self, op_id: str, index: int, total: int, task,
                      tier: str, approval_id: str = "") -> dict:
        from .security import ScopeDenied

        with Timer(self.metrics, "task_execute"):
            try:
                # Pass the project so the engine re-checks scope at the point of
                # execution: a task queued before the allowlist changed cannot run.
                # An explicit human grant for an out-of-allowlist target travels
                # with the task and is re-validated by the engine before spawn.
                result = self.engine.execute(
                    task, project_id=self.context.project_id,
                    approval_id=approval_id or None)
            except ScopeDenied as exc:
                self._emit("log", f"[refused] {task.name}: {exc}")
                self.db.audit("engine", "execution.refused",
                              {"operation": op_id, "task": getattr(task, "name", ""),
                               "reason": str(exc)})
                return {"name": getattr(task, "name", ""), "status": "refused",
                        "confidence": 0.0, "elapsed": 0.0, "output": str(exc)}
        status = getattr(result, "status", "fail")
        output = getattr(result, "output", "")
        self._emit("log", f"[{status}] {task.name}: {output[:1200]}")
        record = {
            "name": task.name, "status": status,
            "confidence": getattr(result, "confidence", 0.0),
            "elapsed": getattr(result, "elapsed", 0.0),
            "output": output[:4000],
        }
        if status == "hit":
            # Rank by tier number, not by string: "T10" would sort before "T2"
            # lexicographically, and only T2+ (intrusive) work earns "high".
            rank = TIER_ORDER.get(tier, 0)
            severity = "high" if rank >= TIER_ORDER["T2"] else "medium"
            self.db.add_finding(
                asset=self.context.target.host, title=task.name,
                severity=severity,
                confidence=getattr(result, "confidence", 0.5),
                description=getattr(task, "rationale", "") or "Confirmed by execution.",
                evidence=output[:12000], project_id=self.context.project_id,
                operation_id=op_id)
        return record

    def _run_parallel(self, op_id: str, approved: list[tuple[int, Any, str, str]],
                      total: int) -> list[dict]:
        """Execute approved independent tasks through the bounded scheduler."""
        collected: dict[int, dict] = {}
        lock = threading.Lock()
        mapping = {f"{op_id}:{index}": (index, task, tier, approval_id)
                   for index, task, tier, approval_id in approved}

        def on_result(key: str, status: str, result: Any, error: str) -> None:
            index, task, tier, _approval_id = mapping[key]
            if status != "ok":
                record = {"name": task.name, "status": "fail",
                          "confidence": 0.0, "elapsed": 0.0, "output": error[:4000]}
                self._emit("log", f"[fail] {task.name}: {error[:400]}")
            else:
                record = result
            with lock:
                collected[index] = record

        scheduler = TaskScheduler(
            AdaptiveConcurrency(minimum=2, maximum=max(2, min(4, len(approved))),
                                metrics=self.metrics),
            self.metrics, on_result=on_result, name="zeus-exec")
        self._emit("log", f"[parallel] executing {len(approved)} approved actions "
                           f"across {scheduler.concurrency.maximum} workers")
        for index, task, tier, approval_id in approved:
            if self.stop_event.is_set():
                break
            scheduler.submit(f"{op_id}:{index}",
                             lambda t=task, i=index, tr=tier, aid=approval_id:
                                 self._execute_task(op_id, i, total, t, tr, aid),
                             priority=index)
        while scheduler.busy() and not self.stop_event.is_set():
            scheduler.wait(0.2)
        scheduler.stop()
        with lock:
            return [collected[index] for index, _t, _tier, _aid in approved
                    if index in collected]

    def _cached_context(self, project_id: str, raw_target: str) -> OperationContext | None:
        context = self.context
        if not context:
            return None
        if context.project_id != project_id:
            return None
        if context.raw_target.strip().lower() != raw_target.strip().lower():
            return None
        return context

    def _finish(self, op_id: str, status: str, started: datetime, detail: str) -> None:
        self.db.update_operation(
            op_id, status=status, finished=utcnow(),
            result_json=json.dumps({"detail": detail}, default=str))
        elapsed = (datetime.now(timezone.utc) - started).total_seconds()
        self._emit("operation-finished", {
            "id": op_id, "status": status, "elapsed": elapsed, "detail": detail})
        self.db.broadcast(f"Operation {status}", detail[:500],
                          "warning" if status == "failed" else "info", "operations")
        self._emit("log", f"[{status}] operation {op_id} in {elapsed:.1f}s")

    def wait(self, timeout: float | None = None) -> None:
        thread = self.thread
        if thread:
            thread.join(timeout)
