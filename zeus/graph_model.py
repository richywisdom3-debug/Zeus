"""Attack-path graph model with validation, layout and export."""
from __future__ import annotations

import json
import math
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone

from .constants import EDGE_TYPES, NODE_TYPES

CONFIDENCE = ("hypothesis", "observed", "confirmed", "refuted")

LAYERS = {
    "START": 0, "INTENT": 1, "HINT": 2, "FACT": 3, "VULNERABILITY": 3,
    "DIGEST": 4, "GOAL": 5,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class GraphError(ValueError):
    pass


class GraphModel:
    """CRUD plus integrity checks over the persisted graph tables."""

    def __init__(self, db, project_id: str = ""):
        self.db = db
        self.project_id = project_id

    # ---- reads ----
    def nodes(self) -> list[dict]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM graph_nodes WHERE project_id=? ORDER BY created",
                (self.project_id,)).fetchall()
        return [dict(row) for row in rows]

    def edges(self) -> list[dict]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT e.* FROM graph_edges e JOIN graph_nodes n ON n.id=e.source "
                "WHERE n.project_id=? ORDER BY e.created", (self.project_id,)).fetchall()
        return [dict(row) for row in rows]

    def node(self, node_id: str) -> dict | None:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM graph_nodes WHERE id=?",
                               (node_id,)).fetchone()
        return dict(row) if row else None

    # ---- writes ----
    def add_node(self, node_type: str, title: str, description: str = "",
                 status: str = "open", source: str = "", evidence: str = "",
                 confidence: str = "hypothesis", action: str = "",
                 approval_state: str = "not requested",
                 x: float = 0.0, y: float = 0.0, node_id: str = "") -> dict:
        node_type = (node_type or "").upper()
        if node_type not in NODE_TYPES:
            raise GraphError(f"unknown node type: {node_type}")
        if not title.strip():
            raise GraphError("node title is required")
        if confidence not in CONFIDENCE:
            raise GraphError(f"unknown confidence: {confidence}")
        node_id = node_id or f"n-{uuid.uuid4().hex[:10]}"
        stamp = _now()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO graph_nodes(id, project_id, type, title, description, status,"
                " source, evidence, confidence, action, approval_state, x, y, created, updated)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (node_id, self.project_id, node_type, title.strip(), description, status,
                 source, evidence, confidence, action, approval_state, x, y, stamp, stamp))
        self.db.audit("operator", "graph.node.add", {"id": node_id, "type": node_type,
                                         "title": title.strip()})
        return self.node(node_id) or {}

    def update_node(self, node_id: str, **fields) -> dict:
        allowed = {"title", "description", "status", "source", "evidence", "confidence",
                   "action", "approval_state", "x", "y", "type"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return self.node(node_id) or {}
        if "confidence" in updates and updates["confidence"] not in CONFIDENCE:
            raise GraphError(f"unknown confidence: {updates['confidence']}")
        if "type" in updates and str(updates["type"]).upper() not in NODE_TYPES:
            raise GraphError(f"unknown node type: {updates['type']}")
        if "type" in updates:
            updates["type"] = str(updates["type"]).upper()
        updates["updated"] = _now()
        assignments = ", ".join(f"{key}=?" for key in updates)
        with self.db.transaction() as conn:
            conn.execute(f"UPDATE graph_nodes SET {assignments} WHERE id=?",
                         (*updates.values(), node_id))
        return self.node(node_id) or {}

    def delete_node(self, node_id: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM graph_edges WHERE source=? OR target=?",
                         (node_id, node_id))
            conn.execute("DELETE FROM graph_nodes WHERE id=?", (node_id,))
        self.db.audit("operator", "graph.node.delete", {"id": node_id})

    def add_edge(self, source: str, target: str, kind: str, label: str = "") -> dict:
        if kind not in EDGE_TYPES:
            raise GraphError(f"unknown edge type: {kind}")
        if source == target:
            raise GraphError("an edge cannot connect a node to itself")
        known = {node["id"] for node in self.nodes()}
        for endpoint in (source, target):
            if endpoint not in known:
                raise GraphError(f"edge endpoint not in graph: {endpoint}")
        edge_id = f"e-{uuid.uuid4().hex[:10]}"
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO graph_edges(id, source, target, kind, label, created)"
                    " VALUES(?,?,?,?,?,?)",
                    (edge_id, source, target, kind, label, _now()))
        except Exception as exc:
            raise GraphError(f"edge already exists or is invalid: {exc}") from exc
        self.db.audit("operator", "graph.edge.add", {"id": edge_id, "source": source,
                                         "target": target, "kind": kind})
        return {"id": edge_id, "source": source, "target": target, "kind": kind,
                "label": label}

    def delete_edge(self, edge_id: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM graph_edges WHERE id=?", (edge_id,))
        self.db.audit("operator", "graph.edge.delete", {"id": edge_id})

    # ---- analysis ----
    def validate(self) -> list[str]:
        problems: list[str] = []
        nodes = self.nodes()
        edges = self.edges()
        ids = {node["id"] for node in nodes}
        if not nodes:
            return ["graph is empty"]
        for edge in edges:
            if edge["source"] not in ids:
                problems.append(f"edge {edge['id']} has unknown source {edge['source']}")
            if edge["target"] not in ids:
                problems.append(f"edge {edge['id']} has unknown target {edge['target']}")
        for node in nodes:
            if node["type"] not in NODE_TYPES:
                problems.append(f"node {node['id']} has unknown type {node['type']}")
            if node["type"] == "VULNERABILITY" and node["confidence"] == "hypothesis":
                problems.append(f"vulnerability {node['title']} is still a hypothesis")
        if not any(node["type"] == "GOAL" for node in nodes):
            problems.append("no GOAL node defines the objective")
        if self.cycles():
            problems.append("graph contains a dependency cycle")
        return problems

    def cycles(self) -> list[list[str]]:
        adjacency: dict[str, list[str]] = defaultdict(list)
        for edge in self.edges():
            if edge["kind"] in ("Depends on", "Intent chain"):
                adjacency[edge["source"]].append(edge["target"])
        WHITE, GREY, BLACK = 0, 1, 2
        colour = {node["id"]: WHITE for node in self.nodes()}
        stack: list[str] = []
        found: list[list[str]] = []

        def walk(node: str) -> None:
            colour[node] = GREY
            stack.append(node)
            for neighbour in adjacency.get(node, []):
                if colour.get(neighbour) == GREY:
                    index = stack.index(neighbour)
                    found.append(stack[index:] + [neighbour])
                elif colour.get(neighbour) == WHITE:
                    walk(neighbour)
            stack.pop()
            colour[node] = BLACK

        for node_id in list(colour):
            if colour[node_id] == WHITE:
                walk(node_id)
        return found

    def paths_to_goal(self, limit: int = 20) -> list[list[str]]:
        adjacency: dict[str, list[str]] = defaultdict(list)
        for edge in self.edges():
            adjacency[edge["source"]].append(edge["target"])
        goals = [node["id"] for node in self.nodes() if node["type"] == "GOAL"]
        starts = [node["id"] for node in self.nodes() if node["type"] == "START"]
        results: list[list[str]] = []
        for start in starts or [n["id"] for n in self.nodes()]:
            queue = deque([[start]])
            while queue and len(results) < limit:
                path = queue.popleft()
                if path[-1] in goals:
                    results.append(path)
                    continue
                if len(path) > 12:
                    continue
                for neighbour in adjacency.get(path[-1], []):
                    if neighbour not in path:
                        queue.append(path + [neighbour])
        return results

    # ---- layout ----
    def auto_layout(self, width: float = 900.0, height: float = 520.0) -> dict[str, tuple]:
        nodes = self.nodes()
        if not nodes:
            return {}
        layers: dict[int, list[dict]] = defaultdict(list)
        for node in nodes:
            layers[LAYERS.get(node["type"], 3)].append(node)
        placed: dict[str, tuple] = {}
        deepest = max(layers) or 1
        for layer, members in sorted(layers.items()):
            members.sort(key=lambda n: n["title"].lower())
            y = 40 + (height - 80) * (layer / max(1, deepest))
            count = len(members)
            for index, node in enumerate(members):
                x = 60 + (width - 120) * ((index + 0.5) / count) if count else width / 2
                placed[node["id"]] = (round(x, 1), round(y, 1))
        for node_id, (x, y) in placed.items():
            self.update_node(node_id, x=x, y=y)
        return placed

    def spring_layout(self, width: float = 900.0, height: float = 520.0,
                      iterations: int = 120) -> dict[str, tuple]:
        nodes = self.nodes()
        if not nodes:
            return {}
        index = {node["id"]: i for i, node in enumerate(nodes)}
        positions = [[float(node.get("x") or 0), float(node.get("y") or 0)]
                     for node in nodes]
        for i, position in enumerate(positions):
            if position == [0.0, 0.0]:
                angle = (i / max(1, len(nodes))) * math.tau
                positions[i] = [width / 2 + math.cos(angle) * width / 3,
                                height / 2 + math.sin(angle) * height / 3]
        edges = [(index[e["source"]], index[e["target"]]) for e in self.edges()
                 if e["source"] in index and e["target"] in index]
        for step in range(iterations):
            forces = [[0.0, 0.0] for _ in nodes]
            for i in range(len(nodes)):
                for j in range(i + 1, len(nodes)):
                    dx = positions[i][0] - positions[j][0]
                    dy = positions[i][1] - positions[j][1]
                    distance = max(8.0, math.hypot(dx, dy))
                    push = 26000.0 / (distance * distance)
                    forces[i][0] += dx / distance * push
                    forces[i][1] += dy / distance * push
                    forces[j][0] -= dx / distance * push
                    forces[j][1] -= dy / distance * push
            for a, b in edges:
                dx = positions[b][0] - positions[a][0]
                dy = positions[b][1] - positions[a][1]
                distance = max(1.0, math.hypot(dx, dy))
                pull = (distance - 140.0) * 0.006
                forces[a][0] += dx / distance * pull
                forces[a][1] += dy / distance * pull
                forces[b][0] -= dx / distance * pull
                forces[b][1] -= dy / distance * pull
            cooling = 1.0 - step / iterations
            for i in range(len(nodes)):
                positions[i][0] = min(width - 40, max(40, positions[i][0] + forces[i][0] * cooling))
                positions[i][1] = min(height - 40, max(40, positions[i][1] + forces[i][1] * cooling))
        placed = {}
        for node in nodes:
            i = index[node["id"]]
            placed[node["id"]] = (round(positions[i][0], 1), round(positions[i][1], 1))
            self.update_node(node["id"], x=placed[node["id"]][0], y=placed[node["id"]][1])
        return placed

    # ---- export ----
    def as_dict(self) -> dict:
        return {"project": self.project_id, "nodes": self.nodes(), "edges": self.edges(),
                "generated": _now()}

    def export_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.as_dict(), handle, indent=2)

    def export_dot(self) -> str:
        palette = {"START": "#41CD91", "GOAL": "#00FF88", "INTENT": "#4DA3FF",
                   "FACT": "#9AA7B4", "VULNERABILITY": "#FF4D4D", "HINT": "#FFC857",
                   "DIGEST": "#B98CFF"}
        lines = ["digraph zeus {", '  rankdir=LR; bgcolor="#000000";',
                 '  node [shape=box, style="rounded", fontname="monospace",'
                 ' fontcolor="#E6F1EC", color="#30463C"];',
                 '  edge [color="#41CD91", fontname="monospace", fontcolor="#9AA7B4"];']
        for node in self.nodes():
            label = node["title"].replace('"', "'")
            colour = palette.get(node["type"], "#41CD91")
            lines.append(f'  "{node["id"]}" [label="{label}\\n[{node["type"]}]",'
                         f' color="{colour}", fontcolor="{colour}"];')
        for edge in self.edges():
            lines.append(f'  "{edge["source"]}" -> "{edge["target"]}"'
                         f' [label="{edge["kind"]}"];')
        lines.append("}")
        return "\n".join(lines) + "\n"

    def export_mermaid(self) -> str:
        lines = ["flowchart LR"]
        for node in self.nodes():
            label = node["title"].replace('"', "'")
            lines.append(f'  {node["id"].replace("-", "_")}["{label}<br/>{node["type"]}"]')
        for edge in self.edges():
            lines.append(f'  {edge["source"].replace("-", "_")} -->|{edge["kind"]}| '
                         f'{edge["target"].replace("-", "_")}')
        return "\n".join(lines) + "\n"

    def import_dict(self, payload: dict) -> dict:
        mapping: dict[str, str] = {}
        added = {"nodes": 0, "edges": 0, "skipped": 0}
        for entry in payload.get("nodes", []):
            try:
                created = self.add_node(
                    entry.get("type", "FACT"), entry.get("title", "untitled"),
                    entry.get("description", ""), entry.get("status", "open"),
                    entry.get("source", ""), entry.get("evidence", ""),
                    entry.get("confidence", "hypothesis"), entry.get("action", ""),
                    entry.get("approval_state", "not requested"),
                    float(entry.get("x") or 0), float(entry.get("y") or 0))
                mapping[entry.get("id", created["id"])] = created["id"]
                added["nodes"] += 1
            except GraphError:
                added["skipped"] += 1
        for entry in payload.get("edges", []):
            source = mapping.get(entry.get("source", ""))
            target = mapping.get(entry.get("target", ""))
            if not source or not target:
                added["skipped"] += 1
                continue
            try:
                self.add_edge(source, target, entry.get("kind", "Related to"),
                              entry.get("label", ""))
                added["edges"] += 1
            except GraphError:
                added["skipped"] += 1
        return added


# v10 dual graph (asset coverage + campaign exploration) is implemented in a
# separate module and re-exported here so existing imports and tests keep
# working while providing the extended surface from one place.
from .dual_graph import (  # noqa: E402,F401
    ASSET_EDGE_KINDS,
    ASSET_KINDS,
    EXPLORATION_KINDS,
    LINEAGE_KINDS,
    AssetGraph,
    DualGraph,
    ExplorationGraph,
    auto_hook_finding,
    auto_hook_scan,
    auto_hook_traffic,
    hook_evidence_link,
    normalise_ip,
    root_domain_of,
    subdomain_of,
)
