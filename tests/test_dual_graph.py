"""Dual asset/exploration graph: deterministic assets, lineage, anchors, coverage."""
from __future__ import annotations

import json

from zeus.database import Database
from zeus.dual_graph import (AssetGraph, DualGraph, ExplorationGraph, auto_hook_finding,
                             auto_hook_scan, auto_hook_traffic, hook_evidence_link)
from zeus.graph_model import GraphModel
from zeus.traffic import TrafficStore


def test_asset_upsert_is_deterministic_and_dedupes(workspace):
    graph = AssetGraph(workspace["db"], workspace["project_id"])
    first = graph.upsert("root_domain", "Example.Test")
    again = graph.upsert("root_domain", "example.test")
    other = graph.upsert("root_domain", "other.test")
    assert first["id"] == again["id"]
    assert other["id"] != first["id"]
    assert first["value"] == "example.test"
    assert len(graph.nodes(kind="root_domain")) == 2
    assert graph.find("root_domain", "EXAMPLE.test")["id"] == first["id"]
    assert graph.node(first["id"])["value"] == "example.test"


def test_asset_kinds_infer_parent_child_edges(workspace):
    graph = AssetGraph(workspace["db"], workspace["project_id"])
    root = graph.upsert("root_domain", "example.test")
    sub = graph.upsert("subdomain", "api.example.test")
    ip = graph.upsert("ip", "10.10.9.9")
    service = graph.upsert("service", "10.10.9.9:443", metadata={"host": "10.10.9.9", "port": 443})
    endpoint = graph.upsert("endpoint", "https://api.example.test/login")
    edges = {(e["source"], e["target"]): e["kind"] for e in graph.edges()}
    assert edges[(root["id"], sub["id"])] == "contains"
    assert edges[(ip["id"], service["id"])] == "exposes"
    app_id = next(node["id"] for node in graph.nodes(kind="app"))
    assert edges[(sub["id"], app_id)] == "hosts"
    assert edges[(app_id, endpoint["id"])] == "has_endpoint"
    # Re-upserting a child never duplicates its parent edge.
    graph.upsert("subdomain", "api.example.test")
    assert len(graph.edges()) == len(edges)


def test_exploration_lineage_and_edges(workspace):
    graph = DualGraph(workspace["db"], workspace["project_id"], "cmp-lineage")
    goal = graph.upsert_exploration("goal", "goal-1", title="Validate the lab")
    intent = graph.upsert_exploration("intent", "intent-1", title="Observe root")
    fact = graph.upsert_exploration("fact", "fact-1", title="HTTP 200")
    finding = graph.upsert_exploration("finding", "finding-1", title="Missing headers")
    hint = graph.upsert_exploration("hint", "hint-1", title="Try /admin")
    graph.link_exploration(goal["id"], intent["id"], "spawns")
    graph.link_exploration(intent["id"], fact["id"], "yields")
    graph.link_exploration(fact["id"], finding["id"], "proves")
    graph.link_exploration(fact["id"], hint["id"], "derived_from")

    nodes = graph.exploration.nodes(campaign_id="cmp-lineage")
    assert {n["kind"] for n in nodes} == {"goal", "intent", "fact", "finding", "hint"}
    kinds = {e["kind"] for e in graph.exploration.edges(campaign_id="cmp-lineage")}
    assert {"spawns", "yields", "proves", "derived_from"} <= kinds
    lineage = graph.lineage("cmp-lineage")
    assert {n["kind"] for n in lineage["nodes"]} == {"goal", "intent", "fact", "finding", "hint"}


def test_anchors_support_forward_and_reverse_lookup_without_duplicates(workspace):
    graph = DualGraph(workspace["db"], workspace["project_id"], "cmp-anchor")
    asset = graph.upsert_asset("subdomain", "api.example.test")
    intent = graph.upsert_exploration("intent", "intent-1", title="Observe")
    finding = graph.upsert_exploration("finding", "finding-1", title="Finding")

    first = graph.anchor(intent["id"], asset["id"], kind="observes", intent_id="intent-1")
    again = graph.anchor(intent["id"], asset["id"], kind="observes", intent_id="intent-1")
    graph.anchor(finding["id"], asset["id"], kind="proves")

    assert first["id"] == again["id"]
    assert len(graph.anchors_for_asset(asset["id"])) == 2
    assert len(graph.anchors_for_exploration(intent["id"])) == 1
    forward = graph.forward_lookup(intent["id"])
    assert forward[0]["asset_node_id"] == asset["id"]
    assert forward[0]["asset_value"] == "api.example.test"
    reverse = graph.reverse_lookup(asset["id"])
    assert reverse["asset"]["id"] == asset["id"]
    assert len(reverse["anchors"]) == 2
    activity = graph.asset_activity(asset["id"])
    assert activity["anchors"]


def test_coverage_and_untested_assets(workspace):
    db, pid = workspace["db"], workspace["project_id"]
    graph = DualGraph(db, pid, "cmp-cover")
    tested = graph.upsert_asset("endpoint", "https://lab.example.test/login")
    untested = graph.upsert_asset("endpoint", "https://lab.example.test/admin")
    intent = graph.upsert_exploration("intent", "intent-1", title="Observe login")
    graph.anchor(intent["id"], tested["id"])

    coverage = graph.coverage(campaign_id="cmp-cover")
    assert coverage["tested"] == 1
    assert coverage["total"] >= 2
    assert coverage["untested"] == coverage["total"] - 1
    untested_ids = {node["id"] for node in graph.untested_assets()}
    assert tested["id"] not in untested_ids
    assert untested["id"] in untested_ids

    # A second campaign's anchors raise project-wide coverage without touching the first.
    other = DualGraph(db, pid, "cmp-cover-2")
    other_intent = other.upsert_exploration("intent", "intent-2", title="Observe admin")
    other.anchor(other_intent["id"], untested["id"])
    assert graph.coverage(campaign_id="cmp-cover")["tested"] == 1
    assert graph.coverage(project_id=pid)["tested"] >= 2


def test_traffic_and_scan_hooks_are_idempotent(workspace):
    db, pid = workspace["db"], workspace["project_id"]
    exchange = {"id": "ex-1", "project_id": pid, "campaign_id": "cmp-hook",
                "method": "GET", "url": "https://api.example.test/login",
                "host": "api.example.test", "status": 200}
    first = auto_hook_traffic(db, pid, exchange)
    second = auto_hook_traffic(db, pid, exchange)
    assert first["fact_id"] == second["fact_id"]
    assert set(first["assets"]) == set(second["assets"])
    graph = DualGraph(db, pid, "cmp-hook")
    assert len(graph.exploration.nodes(campaign_id="cmp-hook", kind="fact")) == 1
    assert graph.coverage(campaign_id="cmp-hook")["tested"] >= 1

    scan_first = auto_hook_scan(db, pid, "api.example.test", {"open_ports": [443]})
    scan_second = auto_hook_scan(db, pid, "api.example.test", {"open_ports": [443]})
    assert scan_first.get("fact_id") == scan_second.get("fact_id")
    assets = AssetGraph(db, pid).nodes()
    keys = [(node["kind"], node["key"]) for node in assets]
    assert len(keys) == len(set(keys))


def test_evidence_hook_links_findings_to_exchanges(workspace):
    db, pid = workspace["db"], workspace["project_id"]
    store = TrafficStore(db, pid)
    exchange = store.record("GET", "https://lab.example.test/login", status=200,
                            response_body=b"welcome")
    # A link to an exchange that does not exist is a no-op, never an exception.
    assert hook_evidence_link(db, pid, "finding-1", "ex-does-not-exist") == {}

    result = hook_evidence_link(db, pid, "finding-1", exchange["id"], "401 on /login")
    assert result["fact_id"]
    assert result["anchors"]
    # The anchors carry the evidence link so a finding can be traced to traffic.
    rows = db.query("SELECT * FROM asset_anchors WHERE finding_id=? AND exchange_id=?",
                    ("finding-1", exchange["id"]))
    assert rows and all(row["exchange_id"] == exchange["id"] for row in rows)

    graph = DualGraph(db, pid, exchange.get("campaign_id") or "")
    fact = graph.exploration.find("fact", f"exchange:{exchange['id']}")
    assert fact is not None

    # A finding upserted from a scan anchors itself to the asset it describes.
    finding = auto_hook_finding(db, "finding-2", pid, "https://lab.example.test/login",
                                "Missing HSTS", severity="medium",
                                description="No Strict-Transport-Security header")
    assert finding["node_id"] and finding["assets"] and finding["anchors"]
    assert graph.anchors_for_exploration(finding["node_id"])


def test_integrity_and_export_are_consistent(workspace):
    db, pid = workspace["db"], workspace["project_id"]
    graph = DualGraph(db, pid, "cmp-export")
    asset = graph.upsert_asset("root_domain", "example.test")
    intent = graph.upsert_exploration("intent", "intent-1", title="Observe")
    graph.anchor(intent["id"], asset["id"])
    integrity = graph.integrity()
    assert integrity["ok"] is True
    assert integrity["problems"] == []
    exported = graph.export("cmp-export")
    assert exported["assets"]
    assert exported["exploration"]
    assert exported["anchors"]
    json.dumps(exported)  # must be JSON-serialisable for reports


def test_existing_graph_model_and_database_survive_the_v10_schema(workspace):
    db, pid = workspace["db"], workspace["project_id"]
    graph = AssetGraph(db, pid)
    graph.upsert("root_domain", "example.test")
    # Backward compatibility: the pre-v10 attack-path graph still works.
    model = GraphModel(db, pid)
    assert model is not None
    # Reopening the file keeps every v10 row (additive, idempotent migration).
    reopened = Database(workspace["root"] / "data" / "zeus.db")
    try:
        assert [n["value"] for n in AssetGraph(reopened, pid).nodes()] == ["example.test"]
        version = reopened.query_one("SELECT value FROM meta WHERE key='schema_version'")
        assert version and int(version["value"]) >= 3
    finally:
        reopened.close()


def test_coverage_counters_are_cached_but_never_stale(workspace):
    """A hot cache must still reflect writes that happened a moment ago."""
    from zeus.dual_graph import AssetGraph, DualGraph

    pid = workspace["project_id"]
    graph = DualGraph(workspace["db"], pid, "cmp-cache")
    assets = AssetGraph(workspace["db"], pid)

    first = graph.coverage(project_id=pid)
    assert first["total"] == 0 and first["tested"] == 0

    asset = assets.upsert("endpoint", "https://lab.example.test/cache")
    second = graph.coverage(project_id=pid)
    # one endpoint materialises its root domain, subdomain, service and app too
    assert second["total"] == first["total"] + 5, "cached counters were served after an insert"

    node = graph.upsert_exploration("intent", "cache-intent", title="t")
    graph.anchor(node["id"], asset["id"], campaign_id="cmp-cache", exchange_id="x-1")
    third = graph.coverage(project_id=pid, campaign_id="cmp-cache")
    assert third["tested"] == 1, "cached counters missed a new anchor"

    # a repeated read is served from the cache and stays correct
    again = graph.coverage(project_id=pid, campaign_id="cmp-cache")
    assert again["tested"] == third["tested"] and again["total"] == third["total"]
