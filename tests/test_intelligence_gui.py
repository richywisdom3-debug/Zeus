"""The DNA helix and the two intelligence workspaces (offscreen)."""
from __future__ import annotations

import math
import threading

import pytest
from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QPainter, QPixmap

from zeus.widgets.dna import HelixView

GENES = [
    {"identifier": "ZG-PE-scan_timeout", "name": "scan_timeout", "category":
     "performance", "value": 0.55, "min": 0.1, "max": 5.0, "kind": "float",
     "version": 1, "origin": "app", "dependencies": [], "rule": "≤ 5 s",
     "valid": True},
    {"identifier": "ZG-RE-verify_tls", "name": "verify_tls", "category":
     "reliability", "value": 1, "min": 0, "max": 1, "kind": "int", "version": 1,
     "origin": "engine", "dependencies": [], "rule": "must stay enabled",
     "valid": True},
    {"identifier": "ZG-CR-crypto_chi_square", "name": "crypto_chi_square",
     "category": "crypto", "value": 2, "min": 1, "max": 4, "kind": "int",
     "version": 1, "origin": "app", "dependencies": [], "rule": "1..4",
     "valid": True},
]


def _render(widget) -> QPixmap:
    widget.resize(560, 620)
    widget.show()
    pixmap = QPixmap(widget.size())
    pixmap.fill(Qt.GlobalColor.black)
    widget.render(pixmap)
    return pixmap


def test_helix_positions_one_rung_per_gene(qapp, theme):
    view = HelixView(theme)
    view.set_genome(GENES)
    _render(view)
    assert len(view._draws) == len(GENES)
    assert set(view._centres) == {0, 1, 2}
    # Rungs are ordered top to bottom along the molecule.
    ys = [view._centres[index].y() for index in sorted(view._centres)]
    assert ys == sorted(ys)


def test_helix_encodes_each_gene_as_a_nucleotide_pair(qapp, theme):
    view = HelixView(theme)
    view.set_genome(GENES)
    for draw in view._draws:
        assert len(draw.base) == 2
        assert set(draw.base) <= set("ACGT")
    # The encoding is deterministic for the same identifier.
    again = HelixView(theme)
    again.set_genome(GENES)
    assert [d.base for d in view._draws] == [d.base for d in again._draws]


def test_helix_twists_like_a_double_helix(qapp, theme):
    view = HelixView(theme)
    view.set_genome(GENES)
    view._phase = 0.0
    _render(view)
    cx = view.width() / 2
    # Both ends of every rung are displaced from the axis by the helix phase.
    xs = [view._ends[i][0] - cx for i in sorted(view._ends)]
    assert any(abs(x) > 1 for x in xs)
    twist = view._twist()
    expected = [view._radii[i] * math.sin(i * twist) for i in sorted(view._ends)]
    assert xs == pytest.approx(expected, abs=1e-6)
    assert len({round(x, 4) for x in xs}) == len(xs)


def test_helix_selection_emits_real_gene(qapp, theme):
    view = HelixView(theme)
    view.set_genome([dict(gene) for gene in GENES])
    _render(view)
    seen: list[dict] = []
    view.geneSelected.connect(seen.append)
    view._hovered = 1
    view._select_relative(0)
    assert seen and seen[0]["name"] == "verify_tls"
    assert view.selected_gene()["identifier"] == "ZG-RE-verify_tls"
    view.select("ZG-CR-crypto_chi_square")
    assert view.selected_gene()["name"] == "crypto_chi_square"


def test_helix_handles_an_empty_registry(qapp, theme):
    view = HelixView(theme)
    view.set_genome([])
    pixmap = _render(view)
    assert pixmap.size().width() == 560
    assert view.hovered_gene() is None and view.selected_gene() is None


def test_helix_renders_with_reduced_motion(qapp, theme):
    theme.reduced_motion = True
    view = HelixView(theme)
    view.set_genome(GENES)
    _render(view)
    assert not view._timer.isActive()


@pytest.fixture()
def context(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("ZEUS_DATA_DIR", str(tmp_path))
    from zeus.app import build_context

    ctx, _controller = build_context(qapp)
    yield ctx


def test_evolution_workspace_exposes_the_new_layers(qapp, context):
    from zeus.workspaces import create

    workspace = create("evolution", context)
    workspace.on_show()
    assert workspace.tabs.count() == 4
    labels = [workspace.tabs.tabText(index) for index in range(workspace.tabs.count())]
    assert labels == ["REGISTRY", "LAB", "MEMORY", "GENOME"]
    assert workspace.registry_tree.topLevelItemCount() >= 8
    assert workspace.helix._draws
    # A fresh database has no champion yet, so MEMORY may legitimately be empty;
    # it must fill as soon as a genome is recorded.
    workspace._snapshot_live()
    assert workspace.memory_tree.topLevelItemCount() >= 2


def test_evolution_workspace_snapshot_and_propose(qapp, context):
    from zeus.workspaces import create

    workspace = create("evolution", context)
    workspace.on_show()
    workspace._snapshot_live()
    workspace.rate_box.setValue(0.3)
    workspace.propose_button.click()
    text = workspace.outcome.toPlainText()
    assert "seed" in text
    assert workspace.candidate_box.count() >= 1


def test_crypto_workspace_runs_real_analysis(qapp, context):
    from zeus.workspaces import create

    workspace = create("crypto", context)
    workspace.tabs.setCurrentIndex(0)
    # The analysis runs off the UI thread; drive the loop until it lands.
    workspace.input.setText("deadbeef")
    workspace._analyse()
    for _ in range(200):
        qapp.processEvents()
        if workspace.findings.topLevelItemCount():
            break
        threading.Event().wait(0.02)
    assert workspace.findings.topLevelItemCount() >= 1
    assert "entropy" in workspace.report.toPlainText()


def test_crypto_workspace_classical_and_history(qapp, context):
    import base64

    from zeus.crypto_lab import xor_bytes
    from zeus.workspaces import create

    workspace = create("crypto", context)
    plain = b"the quick brown fox jumps over the lazy dog and keeps running"
    workspace.input.setText(base64.b64encode(
        xor_bytes(plain, b"\x42")).decode())
    workspace._classical()
    assert workspace.candidates.topLevelItemCount() >= 1
    assert "best" in workspace.output.toPlainText()
    assert workspace.history.topLevelItemCount() >= 1


def test_crypto_workspace_primitive_selfcheck(qapp, context):
    from zeus.workspaces import create
    from zeus.workspaces.crypto_ws import _primitive_selfcheck

    results = _primitive_selfcheck()
    assert "verified" in results["AES-256-GCM"]
    assert "verified" in results["RSA-PSS 3072"]
    assert "verified" in results["HMAC-SHA256"]
    workspace = create("crypto", context)
    workspace._selfcheck_done(results)
    assert "AES-256-GCM" in workspace.primitives.toPlainText()


def test_crypto_workspace_math_panel(qapp, context):
    from zeus.workspaces import create

    workspace = create("crypto", context)
    workspace.input.setText("48656c6c6f20776f726c64")
    for index in range(workspace.math_kind.count()):
        workspace.math_kind.setCurrentIndex(index)
        workspace._math()
        assert workspace.math_output.toPlainText()


def test_crypto_workspace_is_registered(qapp):
    from zeus.workspaces import WORKSPACES
    from zeus.widgets.nav import PRIMARY, SECONDARY

    assert "crypto" in WORKSPACES
    keys = [entry[0] for entry in PRIMARY + SECONDARY]
    assert "crypto" in keys
