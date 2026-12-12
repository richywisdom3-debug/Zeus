"""EVOLUTION workspace: the genome helix, registry, generations and promotion.

The engine's own genome controls stay exactly as they were — this page *extends*
them. Above the raw gene editors sits the evolutionary intelligence layer:

* a double-helix view where every rung is a real gene,
* the gene registry with per-gene identifiers, bounds, dependencies and rules,
* candidate proposal (mutation / recombination), sandboxed evaluation,
* fitness breakdown, champions, lineage and rollback.

Nothing on this page promotes a candidate without an explicit confirmation, and
the live planner genome is only ever written through the engine's own clamp path.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QDoubleSpinBox, QGridLayout, QHBoxLayout, QLabel, QPushButton,
    QScrollArea, QSplitter, QTabWidget, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel, StatTile
from ..widgets.dna import HelixLegend, HelixView
from ..widgets.panel import Panel
from ..widgets.tasks import run_async
from ..widgets.terminal import LogView
from .base import Workspace

DIMENSION_ORDER = ("accuracy", "reliability", "finding_quality", "fp_rate",
                    "efficiency", "resource", "regression", "coverage",
                    "crypto_accuracy", "defensive_quality")


class EvolutionWorkspace(Workspace):
    key = "evolution"
    label = "EVOLUTION"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        # ---- header strip: genome state at a glance ----
        strip = QWidget()
        strip_layout = QHBoxLayout(strip)
        strip_layout.setContentsMargins(0, 0, 0, 0)
        strip_layout.setSpacing(SPACE["sm"])
        self.tile_generation = StatTile("Generation", self.theme)
        self.tile_fitness = StatTile("Champion fitness", self.theme)
        self.tile_genes = StatTile("Genes registered", self.theme)
        self.tile_runs = StatTile("Evaluations", self.theme)
        self.tile_mutations = StatTile("Mutations", self.theme)
        for tile in (self.tile_generation, self.tile_fitness, self.tile_genes,
                     self.tile_runs, self.tile_mutations):
            strip_layout.addWidget(tile, 1)
        root.addWidget(strip)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        # ---- helix ----
        helix_panel = Panel("Genome helix", self.theme, caption="live registry")
        self.helix = HelixView(self.theme)
        self.helix.geneHovered.connect(self._on_hover)
        self.helix.geneSelected.connect(self._on_select)
        helix_panel.add(self.helix, 1)
        helix_panel.add(HelixLegend(self.theme))
        splitter.addWidget(helix_panel)

        # ---- right column: detail + tabs ----
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(SPACE["sm"])

        detail_panel = Panel("Gene detail", self.theme, caption="selected rung")
        self.detail = LogView(self.theme, max_blocks=200, wrap=True, timestamp=False,
                              read_only=True)
        self.detail.setMinimumHeight(150)
        detail_panel.add(self.detail, 1)
        right_layout.addWidget(detail_panel, 2)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._build_registry(), "REGISTRY")
        self.tabs.addTab(self._build_lab(), "LAB")
        self.tabs.addTab(self._build_memory(), "MEMORY")
        self.tabs.addTab(self._build_editors(), "GENOME")
        right_layout.addWidget(self.tabs, 3)
        splitter.addWidget(right)
        splitter.setStretchFactor(0, 5)
        splitter.setStretchFactor(1, 6)
        splitter.setSizes([620, 700])
        root.addWidget(splitter, 1)

        self._editors: dict[str, QDoubleSpinBox] = {}
        self._build_genes()
        self.refresh()

    # ------------------------------------------------------------------ tabs
    def _build_registry(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["xs"])
        self.registry_tree = QTreeWidget()
        self.registry_tree.setColumnCount(4)
        self.registry_tree.setHeaderLabels(["GENE", "ID", "VALUE", "RULE"])
        self.registry_tree.setRootIsDecorated(True)
        self.registry_tree.setAlternatingRowColors(False)
        self.registry_tree.setUniformRowHeights(True)
        self.registry_tree.itemSelectionChanged.connect(self._on_registry_pick)
        layout.addWidget(self.registry_tree, 1)
        note = QLabel(
            "Every row is the registry record itself: identifier, live value, "
            "bounds and validation rule. Engine genes are the planner's own "
            "GENOME_SCHEMA; application genes are registered by ZEUS on top.")
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {self.theme.palette.muted}; font-size:"
                           f" {self.theme.typography.micro_size}pt;")
        layout.addWidget(note)
        return host

    def _build_lab(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        controls = QGridLayout()
        controls.setHorizontalSpacing(SPACE["sm"])
        controls.setVerticalSpacing(SPACE["xs"])
        self.rate_box = QDoubleSpinBox()
        self.rate_box.setRange(0.02, 0.9)
        self.rate_box.setSingleStep(0.02)
        self.rate_box.setValue(0.15)
        self.strength_box = QDoubleSpinBox()
        self.strength_box.setRange(0.1, 3.0)
        self.strength_box.setSingleStep(0.1)
        self.strength_box.setValue(1.0)
        self.seed_box = QDoubleSpinBox()
        self.seed_box.setRange(0, 2 ** 31 - 1)
        self.seed_box.setDecimals(0)
        self.seed_box.setValue(0)
        self.seed_box.setSpecialValueText("auto")
        self.suite_box = QComboBox()
        self.suite_box.addItems(["full", "validation", "security",
                                 "dependencies", "performance"])
        controls.addWidget(MicroLabel("MUTATION RATE"), 0, 0)
        controls.addWidget(self.rate_box, 0, 1)
        controls.addWidget(MicroLabel("STRENGTH"), 0, 2)
        controls.addWidget(self.strength_box, 0, 3)
        controls.addWidget(MicroLabel("SEED"), 1, 0)
        controls.addWidget(self.seed_box, 1, 1)
        controls.addWidget(MicroLabel("SUITE"), 1, 2)
        controls.addWidget(self.suite_box, 1, 3)
        layout.addLayout(controls)

        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE["xs"])
        self.baseline_button = QPushButton("SNAPSHOT LIVE")
        self.baseline_button.setProperty("role", "ghost")
        self.propose_button = QPushButton("PROPOSE")
        self.propose_button.setProperty("role", "secondary")
        self.recombine_button = QPushButton("RECOMBINE")
        self.recombine_button.setProperty("role", "secondary")
        self.evaluate_button = QPushButton("EVALUATE")
        self.evaluate_button.setProperty("role", "ghost")
        self.promote_button = QPushButton("PROMOTE")
        self.promote_button.setProperty("role", "primary")
        self.rollback_button = QPushButton("ROLLBACK")
        self.rollback_button.setProperty("role", "ghost")
        for button in (self.baseline_button, self.propose_button,
                       self.recombine_button, self.evaluate_button,
                       self.promote_button, self.rollback_button):
            buttons.addWidget(button)
        layout.addLayout(buttons)

        self.candidate_box = QComboBox()
        layout.addWidget(MicroLabel("CANDIDATE"))
        layout.addWidget(self.candidate_box)

        self.outcome = LogView(self.theme, max_blocks=400, wrap=True, timestamp=True,
                               read_only=True)
        layout.addWidget(self.outcome, 1)

        # ---- measured fitness: the genome applied, then really run ----
        fitness_row = QHBoxLayout()
        fitness_row.setSpacing(SPACE["xs"])
        self.fitness_button = QPushButton("MEASURE FITNESS")
        self.fitness_button.setProperty("role", "secondary")
        self.fitness_button.setToolTip(
            "Apply the candidate to the live agent, run a real probe plan, and "
            "score only the dimensions those runs actually observed.")
        self.fit_reference = QDoubleSpinBox()
        self.fit_reference.setRange(0.0, 600.0)
        self.fit_reference.setDecimals(2)
        self.fit_reference.setSingleStep(0.5)
        self.fit_reference.setValue(0.0)
        self.fit_reference.setSpecialValueText("self-relative")
        self.fit_reference.setToolTip(
            "Optional reference wall time for the same plan. When supplied, "
            "efficiency becomes comparable between experiments.")
        fitness_row.addWidget(self.fitness_button)
        fitness_row.addWidget(MicroLabel("REFERENCE S"))
        fitness_row.addWidget(self.fit_reference)
        fitness_row.addStretch(1)
        layout.addLayout(fitness_row)

        self.mapping_label = MicroLabel("")
        layout.addWidget(self.mapping_label)
        self.fitness_view = LogView(self.theme, max_blocks=300, wrap=True,
                                    timestamp=True, read_only=True)
        layout.addWidget(self.fitness_view, 1)
        self.fitness_button.clicked.connect(self._measure_fitness)

        self.baseline_button.clicked.connect(self._snapshot_live)
        self.propose_button.clicked.connect(self._propose)
        self.recombine_button.clicked.connect(self._recombine)
        self.evaluate_button.clicked.connect(self._evaluate)
        self.promote_button.clicked.connect(self._promote)
        self.rollback_button.clicked.connect(self._rollback)
        return host

    def _mapped_genes(self, genes: dict) -> tuple[list, list]:
        from ..fitness_harness import GENES_TO_RUNTIME

        mapped = sorted(name for name in genes if name in GENES_TO_RUNTIME)
        return mapped, sorted(name for name in genes if name not in GENES_TO_RUNTIME)

    def _measure_fitness(self) -> None:
        """Run a real experiment for the selected candidate."""
        uid = self.candidate_box.currentData() or self.candidate_box.currentText()
        if not uid:
            self.fitness_view.append_line("select a candidate first", "warn",
                                          timestamp=False)
            return
        self.fitness_button.setEnabled(False)
        self.fitness_view.clear_log()
        reference = float(self.fit_reference.value()) or None

        def work():
            from ..fitness_harness import FitnessHarness

            genome = self.ctx.db.genome(uid)
            if not genome:
                raise RuntimeError(f"unknown genome {uid}")
            genes = dict(genome.get("genes") or {})
            harness: FitnessHarness = self.ctx.engine.fitness_harness(
                self.ctx.evolution.registry)
            return harness.run_experiment(
                uid, genes, ["probe-alpha", "probe-beta", "probe-gamma"],
                reference_seconds=reference)

        def done(exp) -> None:
            self.fitness_button.setEnabled(True)
            self.fitness_view.append_line(
                f"experiment {exp.uid}  genome {exp.genome_uid}  seed {exp.seed}",
                "dim", timestamp=False)
            mapped, unmapped = self._mapped_genes(exp.genes)
            self.mapping_label.setText(
                f"{len(mapped)}/{len(exp.genes)} genes reach the runtime · "
                f"{len(unmapped)} registry-only")
            for measure in exp.measurements:
                self.fitness_view.append_line(
                    f"{measure.name:<18}{measure.value:>6.3f}   "
                    f"{measure.source} (n={measure.samples})", "ok", timestamp=False)
            for name in exp.report.missing:
                self.fitness_view.append_line(
                    f"{name:<18}  —   unmeasured: no run in this plan observed it",
                    "dim", timestamp=False)
            self.fitness_view.append_line(
                f"fitness {exp.report.total:.4f} ({exp.report.grade}) "
                f"over {exp.elapsed:.2f}s", "ok", timestamp=False)
            self.fitness_view.append_line(exp.reproduce(), "dim", timestamp=False)
            self.refresh()

        def failed(message: str) -> None:
            self.fitness_button.setEnabled(True)
            self.fitness_view.append_line(f"measurement failed: {message}", "danger",
                                          timestamp=False)

        run_async(self, work, done, failed, name="zeus-fitness")

    def _build_memory(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["xs"])
        self.memory_tree = QTreeWidget()
        self.memory_tree.setColumnCount(5)
        self.memory_tree.setHeaderLabels(["RECORD", "GENOME", "GENERATION",
                                          "FITNESS", "STATUS"])
        self.memory_tree.setUniformRowHeights(True)
        self.memory_tree.itemSelectionChanged.connect(self._on_memory_pick)
        layout.addWidget(self.memory_tree, 2)
        self.fitness_view = LogView(self.theme, max_blocks=200, wrap=True,
                                     timestamp=False, read_only=True)
        self.fitness_view.setMinimumHeight(120)
        layout.addWidget(MicroLabel("FITNESS BREAKDOWN (SELECTED GENOME)"))
        layout.addWidget(self.fitness_view, 1)
        return host

    def _build_editors(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        holder = QWidget()
        holder.setStyleSheet("background: transparent;")
        self.grid = QGridLayout(holder)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setHorizontalSpacing(SPACE["md"])
        self.grid.setVerticalSpacing(4)
        scroll.setWidget(holder)
        controls = QHBoxLayout()
        controls.setSpacing(SPACE["xs"])
        self.apply_button = QPushButton("APPLY TO PLANNER")
        self.apply_button.setProperty("role", "primary")
        self.mutate_button = QPushButton("ENGINE MUTATE")
        self.mutate_button.setProperty("role", "ghost")
        self.reset_button = QPushButton("RESET")
        self.reset_button.setProperty("role", "ghost")
        self.save_button = QPushButton("SAVE")
        self.save_button.setProperty("role", "ghost")
        controls.addWidget(self.reset_button)
        controls.addStretch(1)
        controls.addWidget(self.save_button)
        controls.addWidget(self.mutate_button)
        controls.addWidget(self.apply_button)
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])
        layout.addWidget(scroll, 1)
        note = QLabel(
            "These controls write the engine's live genome through its own "
            "clamp path — exactly as before. Evolution candidates never touch it "
            "until you promote one.")
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {self.theme.palette.muted}; font-size:"
                           f" {self.theme.typography.micro_size}pt;")
        layout.addWidget(note)
        layout.addLayout(controls)
        self.apply_button.clicked.connect(self._apply)
        self.mutate_button.clicked.connect(self._mutate)
        self.reset_button.clicked.connect(self._reset)
        self.save_button.clicked.connect(self._save)
        return host

    # ----------------------------------------------------------------- genes
    def _build_genes(self) -> None:
        engine = self.ctx.engine.engine
        schema = dict(getattr(engine, "GENOME_SCHEMA", {}))
        genome = self.ctx.engine.genome
        row = 0
        for name, spec in schema.items():
            low, high, _step, kind = spec
            caption = name.replace("_", " ").upper()
            label = MicroLabel(caption)
            label.setToolTip(f"range {low} – {high} ({kind})")
            editor = QDoubleSpinBox()
            editor.setRange(float(low), float(high))
            editor.setDecimals(0 if kind == "int" else 3)
            editor.setSingleStep(1.0 if kind == "int" else 0.05)
            editor.setValue(float(genome.get(name)))
            editor.setProperty("gene", name)
            self._editors[name] = editor
            self.grid.addWidget(label, row, 0)
            self.grid.addWidget(editor, row, 1)
            row += 1
        if not schema:
            self.grid.addWidget(QLabel("Genome schema unavailable"), 0, 0)

    def _gene_rows(self) -> list[dict]:
        registry = self.ctx.registry
        champion = self.ctx.evolution.live
        rows: list[dict] = []
        mutations = self.ctx.db.mutations(limit=400)
        counts: dict[str, int] = {}
        for record in mutations:
            counts[record["gene"]] = counts.get(record["gene"], 0) + 1
        for gene in registry.all():
            value = champion.get(gene.name, gene.default)
            reason = gene.validate(value) if value is not None else "no value"
            rows.append({
                "identifier": gene.identifier, "name": gene.name,
                "category": gene.category, "kind": gene.kind,
                "value": value, "min": gene.low, "max": gene.high,
                "unit": gene.unit, "description": gene.description,
                "version": gene.version, "dependencies": list(gene.deps),
                "rule": gene.rule_hint or ("within bounds" if not reason else reason),
                "valid": not reason, "reason": reason, "origin": gene.origin,
                "mutations": counts.get(gene.name, 0),
            })
        return rows

    # ----------------------------------------------------------------- refresh
    def refresh(self) -> None:
        genome = self.ctx.engine.genome
        for name, editor in self._editors.items():
            editor.blockSignals(True)
            editor.setValue(float(genome.get(name)))
            editor.blockSignals(False)
        rows = self._gene_rows()
        self.helix.set_genome(rows)
        self._fill_registry(rows)
        self._fill_memory()
        self._fill_candidates()
        state = self.ctx.evolution.state()
        champion = state.get("genome") or {}
        self.tile_generation.set_value(str(state.get("generation", 0)))
        fitness = float(champion.get("fitness") or 0.0)
        self.tile_fitness.set_value(f"{fitness:.3f}", min(1.0, fitness))
        self.tile_genes.set_value(str(state.get("gene_count", 0)))
        self.tile_runs.set_value(str(state.get("runs", 0)))
        self.tile_mutations.set_value(str(state.get("mutation_count", 0)))
        if self.helix.selected_gene() is None and rows:
            self._show_detail(rows[0])

    def _fill_registry(self, rows: list[dict]) -> None:
        tree = self.registry_tree
        selected = None
        current = tree.currentItem()
        if current is not None:
            selected = current.data(0, Qt.ItemDataRole.UserRole)
        tree.blockSignals(True)
        tree.clear()
        grouped: dict[str, list[dict]] = {}
        for row in rows:
            grouped.setdefault(row["category"], []).append(row)
        for category in sorted(grouped):
            parent = QTreeWidgetItem(tree)
            parent.setText(0, category.upper())
            parent.setText(1, f"{len(grouped[category])} genes")
            parent.setFirstColumnSpanned(False)
            for row in sorted(grouped[category], key=lambda r: r["name"]):
                item = QTreeWidgetItem(parent)
                item.setText(0, row["name"])
                item.setText(1, row["identifier"])
                value = row["value"]
                item.setText(2, f"{value:g}" if isinstance(value, (int, float)) else "—")
                item.setText(3, "ok" if row["valid"] else f"rejected: {row['reason']}")
                item.setData(0, Qt.ItemDataRole.UserRole, row)
                if selected and row["identifier"] == selected:
                    tree.setCurrentItem(item)
        tree.blockSignals(False)
        tree.expandAll()

    def _fill_memory(self) -> None:
        db = self.ctx.db
        self.memory_tree.clear()
        champion = db.current_champion()
        if champion:
            item = QTreeWidgetItem(self.memory_tree)
            item.setText(0, "current champion")
            item.setText(1, champion["genome_uid"])
            item.setText(3, f"{float(champion.get('fitness') or 0):.3f}")
            item.setText(4, f"set by {champion.get('actor', 'operator')}")
        for record in db.genomes(limit=60):
            item = QTreeWidgetItem(self.memory_tree)
            item.setText(0, record.get("origin") or "candidate")
            item.setText(1, record.get("uid", ""))
            item.setText(2, str(record.get("generation", 0)))
            item.setText(3, f"{float(record.get('fitness') or 0):.3f}")
            item.setText(4, record.get("status", ""))
            item.setData(0, Qt.ItemDataRole.UserRole, record.get("uid"))
        for rollback in db.rollbacks(limit=8):
            item = QTreeWidgetItem(self.memory_tree)
            item.setText(0, "rollback")
            item.setText(1, rollback.get("to_uid", ""))
            item.setText(4, rollback.get("reason", ""))
        self.memory_tree.expandAll()

    def _fill_candidates(self) -> None:
        current = self.candidate_box.currentData()
        self.candidate_box.blockSignals(True)
        self.candidate_box.clear()
        for record in self.ctx.db.genomes(limit=60):
            if record.get("status") == "champion":
                continue
            label = (f"{record['uid']}  ·  gen {record.get('generation', 0)}  ·  "
                     f"{record.get('status', '')}  ·  "
                     f"{float(record.get('fitness') or 0):.3f}")
            self.candidate_box.addItem(label, record["uid"])
        if current:
            index = self.candidate_box.findData(current)
            if index >= 0:
                self.candidate_box.setCurrentIndex(index)
        self.candidate_box.blockSignals(False)

    # ----------------------------------------------------------------- detail
    def _on_hover(self, gene: dict | None) -> None:
        if gene is not None:
            self._show_detail(gene)

    def _on_select(self, gene: dict) -> None:
        self._show_detail(gene)
        self.ctx.play("select")

    def _show_detail(self, gene: dict) -> None:
        view = self.detail
        view.clear_log()
        value = gene.get("value")
        lines = [
            ("GENE", gene.get("name", "—")),
            ("ID", gene.get("identifier", "—")),
            ("CATEGORY", gene.get("category", "—")),
            ("FUNCTION", gene.get("description", "—")),
            ("VALUE", f"{value:g}" if isinstance(value, (int, float)) else "—"),
            ("RANGE", f"{gene.get('min'):g} … {gene.get('max'):g} "
                      f"({gene.get('kind', '')})"
             if isinstance(gene.get("min"), (int, float)) else "—"),
            ("UNIT", gene.get("unit") or "—"),
            ("DEPENDENCIES", ", ".join(gene.get("dependencies") or []) or "none"),
            ("VERSION", f"v{gene.get('version', 1)} · origin {gene.get('origin', 'app')}"),
            ("MUTATIONS", str(gene.get("mutations", 0))),
            ("VALIDATION", "valid" if gene.get("valid") else
             f"rejected — {gene.get('reason')}"),
            ("RULE", gene.get("rule") or "—"),
        ]
        for caption, text in lines:
            view.append_line(f"{caption:<13}{text}", "dim", timestamp=False)

    def _on_registry_pick(self) -> None:
        item = self.registry_tree.currentItem()
        if item is None:
            return
        record = item.data(0, Qt.ItemDataRole.UserRole)
        if record:
            self._show_detail(record)
            self.helix.select(record["identifier"])

    def _on_memory_pick(self) -> None:
        item = self.memory_tree.currentItem()
        if item is None:
            return
        uid = item.data(0, Qt.ItemDataRole.UserRole)
        if not uid:
            return
        runs = self.ctx.db.evolution_runs(uid, limit=1)
        self.fitness_view.clear_log()
        if not runs:
            self.fitness_view.append_line(f"{uid}: no evaluation recorded", "dim",
                                          timestamp=False)
            return
        metrics = runs[0].get("metrics") or {}
        passed = bool(runs[0].get("passed"))
        self.fitness_view.append_line(
            f"{uid}  fitness {float(runs[0].get('fitness') or 0):.3f}  "
            f"{'PASS' if passed else 'FAIL'}", "ok" if passed else "err",
            timestamp=False)
        for name in DIMENSION_ORDER:
            if name in metrics:
                bar = "█" * int(round(float(metrics[name]) * 18))
                self.fitness_view.append_line(
                    f"{name:<18}{float(metrics[name]):.3f}  {bar}", "dim",
                    timestamp=False)
        missing = [name for name in DIMENSION_ORDER if name not in metrics]
        if missing:
            self.fitness_view.append_line(
                f"unmeasured: {', '.join(missing)}", "dim", timestamp=False)

    # ----------------------------------------------------------------- actions
    def _snapshot_live(self) -> None:
        record = self.ctx.evolution.seed_baseline(
            dict(self.ctx.evolution.live))
        self.refresh()
        self.notify(f"Snapshot recorded as {record['uid']}", "ok")

    def _propose(self) -> None:
        seed = int(self.seed_box.value()) or None
        candidate = self.ctx.evolution.propose(
            rate=self.rate_box.value(), strength=self.strength_box.value(),
            seed=seed)
        self._report_candidate(candidate)
        self.refresh()

    def _recombine(self) -> None:
        genomes = [record for record in self.ctx.db.genomes(limit=60)
                   if record.get("origin") in ("mutation", "recombination",
                                                "baseline")]
        if len(genomes) < 2:
            self.notify("Recombination needs two recorded genomes", "warn")
            return
        left, right = genomes[0]["uid"], genomes[1]["uid"]
        try:
            candidate = self.ctx.evolution.recombine(left, right)
        except Exception as exc:  # noqa: BLE001 - surfaced
            self.notify(f"Recombination failed: {exc}", "err")
            return
        self._report_candidate(candidate)
        self.refresh()

    def _report_candidate(self, candidate: dict) -> None:
        self.outcome.append_line(
            f"{candidate['uid']} · {candidate['origin']} · gen "
            f"{candidate.get('generation', 0)} · seed {candidate.get('seed')}",
            "warn" if candidate.get("rejected") else "ok")
        for change in candidate.get("changes", [])[:40]:
            mark = "✓" if change["accepted"] else "✗"
            self.outcome.append_line(
                f"  {mark} {change['gene']:<24} {change['old']:>8.3f} → "
                f"{change['new']:>8.3f}  {change['strategy']}"
                + (f"  ({change['reason']})" if change["reason"] else ""), "dim")
        if candidate.get("rejected"):
            self.outcome.append_line(
                "  candidate rejected by validation — not eligible for evaluation",
                "err")

    def _evaluate(self) -> None:
        uid = self.candidate_box.currentData()
        if not uid:
            self.notify("Select a candidate first", "warn")
            return
        suite = self.suite_box.currentText()
        self.outcome.append_line(f"evaluating {uid} in sandbox ({suite})…", "info")
        run_async(self, lambda: self.ctx.evolution.evaluate(uid, suite),
                  on_done=self._evaluated,
                  on_error=lambda detail: self.notify(f"Evaluation failed: {detail}",
                                                      "err"))

    def _evaluated(self, result: dict) -> None:
        fitness = result["fitness"]
        self.outcome.append_line(
            f"{result['uid']} · {'PASS' if result['passed'] else 'FAIL'} · "
            f"fitness {fitness['total']:.3f} ({fitness['grade']})", 
            "ok" if result["passed"] else "warn")
        for check in result.get("checks", []):
            self.outcome.append_line(
                f"  {'✓' if check['passed'] else '✗'} {check['name']}: "
                f"{check['detail'] if isinstance(check['detail'], str) else check['detail']}",
                "dim")
        self.refresh()

    def _promote(self) -> None:
        uid = self.candidate_box.currentData()
        if not uid:
            self.notify("Select a candidate first", "warn")
            return
        comparison = self.ctx.evolution.compare(uid)
        verdict = comparison["verdict"]["verdict"]
        if not self.confirm(
                "Promote genome",
                f"Candidate {uid}\n\nVerdict vs champion: {verdict}\n"
                f"Fitness delta: {comparison['verdict']['delta']:+.3f}\n\n"
                "Promotion records a champion row, retires the previous "
                "champion and can be rolled back. The live planner genome is "
                "not written until you apply it in GENOME.",
                "PROMOTE", tone="warn"):
            return
        try:
            result = self.ctx.evolution.promote(uid, actor=self.ctx.operator(),
                                                note=f"verdict {verdict}",
                                                approve=True)
        except Exception as exc:  # noqa: BLE001 - surfaced
            self.notify(f"Promotion refused: {exc}", "err")
            return
        self.outcome.append_line(
            f"promoted {result['uid']} (previous {result['previous'] or 'none'})",
            "ok")
        self.ctx.play("submit")
        self.refresh()

    def _rollback(self) -> None:
        if not self.confirm("Roll back champion",
                             "Restore the previous champion from the lineage. "
                             "The rollback itself is recorded as a promotion so "
                             "the history stays complete.", "ROLLBACK"):
            return
        try:
            result = self.ctx.evolution.rollback(actor=self.ctx.operator())
        except Exception as exc:  # noqa: BLE001 - surfaced
            self.notify(f"Rollback refused: {exc}", "err")
            return
        self.outcome.append_line(
            f"rolled back to {result['restored']} (from {result['from']})", "warn")
        self.refresh()

    # ------------------------------------------------------- engine editors
    def _values(self) -> dict:
        return {name: editor.value() for name, editor in self._editors.items()}

    def _apply(self) -> None:
        genome = self.ctx.engine.genome
        allowed = set(getattr(self.ctx.engine.engine, "GENOME_SCHEMA", {}))
        for name, value in self._values().items():
            if name in allowed:
                genome.genes[name] = value
        genome.clamp()
        self.ctx.evolution.live.update(dict(genome.genes))
        self.ctx.db.audit(self.ctx.operator(), "genome.applied", dict(genome.genes))
        self.refresh()
        self.notify("Genome applied and clamped", "ok")
        self.ctx.play("submit")

    def _mutate(self) -> None:
        genome = self.ctx.engine.genome
        genome.mutate(rate=0.25, strength=0.6).clamp()
        self.ctx.evolution.live.update(dict(genome.genes))
        self.ctx.db.audit(self.ctx.operator(), "genome.mutated", dict(genome.genes))
        self.refresh()
        self.notify("Genome mutated", "warn")

    def _reset(self) -> None:
        genome = self.ctx.engine.genome
        engine = self.ctx.engine.engine
        defaults = dict(getattr(engine, "DEFAULT_GENOME", {}))
        genome.genes.update(defaults)
        genome.clamp()
        self.ctx.evolution.live.update(dict(genome.genes))
        self.ctx.db.audit(self.ctx.operator(), "genome.reset", dict(genome.genes))
        self.refresh()
        self.notify("Genome reset to defaults", "ok")

    def _save(self) -> None:
        self.ctx.config.set("app.genome", self._values())
        self.notify("Genome defaults saved to configuration", "ok")
        self.ctx.db.audit(self.ctx.operator(), "genome.saved", self._values())

    # ----------------------------------------------------------------- theme
    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        for view in (self.detail, self.outcome, self.fitness_view):
            view.set_theme(theme)
        self.helix.set_theme(theme)


__all__ = ["EvolutionWorkspace"]
