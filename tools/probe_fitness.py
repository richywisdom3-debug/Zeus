import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")

from zeus.engine_service import EngineService  # noqa: E402
from zeus.fitness_harness import FitnessHarness  # noqa: E402
from zeus.genome import GeneRegistry  # noqa: E402

scratch = Path(tempfile.mkdtemp(prefix="zeus-fh-"))
root = scratch / "data"
svc = EngineService(root, root / "zeus.db")
try:
    registry = GeneRegistry(dict(svc.engine.GENOME_SCHEMA),
                            dict(svc.engine.DEFAULT_GENOME))
    genes = registry.defaults()
    print("gene count:", len(genes))

    harness = svc.fitness_harness(registry)
    mapping = harness.mapping(genes)
    print("mapped genes:", len(mapping), "unmapped:", len(harness.unmapped(genes)))
    print("unmapped sample:", harness.unmapped(genes)[:6])

    before = svc.gene_value("scan_timeout")
    genes["scan_timeout"] = 1.25
    genes["rate_rps"] = 200
    genes["retries"] = 0
    exp = harness.run_experiment("G-probe", genes, ["probe-a", "probe-b", "probe-c"], seed=1234)
    print("scan_timeout before/after:", before, svc.gene_value("scan_timeout"))
    print("rate_rps after:", svc.gene_value("rate_rps"), "retries:", svc.gene_value("retries"))
    print("runs:", [(r.task, r.status, r.ok, round(r.elapsed, 2)) for r in exp.runs])
    print("measurements:", [(m.name, round(m.value, 3), m.samples) for m in exp.measurements])
    print("fitness:", exp.report.as_dict())
    print("reproduce:", exp.reproduce())

    again = harness.run_experiment("G-probe", genes, ["probe-a", "probe-b", "probe-c"], seed=1234)
    print("compare:", harness.compare(exp, again))
    other = harness.run_experiment("G-probe", genes, ["only-one"], seed=1234)
    print("compare-diffplan:", harness.compare(exp, other)["verdict"],
          "|", harness.compare(exp, other)["reason"])
finally:
    svc.close()
    # Release the engine's log handler too, then remove the scratch tree.
    import logging
    for handler in list(logging.getLogger("zeus").handlers):
        handler.flush()
        if isinstance(handler, logging.FileHandler):
            logging.getLogger("zeus").removeHandler(handler)
            handler.close()
    logging.shutdown()
    shutil.rmtree(scratch, ignore_errors=True)
