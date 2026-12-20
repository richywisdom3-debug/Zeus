"""Legacy Executor verdicts must not promote clean negatives to hits."""
from __future__ import annotations

from zeus.constants import engine_path
from zeus.engine_service import _load_engine

engine = _load_engine(engine_path())


def _verdict(name: str, kind: str, output: str, rc: int = 0,
             service: str = ""):
    task = engine.Task(name, kind, ["tool"], 10, 80, service,
                       "T1595", "enumerate", "test", 0.5)
    return engine.Executor._verdict(None, task, output, rc)


def test_clean_negative_is_not_a_hit():
    assert _verdict("Web content discovery", "custom",
                    "no hidden paths found")[0] != "hit"
    assert _verdict("Generic check", "command",
                    "nothing found, no open paths, 0 valid password found")[0] != "hit"
    assert _verdict("Web content discovery", "custom",
                    "0 open ports")[0] != "hit"


def test_real_positive_still_hits():
    assert _verdict("Web content discovery", "custom",
                    "/admin [200 OK] 1024b")[0] == "hit"
    assert _verdict("SSH credential guessing", "hydra",
                    "[22][ssh] host: 192.0.2.1 login: root password: toor")[0] == "hit"
    assert _verdict("SSH credential guessing", "hydra",
                    "[22][ssh] host: 192.0.2.1 0 valid password found")[0] == "done"
