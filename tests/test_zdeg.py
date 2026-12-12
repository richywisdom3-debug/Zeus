"""Tests for the ZDEG deterministic release gate."""
from __future__ import annotations

import ast
import json
import textwrap

import pytest

from zeus import zdeg


@pytest.fixture()
def package(tmp_path):
    root = tmp_path / "repo"
    (root / "zeus").mkdir(parents=True)
    (root / "zeus" / "__init__.py").write_text("", encoding="utf-8")
    return root


def write(root, name, body):
    path = root / "zeus" / name
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


def codes(root):
    return {violation.code for violation in zdeg.scan_tree(root)}


# --------------------------------------------------------------------- rules
def test_eval_and_exec_builtins_are_flagged(package):
    write(package, "bad.py", "exec('x = 1')\neval('1 + 1')\n")
    assert codes(package) >= {"ZDEG001"}


def test_qt_event_loop_is_not_dynamic_evaluation(package):
    write(package, "ok.py", "def run(app):\n    return app.exec()\n")
    assert "ZDEG001" not in codes(package)


def test_shell_true_is_flagged(package):
    write(package, "bad.py", "import subprocess\n"
                             "subprocess.run('ls', shell=True)\n")
    assert "ZDEG002" in codes(package)


def test_shell_false_is_allowed(package):
    write(package, "ok.py", "import subprocess\n"
                            "subprocess.run(['ls'], shell=False)\n")
    assert "ZDEG002" not in codes(package)


def test_bare_except_and_swallowed_exception(package):
    write(package, "bad.py", "try:\n    x = 1\nexcept:\n    pass\n")
    found = codes(package)
    assert {"ZDEG003", "ZDEG004"} <= found


def test_logged_exception_is_not_swallowed(package):
    write(package, "ok.py", "import logging\n"
                            "try:\n    x = 1\nexcept ValueError as exc:\n"
                            "    logging.warning('%s', exc)\n")
    assert "ZDEG004" not in codes(package)


def test_pickle_loads_is_flagged(package):
    write(package, "bad.py", "import pickle\npickle.loads(b'')\n")
    assert "ZDEG005" in codes(package)


def test_ordinary_loads_is_not_pickle(package):
    write(package, "ok.py", "import json\njson.loads('{}')\n")
    assert "ZDEG005" not in codes(package)


def test_yaml_without_loader_is_flagged(package):
    write(package, "bad.py", "import yaml\nyaml.load(text)\n")
    assert "ZDEG006" in codes(package)
    (package / "zeus" / "bad.py").unlink()
    write(package, "ok.py", "import yaml\nyaml.load(text, Loader=yaml.SafeLoader)\n")
    assert "ZDEG006" not in codes(package)


def test_mutable_default_is_flagged(package):
    write(package, "bad.py", "def f(items=[]):\n    return items\n")
    assert "ZDEG007" in codes(package)


def test_immutable_default_is_fine(package):
    write(package, "ok.py", "def f(items=()):\n    return items\n")
    assert "ZDEG007" not in codes(package)


def test_tls_verification_disabled_is_flagged(package):
    write(package, "bad.py", "import requests\nrequests.get('https://x', verify=False)\n")
    assert "ZDEG010" in codes(package)


def test_duplicate_class_is_reported_but_helper_reuse_is_not(package):
    write(package, "one.py", "class Engine:\n    pass\n\ndef helper():\n    pass\n")
    write(package, "two.py", "class Engine:\n    pass\n\ndef helper():\n    pass\n")
    duplicates = [v for v in zdeg.scan_tree(package) if v.code == "ZDEG008"]
    assert len(duplicates) == 1
    assert duplicates[0].detail.startswith("Engine already defined")


def test_missing_tests_are_reported(package):
    (package / "tests").mkdir()
    write(package, "orphan.py", "VALUE = 1\n")
    assert "ZDEG011" in codes(package)
    (package / "tests" / "test_orphan.py").write_text("def test_x():\n    assert 1\n",
                                                      encoding="utf-8")
    assert "ZDEG011" not in codes(package)


def test_a_module_named_in_a_differently_named_test_is_covered(package):
    """Regression: only test *filenames* were searched, so a module imported by
    e.g. test_shutdown.py was reported as having no tests at all."""
    (package / "tests").mkdir()
    write(package, "service.py", "VALUE = 1\n")
    assert "ZDEG011" in codes(package)
    (package / "tests" / "test_unrelated_name.py").write_text(
        "from zeus.service import VALUE\n\ndef test_x():\n    assert VALUE == 1\n",
        encoding="utf-8")
    assert "ZDEG011" not in codes(package), "importing the module must count as coverage"


def test_a_merely_similar_name_does_not_count_as_coverage(package):
    """The check must not be so loose that any mention clears the finding."""
    (package / "tests").mkdir()
    write(package, "payments.py", "VALUE = 1\n")
    (package / "tests" / "test_other.py").write_text(
        "def test_x():\n    assert 'payments-ish' == 'unrelated'\n", encoding="utf-8")
    assert "ZDEG011" in codes(package)


def test_todo_in_security_module_is_reported(package):
    write(package, "security.py", "def guard():\n    # FIXME: fail closed\n    return True\n")
    assert "ZDEG009" in codes(package)


def test_todo_waiver_comment_is_honoured(package):
    write(package, "security.py", "# TODO: migrate  # zdeg:allow\n")
    assert "ZDEG009" not in codes(package)


def test_unparsable_module_is_reported_not_crashed(package):
    write(package, "broken.py", "def (:\n")
    violations = zdeg.scan_tree(package)
    assert any(v.code == "ZDEG000" for v in violations)


def test_violations_are_sorted_by_severity(package):
    write(package, "bad.py", "exec('x')\ndef f(a=[]):\n    pass\n")
    severities = [v.severity for v in zdeg.scan_tree(package)]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    assert severities == sorted(severities, key=order.get)


# ---------------------------------------------------------------------- gate
def test_gate_passes_for_clean_tree(package):
    write(package, "clean.py", "VALUE = 1\n")
    result = zdeg.run_gate(package, require_spec=False)
    assert result.passed, result.render()


def test_gate_fails_on_high_severity(package):
    write(package, "bad.py", "exec('x = 1')\n")
    result = zdeg.run_gate(package, require_spec=False)
    assert not result.passed
    assert result.blocking()
    assert "release is blocked" in result.render()


def test_gate_strict_mode_blocks_on_medium(package):
    write(package, "bad.py", "try:\n    pass\nexcept:\n    pass\n")
    assert zdeg.run_gate(package, require_spec=False).passed
    assert not zdeg.run_gate(package, require_spec=False, strict=True).passed


def test_gate_waiver_removes_the_rule(package):
    write(package, "bad.py", "exec('x = 1')\n")
    result = zdeg.run_gate(package, require_spec=False, waivers=["ZDEG001"])
    assert result.passed


def test_render_states_advisory_findings_are_recorded(package):
    write(package, "bad.py", "try:\n    pass\nexcept:\n    pass\n")
    assert "advisory finding(s) recorded, not ignored" in \
        zdeg.run_gate(package, require_spec=False).render()


def test_gate_json_roundtrip(package):
    write(package, "clean.py", "VALUE = 1\n")
    payload = json.loads(json.dumps(zdeg.run_gate(package, require_spec=False).to_json()))
    assert payload["passed"] is True
    assert payload["checks"][0]["name"] == "package present"


def test_tree_digest_changes_with_content(package):
    write(package, "a.py", "VALUE = 1\n")
    first = zdeg.tree_digest(package)
    write(package, "a.py", "VALUE = 2\n")
    assert zdeg.tree_digest(package) != first


def test_governing_spec_digest_is_enforced(package):
    path = package / zdeg.GOVERNING_SPEC
    ok, detail = zdeg.verify_governing_spec(package)
    assert not ok and "missing" in detail
    path.write_text("print('spec')\n", encoding="utf-8")
    ok, detail = zdeg.verify_governing_spec(package)
    assert not ok and "digest changed" in detail


def test_real_repository_gate_passes_and_spec_is_intact():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    ok, detail = zdeg.verify_governing_spec(root)
    assert ok, detail
    result = zdeg.run_gate(root)
    assert result.passed, result.render()
    assert result.blocking() == []
