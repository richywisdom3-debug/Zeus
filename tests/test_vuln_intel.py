"""Tests for vulnerability intelligence and post-quantum reporting."""
from __future__ import annotations

import pytest

from zeus import pqc
from zeus import vuln_intel as vi


# ------------------------------------------------------------------ CVSS
@pytest.mark.parametrize("vector,expected", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss_matches_the_published_base_score(vector, expected):
    score = vi.parse_cvss(vector)
    assert score.base_score == pytest.approx(expected, abs=1e-9)


@pytest.mark.parametrize("vector,label", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", "medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "none"),
])
def test_cvss_severity_bands(vector, label):
    assert vi.parse_cvss(vector).severity == label


@pytest.mark.parametrize("vector", [
    "", "CVSS:2.0/AV:N", "CVSS:3.1/AV:N/AC:L",
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
])
def test_cvss_rejects_malformed_vectors(vector):
    with pytest.raises(ValueError):
        vi.parse_cvss(vector)


# ---------------------------------------------------------------- records
def test_cve_identifier_is_validated():
    with pytest.raises(ValueError):
        vi.CveRecord(cve_id="not-a-cve", summary="x")
    record = vi.CveRecord(cve_id="CVE-2021-44228", summary="Log4Shell",
                           cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                           products=("log4j",), fixed_version="2.17.0")
    assert record.cve_id == "CVE-2021-44228"


def test_invalid_cvss_is_rejected_at_construction():
    with pytest.raises(ValueError):
        vi.CveRecord(cve_id="CVE-2024-0001", summary="x", cvss="CVSS:9")


def test_correlation_and_version_comparison():
    component = vi.Component("log4j", "2.14.1")
    fixed = vi.CveRecord("CVE-2021-44228", "Log4Shell",
                         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                         products=("log4j",), fixed_version="2.17.0")
    updated = vi.Component("log4j", "2.17.1")
    other = vi.CveRecord("CVE-2022-0002", "unrelated", products=("other",))

    results = vi.correlate([component, updated], [fixed, other])
    assert len(results) == 2
    statuses = {r.component.version: r.status for r in results}
    assert statuses["2.14.1"] == "affected"
    assert statuses["2.17.1"] == "fixed-in-current"
    assert all(r.component.name == "log4j" for r in results)


def test_correlation_handles_uncomparable_versions():
    component = vi.Component("lib", "release-candidate")
    cve = vi.CveRecord("CVE-2024-1111", "x", products=("lib",), fixed_version="1.2.3")
    results = vi.correlate([component], [cve])
    assert results[0].status == "unknown-version"


def test_correlation_without_fixed_version_is_affected():
    component = vi.Component("lib", "1.0")
    cve = vi.CveRecord("CVE-2024-2222", "x", products=("lib",))
    assert vi.correlate([component], [cve])[0].status == "affected"


def test_component_name_normalisation():
    component = vi.Component("python_dateutil", "2.8.0")
    cve = vi.CveRecord("CVE-2024-3333", "x", products=("python-dateutil",))
    assert vi.correlate([component], [cve])


def test_cwe_catalogue_lookup():
    assert vi.cwe_name("CWE-639") == "Authorization Bypass Through User-Controlled Key"
    assert vi.cwe_name("639") == vi.cwe_name("CWE-639")
    assert vi.cwe_name("CWE-99999") == "uncatalogued weakness"


def test_remediation_advice_covers_known_and_unknown_cwes():
    advice = vi.advise("CWE-306")
    assert "authentication" in advice.title.lower()
    assert advice.verification
    fallback = vi.advise("CWE-4242")
    assert "uncatalogued" in vi.cwe_name("CWE-4242")


def test_history_states_across_assessments():
    history = vi.FindingHistory()

    class FakeFinding:
        def __init__(self, key, severity):
            self._key, self.severity = key, severity

        def key(self):
            return self._key

    first = history.record([FakeFinding("a", "high")], "2024-01-01")
    assert first[0].state == "new"
    second = history.record([FakeFinding("a", "high")], "2024-02-01")
    assert second[0].state == "recurring"
    assert second[0].occurrences == 2
    resolved = history.resolve([], "2024-03-01")
    assert resolved[0].state == "resolved"
    regressed = history.record([FakeFinding("a", "critical")], "2024-04-01")
    assert regressed[0].state == "regressed"


def test_history_snapshot_roundtrip():
    history = vi.FindingHistory()

    class FakeFinding:
        severity = "low"

        def key(self):
            return "k"

    history.record([FakeFinding()], "t0")
    payload = history.snapshot()
    restored = vi.FindingHistory()
    restored.restore(payload)
    assert restored.snapshot() == payload


def test_report_makes_no_claims_without_advisories():
    report = vi.build_report([vi.Component("x", "1.0")], [])
    text = report.render()
    assert "no vulnerability is claimed" in text


def test_report_lists_affected_components_with_remediation():
    component = vi.Component("log4j", "2.14.1")
    cve = vi.CveRecord("CVE-2021-44228", "Log4Shell",
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                       cwe=("CWE-502",), products=("log4j",), fixed_version="2.17.0")
    report = vi.build_report([component], [cve])
    text = report.render()
    assert "CVE-2021-44228" in text
    assert "10.0 critical" in text
    assert report.counts()["critical"] == 1
    assert "fix:" in text


# -------------------------------------------------------------- post-quantum
def test_parameter_tables_match_published_sizes():
    assert pqc.ML_KEM["ML-KEM-512"]["ek"] == 800
    assert pqc.ML_KEM["ML-KEM-768"]["dk"] == 2400
    assert pqc.ML_KEM["ML-KEM-1024"]["ct"] == 1568
    assert pqc.ML_DSA["ML-DSA-44"]["pk"] == 1312
    assert pqc.ML_DSA["ML-DSA-65"]["sig"] == 3309
    assert pqc.ML_DSA["ML-DSA-87"]["pk"] == 2592
    assert pqc.SLH_DSA["SLH-DSA-SHA2-128s"]["sig"] == 7856
    assert pqc.SLH_DSA["SLH-DSA-SHA2-128f"]["sig"] == 17088


@pytest.mark.parametrize("name,ek,dk,ct", [
    ("ML-KEM-512", 800, 1632, 768),
    ("ML-KEM-768", 1184, 2400, 1088),
    ("ML-KEM-1024", 1568, 3168, 1568),
])
def test_ml_kem_size_validation(name, ek, dk, ct):
    ok, problems = pqc.validate_ml_kem_sizes(name, ek=ek, dk=dk, ct=ct, ss=32)
    assert ok and not problems


def test_size_validation_rejects_wrong_and_unknown_sets():
    ok, problems = pqc.validate_ml_kem_sizes("ML-KEM-768", ek=1184, dk=2400,
                                             ct=1088, ss=16)
    assert not ok and "shared secret" in problems[0]
    ok, problems = pqc.validate_ml_kem_sizes("ML-KEM-999", ek=1, dk=1, ct=1, ss=1)
    assert not ok and "unknown" in problems[0]
    ok, problems = pqc.validate_slh_dsa_sizes("SLH-DSA-SHA2-128s", pk=32, sig=1)
    assert not ok


def test_classification_of_classical_and_pqc_assets():
    ecdh = pqc.CryptoAsset("tls", "key-exchange", "x25519", bits=128)
    kem = pqc.CryptoAsset("tls", "key-exchange", "X25519MLKEM768")
    ecdsa = pqc.CryptoAsset("api", "signature", "ecdsa-p256")
    aes256 = pqc.CryptoAsset("db", "symmetric", "aes-256-gcm", bits=256)
    sha = pqc.CryptoAsset("integrity", "hash", "sha256")
    assert pqc.classify_asset(ecdh).risk == "quantum-broken"
    assert pqc.classify_asset(kem).risk == "pqc-ready"
    assert pqc.classify_asset(ecdsa).risk == "quantum-broken"
    assert pqc.classify_asset(aes256).risk == "pqc-ready"
    assert pqc.classify_asset(sha).risk == "pqc-ready"


def test_long_lived_data_raises_severity():
    short = pqc.CryptoAsset("tls", "key-exchange", "x25519", harvestable=False)
    long_lived = pqc.CryptoAsset("tls", "key-exchange", "x25519", harvestable=True)
    assert pqc.classify_asset(long_lived).severity == "critical"
    assert pqc.classify_asset(short).severity == "high"


def test_migration_plan_is_ordered_and_actionable():
    assets = [pqc.CryptoAsset("tls", "key-exchange", "x25519"),
              pqc.CryptoAsset("api", "signature", "ecdsa-p256"),
              pqc.CryptoAsset("db", "symmetric", "aes-128-cbc", bits=128)]
    plan = pqc.migration_plan(assets)
    assert [entry.priority for entry in plan] == sorted(entry.priority for entry in plan)
    assert any("hybrid" in entry.action.lower() for entry in plan)
    assert any("ml-dsa-65" in entry.action.lower() for entry in plan)


def test_readiness_ratio_reflects_migration_state():
    classical = pqc.build_report([pqc.CryptoAsset("tls", "key-exchange", "x25519")])
    ratio, label = classical.readiness()
    assert ratio == 0.0 and "classical" in label
    migrated = pqc.build_report([
        pqc.CryptoAsset("tls", "key-exchange", "X25519MLKEM768"),
        pqc.CryptoAsset("api", "signature", "ml-dsa-65")])
    assert migrated.readiness()[0] == 1.0
    mixed = pqc.build_report([
        pqc.CryptoAsset("tls", "key-exchange", "X25519MLKEM768"),
        pqc.CryptoAsset("tls2", "key-exchange", "x25519")])
    assert 0.0 < mixed.readiness()[0] < 1.0


def test_report_states_that_pqc_is_now_implemented():
    """The report used to say ZEUS did not implement PQC. It does now, so the
    wording must have changed rather than quietly ageing into a false claim."""
    report = pqc.build_report([pqc.CryptoAsset("tls", "key-exchange", "x25519")])
    rendered = report.render()
    assert "does not implement PQC" not in rendered
    assert "ML-KEM" in rendered and "ML-DSA" in rendered
    if pqc.BACKEND_AVAILABLE:
        assert "native backend" in rendered
    else:
        # Without the backend the report must not imply the primitives exist.
        assert "unavailable" in rendered.lower() or "not available" in rendered.lower()


def test_lwe_experiment_contrasts_zero_noise_with_noise():
    clean = pqc.lwe_linear_recovery(noise="none", trials=5)
    assert clean.detail.startswith("5/5")
    noisy = pqc.lwe_linear_recovery(noise="small", trials=5)
    assert noisy.detail.startswith("0/5")
    assert "not a solver" in pqc.lwe_linear_recovery.__doc__


@pytest.mark.parametrize("noise", ["nonsense", ""])
def test_lwe_rejects_unknown_noise_model(noise):
    with pytest.raises(ValueError):
        pqc.lwe_linear_recovery(noise=noise)


def test_lwe_rejects_invalid_parameters():
    with pytest.raises(ValueError):
        pqc.lwe_linear_recovery(n=0)
    with pytest.raises(ValueError):
        pqc.lwe_linear_recovery(n=8, m=4)
