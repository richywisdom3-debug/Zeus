"""Tests for the application security intelligence engines."""
from __future__ import annotations

import pytest

from zeus import app_security as sec


# ------------------------------------------------------------------ findings
def test_unproven_findings_cannot_claim_certainty():
    with pytest.raises(ValueError):
        sec.AppFinding("api", "x", "high", "t", "d", proven=False, confidence=1.0)


def test_proven_findings_require_real_confidence():
    with pytest.raises(ValueError):
        sec.AppFinding("api", "x", "high", "t", "d", proven=True, confidence=0.2)
    finding = sec.AppFinding("api", "x", "high", "t", "d", proven=True, confidence=0.9)
    assert finding.proven


def test_confidence_bounds():
    with pytest.raises(ValueError):
        sec.AppFinding("api", "x", "high", "t", "d", proven=False, confidence=1.5)


def test_key_is_stable_and_location_sensitive():
    left = sec.AppFinding("api", "x", "high", "t", "d", proven=False,
                           confidence=0.5, location="a")
    same = sec.AppFinding("api", "x", "low", "other", "other", proven=False,
                          confidence=0.6, location="a")
    other = sec.AppFinding("api", "x", "high", "t", "d", proven=False,
                           confidence=0.5, location="b")
    assert left.key() == same.key()
    assert left.key() != other.key()


# --------------------------------------------------------------- 2A OpenAPI
OPENAPI_DOC = {
    "openapi": "3.0.3",
    "info": {"title": "Demo"},
    "servers": [{"url": "http://api.demo.test"}],
    "securitySchemes": {
        "basic": {"type": "http", "scheme": "basic"},
        "key": {"type": "apiKey", "in": "query", "name": "api_key"},
        "oauth": {"type": "oauth2", "flows": {
            "authorizationCode": {"authorizationUrl": "http://id.demo.test/auth"}}},
    },
    "paths": {
        "/users/{id}": {
            "get": {"operationId": "getUser", "tags": ["users"],
                    "parameters": [{"name": "id", "in": "path"}],
                    "responses": {"200": {}, "404": {}}},
            "delete": {"operationId": "deleteUser", "deprecated": True,
                       "security": [{"oauth": []}]},
        },
        "/admin/impersonate": {
            "post": {"operationId": "impersonate", "requestBody": {"content": {}}},
        },
    },
}


def test_openapi_inventory_normalisation():
    inventory = sec.parse_openapi(OPENAPI_DOC)
    assert inventory.version == "3.0.3"
    assert inventory.total == 3
    assert inventory.methods == {"DELETE": 1, "GET": 1, "POST": 1}
    assert {e.signature() for e in inventory.endpoints} == {
        "GET /users/{id}", "DELETE /users/{id}", "POST /admin/impersonate"}
    assert inventory.base_urls == ("http://api.demo.test",)
    assert set(inventory.security_schemes) == {"basic", "key", "oauth"}
    assert inventory.by_tag()["users"] == 1
    assert inventory.by_tag()["_untagged"] == 2


def test_openapi_without_security_lists_every_endpoint():
    inventory = sec.parse_openapi(OPENAPI_DOC)
    # deleteUser declares its own security requirement; the other two do not.
    assert {e.signature() for e in inventory.without_security()} == {
        "GET /users/{id}", "POST /admin/impersonate"}
    guarded = dict(OPENAPI_DOC, security=[{"oauth": []}])
    assert sec.parse_openapi(guarded).without_security() == []


def test_openapi_rejects_non_documents():
    with pytest.raises(ValueError):
        sec.parse_openapi([])
    with pytest.raises(ValueError):
        sec.parse_openapi({"info": {"title": "no version"}})


def test_swagger_2_document_is_supported():
    document = {"swagger": "2.0", "basePath": "/v1",
                "securityDefinitions": {"key": {"type": "apiKey", "in": "header"}},
                "paths": {"/ping": {"get": {"security": [{"key": []}]}}}}
    inventory = sec.parse_openapi(document)
    assert inventory.version == "2.0"
    assert inventory.base_urls == ("/v1",)
    assert inventory.without_security() == []


def test_openapi_audit_findings_are_never_marked_proven():
    findings = sec.audit_inventory(sec.parse_openapi(OPENAPI_DOC))
    codes = {finding.code for finding in findings}
    assert "missing-authentication" in codes
    assert "basic-auth" in codes
    assert "apikey-in-query" in codes
    assert "oauth-over-http" in codes
    assert "server-url-not-https" in codes
    assert "sensitive-route-unauthenticated" in codes
    assert all(not finding.proven for finding in findings)
    assert all(finding.confidence < 1.0 for finding in findings)


def test_clean_openapi_document_yields_no_high_findings():
    document = {
        "openapi": "3.1.0",
        "servers": [{"url": "https://api.demo.test"}],
        "security": [{"bearer": []}],
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer",
                                       "bearerFormat": "JWT"}},
        "paths": {"/items": {"get": {"security": [{"bearer": []}]}}},
    }
    findings = sec.audit_inventory(sec.parse_openapi(document))
    assert [f for f in findings if f.severity in {"high", "critical"}] == []


# --------------------------------------------------------------- GraphQL
GRAPHQL_SDL = """
type Query {
  me: User!
  user(id: ID!): User
  search(term: String!, limit: Int): [User!]!
}
type Mutation {
  deleteUser(id: ID!): Boolean
}
type User { id: ID! email: String }
"""


def test_graphql_schema_inventory():
    inventory = sec.parse_graphql_schema(GRAPHQL_SDL)
    assert inventory.graphql
    operations = {e.signature() for e in inventory.endpoints}
    assert "Query.me" in operations
    assert "Query.search" in operations
    assert "Mutation.deleteUser" in operations
    search = next(e for e in inventory.endpoints if e.path == "Query.search")
    assert search.parameters == ("term", "limit")


def test_graphql_rejects_empty_or_fieldless_schema():
    with pytest.raises(ValueError):
        sec.parse_graphql_schema("   ")
    with pytest.raises(ValueError):
        sec.parse_graphql_schema("type User { id: ID }")


# --------------------------------------------------------------- 2B authz
def _model(**kwargs):
    return sec.AuthzModel(roles={
        "alice": sec.Role("user", tenant="t1"),
        "bob": sec.Role("user", tenant="t2"),
        "admin": sec.Role("admin", tenant="t1"),
    }, **kwargs)


def test_bola_is_proven_when_another_user_succeeds():
    engine = sec.AuthorizationEngine(_model())
    findings = engine.run([sec.Observation("alice", "bob", "doc-1", "read", 200, True)])
    bola = [f for f in findings if f.code == "bola"]
    assert bola and bola[0].proven
    assert bola[0].confidence >= 0.9
    assert "CWE-639" in bola[0].cwe


def test_owner_access_is_not_a_finding():
    engine = sec.AuthorizationEngine(_model())
    assert engine.run([sec.Observation("alice", "alice", "doc-1", "read", 200, True)]) == []


def test_denied_access_is_not_a_finding():
    engine = sec.AuthorizationEngine(_model())
    assert engine.run([sec.Observation("alice", "bob", "doc-1", "read", 403, False)]) == []


def test_admin_access_is_expected_behaviour():
    engine = sec.AuthorizationEngine(_model())
    findings = engine.run([sec.Observation("admin", "bob", "doc-1", "delete", 204, True)])
    assert [f for f in findings if f.code == "bola"] == []


def test_tenant_isolation_breach_is_critical():
    engine = sec.AuthorizationEngine(_model())
    findings = engine.run([sec.Observation(
        "alice", "alice", "doc-2", "read", 200, True,
        resource_tenant="t2", actor_tenant="t1")])
    tenant = [f for f in findings if f.code == "tenant-isolation"]
    assert tenant and tenant[0].severity == "critical"
    assert tenant[0].proven


def test_write_outside_ownership_is_flagged():
    engine = sec.AuthorizationEngine(_model())
    findings = engine.run([sec.Observation("alice", "bob", "doc-3", "update", 200, True)])
    assert any(f.code == "privilege-boundary" for f in findings)


# --------------------------------------------------------------- 2D state
def test_state_transition_contradiction_is_detected():
    model = sec.ApplicationStateModel()
    model.record(sec.StateTransition("alice", "user", "owner", True))
    model.record(sec.StateTransition("alice", "user", "owner", False))
    contradictions = model.contradictions()
    assert any(f.code == "inconsistent-transition" for f in contradictions)


def test_privilege_escalation_transition_is_detected():
    model = sec.ApplicationStateModel()
    model.record(sec.StateTransition("alice", "user", "admin", True))
    findings = model.contradictions()
    escalation = [f for f in findings if f.code == "privilege-escalation"]
    assert escalation and escalation[0].proven


def test_grants_are_reported_as_effective_permissions():
    model = sec.ApplicationStateModel()
    model.grant("alice", "read", "doc-1")
    model.grant("alice", "read", "doc-1")
    assert model.effective_permissions("alice") == frozenset({("read", "doc-1")})
    assert model.effective_permissions("nobody") == frozenset()


def test_no_contradictions_for_consistent_transitions():
    model = sec.ApplicationStateModel()
    model.record(sec.StateTransition("alice", "guest", "user", True))
    model.record(sec.StateTransition("alice", "user", "user", True))
    assert model.contradictions() == []


# --------------------------------------------------------------- 2C browser
def test_insecure_origin_and_cookie_flags():
    snapshot = sec.BrowserSnapshot(
        url="http://app.demo.test/dashboard",
        cookies=({"name": "session", "secure": False, "httponly": False,
                  "samesite": "None"},))
    codes = {finding.code for finding in sec.analyse_browser(snapshot)}
    assert {"insecure-origin", "cookie-without-secure", "cookie-without-httponly",
            "cookie-samesite-none"} <= codes


def test_secure_cookies_produce_no_cookie_findings():
    snapshot = sec.BrowserSnapshot(
        url="https://app.demo.test/",
        cookies=({"name": "session", "secure": True, "httponly": True,
                  "samesite": "Strict"},))
    assert sec.analyse_browser(snapshot) == []


def test_dom_sinks_and_storage_keys():
    snapshot = sec.BrowserSnapshot(
        url="https://app.demo.test/",
        storage_keys=("access_token",),
        sensitive_source=(("app.js", "el.innerHTML = userInput;"),))
    codes = {finding.code for finding in sec.analyse_browser(snapshot)}
    assert "dom-xss-sink" in codes
    assert "token-in-web-storage" in codes


def test_password_get_form_is_flagged():
    snapshot = sec.BrowserSnapshot(
        url="https://app.demo.test/",
        forms=({"action": "/login", "method": "get", "type": "password"},))
    assert any(f.code == "password-in-get-form" for f in sec.analyse_browser(snapshot))


# --------------------------------------------------------------- 2E evidence
def _finding():
    return sec.AppFinding("authorization", "bola", "high", "title", "detail",
                          proven=True, confidence=0.9, location="read doc-1")


def _record(finding, status=200, body=None, expectation="allowed"):
    record = sec.EvidenceRecord(
        finding_key=finding.key(),
        request={"method": "GET", "path": "/documents/doc-1"},
        response={"status": status, "body": body if body is not None else {"id": "doc-1"}},
        expected_status=status, expectation=expectation, captured_at="2024-05-01T10:00Z")
    return sec.seal_record(record)


def test_evidence_reproduces_a_proven_finding():
    finding = _finding()
    engine = sec.EvidenceEngine()
    verdict = engine.verify(finding, [_record(finding)])
    assert verdict.reproduced and verdict.integrity
    assert verdict.confidence > finding.confidence - 0.1


def test_evidence_detects_tampering():
    finding = _finding()
    record = _record(finding)
    tampered = sec.EvidenceRecord(record.finding_key, record.request,
                                  {"status": 200, "body": {"id": "doc-99"}},
                                  record.expected_status, record.expectation,
                                  record.captured_at, record.digest)
    verdict = sec.EvidenceEngine().verify(finding, [tampered])
    assert not verdict.integrity
    assert not verdict.reproduced
    assert verdict.confidence == 0.0


def test_unsigned_evidence_cannot_verify():
    finding = _finding()
    unsigned = sec.EvidenceRecord(finding.key(), {}, {"status": 200}, 200, "allowed")
    verdict = sec.EvidenceEngine().verify(finding, [unsigned])
    assert not verdict.integrity
    assert "integrity check failed" in verdict.explanation


def test_missing_evidence_keeps_finding_unverified():
    finding = _finding()
    verdict = sec.EvidenceEngine().verify(finding, [])
    assert not verdict.reproduced
    assert verdict.confidence <= 0.4
    assert "unverified" in verdict.explanation


def test_evidence_expectation_mismatch_is_not_reproduced():
    finding = _finding()
    record = _record(finding, status=403, expectation="allowed")
    verdict = sec.EvidenceEngine().verify(finding, [record])
    assert not verdict.reproduced


def test_status_and_contains_expectations():
    finding = _finding()
    engine = sec.EvidenceEngine()
    assert engine.verify(finding, [_record(finding, 403, None, "status:403")]).reproduced
    contains = _record(finding, 200, {"leaked": "secret-value"}, "contains:secret-value")
    assert engine.verify(finding, [contains]).reproduced


def test_unknown_expectation_is_rejected():
    finding = _finding()
    record = _record(finding, expectation="vibes")
    with pytest.raises(sec.EvidenceError):
        sec.EvidenceEngine().verify(finding, [record])


def test_repetition_requirement():
    finding = _finding()
    engine = sec.EvidenceEngine(require_repetition=2)
    verdict = engine.verify(finding, [_record(finding)])
    assert not verdict.reproduced
    assert "1 of 1" in verdict.explanation
    with pytest.raises(ValueError):
        sec.EvidenceEngine(require_repetition=0)


def test_dedupe_keeps_the_strongest_duplicate():
    weak = sec.AppFinding("api", "same", "low", "t", "d", proven=False,
                          confidence=0.4, location="x")
    strong = sec.AppFinding("api", "same", "critical", "t", "d", proven=True,
                             confidence=0.95, location="x")
    unique = sec.AppFinding("api", "other", "low", "t", "d", proven=False,
                             confidence=0.3, location="y")
    result = sec.EvidenceEngine().dedupe([weak, unique, strong])
    assert len(result) == 2
    assert result[0].severity == "critical"


# ------------------------------------------------------------ secret scan
def test_secret_scan_masks_values():
    text = 'key = "AKIAABCDEFGHIJKLMNOP"'
    findings = sec.scan_for_secrets(text, origin="config.py")
    assert findings and findings[0].code == "secret-aws_access_key"
    masked = findings[0].evidence["masked"]
    assert "AKIA" in masked and "MNOP" in masked
    assert "AKIAABCDEFGHIJKLMNOP" not in masked
    assert not findings[0].proven


def test_secret_scan_ignores_documented_public_keys():
    assert sec.scan_for_secrets("AKIAABCDEFGHIJKLMNOP", origin="x") != []


def test_secret_scan_finds_private_key_blocks_and_jwt():
    pem = "-----BEGIN RSA PRIVATE KEY-----"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    codes = {f.code for f in sec.scan_for_secrets(pem + "\n" + jwt)}
    assert {"secret-private_key_block", "secret-jwt"} <= codes


def test_secret_scan_handles_empty_text():
    assert sec.scan_for_secrets("") == []
    assert sec.scan_for_secrets(None) == []
