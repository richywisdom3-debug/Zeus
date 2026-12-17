"""Application security intelligence: API, authorization, browser and evidence.

Design constraints
------------------
* Spec-derived engines assess *descriptions* of an application: OpenAPI
  documents, GraphQL schemas, route inventories and observation records.
  :class:`LiveHttpAssessor` is the only component that sends network traffic.
  It requires a named human authorization, an exact scheme/host/port/path
  allowlist, safe methods only, a request budget and a deadline. It never
  follows redirects, never modifies state and never trusts DNS at connect time.
* Every finding carries ``proven``. A rule that reasons about a specification
  can never prove a runtime vulnerability, so spec-derived findings are
  ``proven=False`` with confidence below 1.0. Only a reproduced, recorded
  observation can produce ``proven=True``.
* Observed authorization results are evaluated by :class:`AuthorizationEngine`
  and cross-checked by :class:`EvidenceEngine`, which re-runs the recorded
  expectations against the recorded responses.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

# Documented, deliberately public third-party client identifiers. Scanners
# commonly flag these; suppressing them avoids noise that trains users to ignore
# real findings. Values are quoted from the vendors' public documentation.
PUBLIC_THIRD_PARTY_KEYS = frozenset({
    "AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
})

SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("generic_api_key", re.compile(r"\b(?:api[_-]?key|apikey|secret|token)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{16,})", re.I)),
    ("bearer_token", re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{20,})", re.I)),
)

SENSITIVE_ROUTE_HINTS = ("admin", "internal", "debug", "private", "manage", "root",
                         "billing", "export", "delete", "impersonate", "sudo")


@dataclass(frozen=True)
class AppFinding:
    """A single application-security observation."""

    category: str
    code: str
    severity: str
    title: str
    detail: str
    proven: bool
    confidence: float
    location: str = ""
    remediation: str = ""
    cwe: tuple[str, ...] = ()
    evidence: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if self.proven and self.confidence < 0.5:
            raise ValueError("a proven finding cannot carry confidence below 0.5")
        if not self.proven and self.confidence >= 1.0:
            raise ValueError("an unproven finding cannot claim certainty")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be within [0, 1]")

    def key(self) -> str:
        if self.fingerprint:
            return self.fingerprint
        material = f"{self.category}|{self.code}|{self.location}".encode()
        return hashlib.sha256(material).hexdigest()[:24]

    def as_dict(self) -> dict[str, Any]:
        return {
            "category": self.category, "code": self.code, "severity": self.severity,
            "title": self.title, "detail": self.detail, "proven": self.proven,
            "confidence": round(self.confidence, 3), "location": self.location,
            "remediation": self.remediation, "cwe": list(self.cwe),
            "evidence": dict(self.evidence), "key": self.key(),
        }


# ---------------------------------------------------------------------------
# 2A - API intelligence
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Endpoint:
    """One normalised API operation."""

    method: str
    path: str
    operation_id: str = ""
    parameters: tuple[str, ...] = ()
    security: tuple[tuple[str, ...], ...] = ()
    tags: tuple[str, ...] = ()
    request_body: bool = False
    responses: tuple[int, ...] = ()
    deprecated: bool = False

    def signature(self) -> str:
        # GraphQL operations already encode their kind in the path.
        if self.method in {"QUERY", "MUTATION", "SUBSCRIPTION"}:
            return self.path
        return f"{self.method.upper()} {self.path}"


@dataclass(frozen=True)
class Inventory:
    title: str
    version: str
    endpoints: tuple[Endpoint, ...]
    security_schemes: dict[str, dict[str, Any]]
    server_has_global_security: bool
    base_urls: tuple[str, ...] = ()
    graphql: bool = False
    notes: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return len(self.endpoints)

    def without_security(self) -> list[Endpoint]:
        if self.server_has_global_security:
            return []
        return [endpoint for endpoint in self.endpoints if not endpoint.security]

    @property
    def methods(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for endpoint in self.endpoints:
            counts[endpoint.method] = counts.get(endpoint.method, 0) + 1
        return dict(sorted(counts.items()))

    def by_tag(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for endpoint in self.endpoints:
            for tag in endpoint.tags or ("_untagged",):
                counts[tag] = counts.get(tag, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def parse_openapi(document: dict[str, Any]) -> Inventory:
    """Normalise an OpenAPI 3.x or Swagger 2.0 document."""
    if not isinstance(document, dict):
        raise ValueError("OpenAPI document must be a mapping")
    version = str(document.get("openapi") or document.get("swagger") or "")
    if not version:
        raise ValueError("document has no openapi/swagger version field")
    schemes = document.get("securitySchemes") or document.get("securityDefinitions") or {}
    global_security = bool(document.get("security"))
    servers = document.get("servers") or []
    base_urls = tuple(str(entry.get("url", "")) for entry in servers if isinstance(entry, dict))
    if not base_urls and document.get("basePath"):
        base_urls = (str(document["basePath"]),)

    endpoints: list[Endpoint] = []
    for path, item in (document.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method, operation in item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            seen: list[str] = []
            for parameter in list(shared) + list(operation.get("parameters") or []):
                if isinstance(parameter, dict):
                    location = parameter.get("in", "?")
                    name = parameter.get("name", "?")
                    seen.append(f"{location}:{name}")
            endpoints.append(Endpoint(
                method=method.upper(),
                path=path,
                operation_id=str(operation.get("operationId", "")),
                parameters=tuple(seen),
                security=tuple(tuple(sorted(entry)) for entry in
                               (operation.get("security") or []) if isinstance(entry, dict)),
                tags=tuple(str(tag) for tag in operation.get("tags") or []),
                request_body=bool(operation.get("requestBody")
                                  or any(p.get("in") == "body" for p in
                                         operation.get("parameters") or []
                                         if isinstance(p, dict))),
                responses=tuple(int(code) for code in (operation.get("responses") or {})
                                if str(code).isdigit()),
                deprecated=bool(operation.get("deprecated")),
            ))
    return Inventory(
        title=str((document.get("info") or {}).get("title", "")),
        version=version,
        endpoints=tuple(endpoints),
        security_schemes={str(k): dict(v) if isinstance(v, dict) else {}
                          for k, v in schemes.items()},
        server_has_global_security=global_security,
        base_urls=base_urls,
    )


_GRAPHQL_TYPE = re.compile(r"type\s+(\w+)[^{]*\{(.*?)\}", re.S)
_GRAPHQL_QUERY = re.compile(r"type\s+(Query|Mutation|Subscription)[^{]*\{(.*?)\}", re.S)
_FIELD = re.compile(r"(\w+)\s*(\([^)]*\))?\s*:\s*([\[\]\w!]+)")


def parse_graphql_schema(text: str) -> Inventory:
    """Extract types, queries and mutations from SDL text."""
    if not text or not text.strip():
        raise ValueError("GraphQL schema is empty")
    queries: list[Endpoint] = []
    for kind, body in _GRAPHQL_QUERY.findall(text):
        for name, arguments, returns in _FIELD.findall(body):
            if name.startswith("__"):
                continue
            params = tuple(part.split(":")[0].strip() for part in arguments.strip("()").split(",")
                           if ":" in part) if arguments else ()
            method = {"Query": "QUERY", "Mutation": "MUTATION",
                      "Subscription": "SUBSCRIPTION"}[kind]
            queries.append(Endpoint(method=method, path=f"{kind}.{name}",
                                    parameters=params, tags=(returns,)))
    types = [name for name, _body in _GRAPHQL_TYPE.findall(text)
             if name not in {"Query", "Mutation", "Subscription"}]
    if not queries:
        raise ValueError("no Query or Mutation fields found in schema")
    return Inventory(title="GraphQL schema", version="graphql",
                     endpoints=tuple(queries), security_schemes={},
                     server_has_global_security=False, graphql=True,
                     notes=(f"{len(types)} object types",) +
                           (("introspection type block present",) if "__schema" in text else ()))


def audit_inventory(inventory: Inventory) -> list[AppFinding]:
    """Heuristic API configuration assessment. Nothing here is proven."""
    findings: list[AppFinding] = []

    unsecured = inventory.without_security()
    if unsecured:
        findings.append(AppFinding(
            "api", "missing-authentication", "high",
            f"{len(unsecured)} endpoint(s) declare no authentication",
            "Operations without a `security` requirement and no global "
            "`security` block are reachable unauthenticated if the server "
            "enforces nothing else.",
            proven=False, confidence=0.7,
            location=", ".join(endpoint.signature() for endpoint in unsecured[:8]),
            remediation="Apply a global `security` block and opt out explicitly.",
            cwe=("CWE-306",),
            evidence={"count": len(unsecured),
                      "endpoints": [e.signature() for e in unsecured]}))

    for name, scheme in inventory.security_schemes.items():
        kind = str(scheme.get("type", "")).lower()
        if kind == "http" and str(scheme.get("scheme", "")).lower() == "basic":
            findings.append(AppFinding(
                "api", "basic-auth", "medium", f"security scheme {name!r} uses HTTP Basic",
                "Basic credentials travel with every request and are only as "
                "safe as the transport.", proven=False, confidence=0.65,
                location=name, remediation="Prefer OAuth2/OIDC bearer tokens.",
                cwe=("CWE-522",), evidence={"scheme": scheme}))
        if kind == "apikey" and str(scheme.get("in", "")).lower() == "query":
            findings.append(AppFinding(
                "api", "apikey-in-query", "medium",
                f"security scheme {name!r} passes the key in the query string",
                "Query strings are logged by proxies, servers and analytics.",
                proven=False, confidence=0.75, location=name,
                remediation="Send the key in an Authorization header.",
                cwe=("CWE-598",), evidence={"scheme": scheme}))
        if kind == "oauth2":
            flows = scheme.get("flows") or {}
            if isinstance(flows, dict):
                for flow_name, flow in flows.items():
                    if not isinstance(flow, dict):
                        continue
                    url = str(flow.get("authorizationUrl") or flow.get("tokenUrl") or "")
                    if url.lower().startswith("http://"):
                        findings.append(AppFinding(
                            "api", "oauth-over-http", "high",
                            f"OAuth2 {flow_name} flow uses plain HTTP",
                            "Tokens or codes would cross the network in clear text.",
                            proven=False, confidence=0.9, location=name,
                            remediation="Use HTTPS endpoints.",
                            cwe=("CWE-319",), evidence={"url": url}))

    if any(not base.lower().startswith("https://") for base in inventory.base_urls if base):
        findings.append(AppFinding(
            "api", "server-url-not-https", "medium",
            "a server URL is not HTTPS",
            "Base URLs describe where clients send traffic; plain HTTP exposes it.",
            proven=False, confidence=0.8, location=", ".join(inventory.base_urls),
            remediation="Publish HTTPS base URLs.", cwe=("CWE-319",),
            evidence={"servers": list(inventory.base_urls)}))

    sensitive = [e for e in inventory.endpoints
                 if any(hint in e.path.lower() for hint in SENSITIVE_ROUTE_HINTS)]
    if sensitive and unsecured:
        overlap = [e for e in sensitive if e in unsecured]
        if overlap:
            findings.append(AppFinding(
                "api", "sensitive-route-unauthenticated", "high",
                "sensitive-looking routes lack authentication",
                "Paths suggesting administrative or destructive behaviour are "
                "exposed without a documented auth requirement.",
                proven=False, confidence=0.6,
                location=", ".join(e.signature() for e in overlap[:6]),
                remediation="Require authentication and function-level authorisation.",
                cwe=("CWE-306", "CWE-862"),
                evidence={"routes": [e.signature() for e in overlap]}))

    deprecated = [e for e in inventory.endpoints if e.deprecated]
    if deprecated:
        findings.append(AppFinding(
            "api", "deprecated-operations", "low",
            f"{len(deprecated)} operation(s) are deprecated but still published",
            "Deprecated operations often lag behind current security controls.",
            proven=False, confidence=0.5, location=", ".join(
                e.signature() for e in deprecated[:6]),
            remediation="Retire deprecated operations or re-verify their controls.",
            cwe=("CWE-1059",), evidence={"routes": [e.signature() for e in deprecated]}))
    return findings


def scan_for_secrets(text: str, origin: str = "") -> list[AppFinding]:
    """Detect credential-shaped strings in client-side or spec material.

    Matches are reported by location and type with the value masked; the raw
    secret never enters a finding so reports cannot leak it further.
    """
    findings: list[AppFinding] = []
    if not text:
        return findings
    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            if kind == "aws_access_key" and value in PUBLIC_THIRD_PARTY_KEYS:
                continue
            masked = value[:4] + "*" * max(0, len(value) - 8) + value[-4:] \
                if len(value) > 12 else "*" * len(value)
            start = max(0, match.start() - 24)
            excerpt = text[start:match.start()].replace("\n", " ")[-24:]
            findings.append(AppFinding(
                "api", f"secret-{kind}", "high" if kind != "generic_api_key" else "medium",
                f"possible {kind.replace('_', ' ')} in material",
                f"a value shaped like a {kind.replace('_', ' ')} appears in "
                f"{origin or 'the supplied material'}",
                proven=False, confidence=0.55 if kind == "generic_api_key" else 0.8,
                location=f"{origin}:…{excerpt}",
                remediation="Rotate the credential and move it server-side.",
                cwe=("CWE-798",),
                evidence={"kind": kind, "masked": masked}))
    return findings


# ---------------------------------------------------------------------------
# 2B / 2D - authorization and application state
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Role:
    name: str
    tenant: str = ""
    permissions: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Observation:
    """One recorded authorization test against a synthetic account."""

    actor: str
    target_owner: str
    object_id: str
    action: str
    status: int
    allowed: bool
    resource_tenant: str = ""
    actor_tenant: str = ""
    note: str = ""


@dataclass(frozen=True)
class AuthzModel:
    """Declared policy for an authorisation analysis."""

    roles: dict[str, Role]
    owner_scoped_actions: frozenset[str] = frozenset({"read", "update", "delete"})
    read_only_actions: frozenset[str] = frozenset({"read"})
    admin_roles: frozenset[str] = frozenset({"admin", "superadmin", "root"})
    tenant_isolated: bool = True


class AuthorizationEngine:
    """Assess recorded authorization observations against a declared model."""

    def __init__(self, model: AuthzModel):
        self.model = model

    def _is_admin(self, actor: str) -> bool:
        role = self.model.roles.get(actor)
        return bool(role) and role.name in self.model.admin_roles

    def evaluate(self, observation: Observation) -> list[AppFinding]:
        findings: list[AppFinding] = []
        owner = observation.actor == observation.target_owner
        admin = self._is_admin(observation.actor)

        if not observation.allowed:
            return findings

        if (not owner and not admin
                and observation.action in self.model.owner_scoped_actions):
            findings.append(AppFinding(
                "authorization", "bola", "high",
                f"{observation.actor} accessed {observation.object_id} owned by "
                f"{observation.target_owner}",
                "A subject read or modified another user's object. This is a "
                "reproduced object-level authorisation failure, not a "
                "theoretical one, because the server returned a success status.",
                proven=True, confidence=0.95,
                location=f"{observation.action} {observation.object_id}",
                remediation="Check object ownership server-side on every request.",
                cwe=("CWE-639", "CWE-284"),
                evidence={"actor": observation.actor, "owner": observation.target_owner,
                          "object": observation.object_id, "action": observation.action,
                          "status": observation.status}))

        if (self.model.tenant_isolated and observation.resource_tenant
                and observation.actor_tenant
                and observation.resource_tenant != observation.actor_tenant):
            findings.append(AppFinding(
                "authorization", "tenant-isolation", "critical",
                f"{observation.actor} crossed from tenant "
                f"{observation.actor_tenant} into {observation.resource_tenant}",
                "Cross-tenant access succeeded, exposing another organisation's data.",
                proven=True, confidence=0.97,
                location=f"{observation.action} {observation.object_id}",
                remediation="Bind every query to the authenticated tenant identifier.",
                cwe=("CWE-639", "CWE-566"),
                evidence={"actor_tenant": observation.actor_tenant,
                          "resource_tenant": observation.resource_tenant,
                          "object": observation.object_id}))

        if (observation.action in self.model.owner_scoped_actions
                and observation.action not in self.model.read_only_actions
                and admin is False and not owner):
            findings.append(AppFinding(
                "authorization", "privilege-boundary", "medium",
                f"{observation.actor} performed {observation.action} outside ownership",
                "A write-class action succeeded without ownership or an "
                "administrative role in the declared model.",
                proven=True, confidence=0.85,
                location=f"{observation.action} {observation.object_id}",
                remediation="Enforce function-level authorisation per action.",
                cwe=("CWE-285",), evidence={"action": observation.action}))
        return findings

    def run(self, observations: Iterable[Observation]) -> list[AppFinding]:
        results: list[AppFinding] = []
        for observation in observations:
            results.extend(self.evaluate(observation))
        return results


@dataclass(frozen=True)
class StateTransition:
    actor: str
    from_state: str
    to_state: str
    allowed: bool
    note: str = ""


class ApplicationStateModel:
    """Model roles, sessions and ownership transitions and find contradictions."""

    def __init__(self) -> None:
        self._grants: dict[str, set[tuple[str, str]]] = {}
        self.transitions: list[StateTransition] = []

    def grant(self, actor: str, action: str, resource: str) -> None:
        self._grants.setdefault(actor, set()).add((action, resource))

    def record(self, transition: StateTransition) -> None:
        self.transitions.append(transition)

    def effective_permissions(self, actor: str) -> frozenset[tuple[str, str]]:
        return frozenset(self._grants.get(actor, set()))

    def contradictions(self) -> list[AppFinding]:
        findings: list[AppFinding] = []
        seen: dict[tuple[str, str, str], bool] = {}
        for transition in self.transitions:
            key = (transition.actor, transition.from_state, transition.to_state)
            if key in seen and seen[key] != transition.allowed:
                findings.append(AppFinding(
                    "state", "inconsistent-transition", "high",
                    f"{transition.from_state} -> {transition.to_state} is both "
                    f"allowed and denied for {transition.actor}",
                    "The same transition produced different outcomes, which "
                    "points to a state-dependent authorisation check.",
                    proven=True, confidence=0.9,
                    location=f"{transition.actor}:{transition.from_state}->"
                             f"{transition.to_state}",
                    remediation="Derive authorisation from state, not request order.",
                    cwe=("CWE-841",), evidence={"actor": transition.actor}))
            seen[key] = transition.allowed
        escalating = [t for t in self.transitions
                      if t.allowed and t.to_state in {"admin", "privileged", "owner"}
                      and t.from_state in {"user", "guest", "anonymous", "viewer"}]
        if escalating:
            findings.append(AppFinding(
                "state", "privilege-escalation", "critical",
                f"{len(escalating)} self-service transition(s) reach a "
                "privileged state",
                "A user-initiated transition moved the account into a state "
                "that normally requires administrative grant.",
                proven=True, confidence=0.85,
                location=", ".join(f"{t.actor}:{t.from_state}->{t.to_state}"
                                   for t in escalating[:5]),
                remediation="Require an authorised administrator for elevation.",
                cwe=("CWE-269",),
                evidence={"count": len(escalating)}))
        return findings


# ---------------------------------------------------------------------------
# 2C - browser intelligence
# ---------------------------------------------------------------------------

_BROWSER_SINKS = (
    ("innerHTML", "dom-xss-sink", "high",
     "assignment to innerHTML can execute attacker-controlled markup"),
    ("document.write", "dom-xss-sink", "high",
     "document.write evaluates injected markup"),
    ("eval(", "code-injection-sink", "high", "eval executes arbitrary strings"),
    ("localStorage", "token-in-localstorage", "medium",
     "localStorage is readable by any script on the origin"),
    ("sessionStorage", "token-in-sessionstorage", "low",
     "sessionStorage persists for the tab lifetime"),
    ("postMessage", "postmessage", "low",
     "postMessage handlers must validate the sender origin"),
)


@dataclass(frozen=True)
class BrowserSnapshot:
    """Recorded structure of an application, as observed in an authorised test."""

    url: str
    cookies: tuple[dict[str, Any], ...] = ()
    storage_keys: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    forms: tuple[dict[str, str], ...] = ()
    api_calls: tuple[dict[str, str], ...] = ()
    sensitive_source: tuple[tuple[str, str], ...] = ()  # (label, source text)


def analyse_browser(snapshot: BrowserSnapshot) -> list[AppFinding]:
    findings: list[AppFinding] = []
    parsed = urlsplit(snapshot.url)

    if parsed.scheme and parsed.scheme != "https":
        findings.append(AppFinding(
            "browser", "insecure-origin", "high",
            f"application origin uses {parsed.scheme}",
            "Without TLS every credential and token on this origin is exposed.",
            proven=False, confidence=0.9, location=snapshot.url,
            remediation="Serve the application over HTTPS only.", cwe=("CWE-319",)))

    for cookie in snapshot.cookies:
        name = str(cookie.get("name", "?"))
        flags = {str(k).lower(): v for k, v in cookie.items()}
        if not flags.get("secure"):
            findings.append(AppFinding(
                "browser", "cookie-without-secure", "medium",
                f"cookie {name!r} lacks the Secure flag",
                "The browser may send it over plain HTTP.", proven=False,
                confidence=0.8, location=name,
                remediation="Set Secure on every session cookie.",
                cwe=("CWE-614",), evidence={"cookie": name}))
        if not flags.get("httponly"):
            findings.append(AppFinding(
                "browser", "cookie-without-httponly", "medium",
                f"cookie {name!r} lacks HttpOnly",
                "Any script on the origin can read it, so one XSS becomes "
                "session theft.", proven=False, confidence=0.8, location=name,
                remediation="Set HttpOnly on session cookies.",
                cwe=("CWE-1004",), evidence={"cookie": name}))
        if str(flags.get("samesite", "")).lower() in {"", "none"}:
            findings.append(AppFinding(
                "browser", "cookie-samesite-none", "medium",
                f"cookie {name!r} permits cross-site sending",
                "SameSite=None exposes the cookie to cross-site requests.",
                proven=False, confidence=0.7, location=name,
                remediation="Use SameSite=Lax or Strict for session cookies.",
                cwe=("CWE-1275",), evidence={"cookie": name}))

    for label, source in snapshot.sensitive_source:
        lowered = source.lower()
        for needle, code, severity, detail in _BROWSER_SINKS:
            if needle.lower() in lowered:
                findings.append(AppFinding(
                    "browser", code, severity,
                    f"{needle} found in {label}",
                    detail, proven=False, confidence=0.5, location=label,
                    remediation="Use safe DOM APIs and validate message origins.",
                    cwe=("CWE-79",), evidence={"sink": needle, "label": label}))

    for key in snapshot.storage_keys:
        lowered = key.lower()
        if any(word in lowered for word in ("token", "jwt", "session", "auth")):
            findings.append(AppFinding(
                "browser", "token-in-web-storage", "high",
                f"credential-like key {key!r} in browser storage",
                "Tokens in web storage are readable by every script on the "
                "origin and survive XSS.", proven=False, confidence=0.7,
                location=key, remediation="Prefer HttpOnly cookies with CSRF tokens.",
                cwe=("CWE-922",), evidence={"key": key}))

    for form in snapshot.forms:
        if str(form.get("method", "get")).lower() == "get" and \
                str(form.get("type", "")).lower() == "password":
            findings.append(AppFinding(
                "browser", "password-in-get-form", "high",
                "password field submitted with GET",
                "Credentials would be placed in the URL and its logs.",
                proven=False, confidence=0.85,
                location=str(form.get("action", "")),
                remediation="Submit credentials with POST over HTTPS.",
                cwe=("CWE-598",), evidence={"action": str(form.get("action", ""))}))

    for call in snapshot.api_calls:
        if call.get("authorization_sensitive") == "yes" and \
                call.get("authenticated") == "no":
            findings.append(AppFinding(
                "browser", "unauthenticated-sensitive-call", "high",
                f"browser call to {call.get('path', '?')} returned data without auth",
                "The browser obtained sensitive data without credentials.",
                proven=True, confidence=0.85,
                location=str(call.get("path", "")),
                remediation="Require authentication on the API.",
                cwe=("CWE-306",), evidence=dict(call)))
    return findings


# ---------------------------------------------------------------------------
# 2E - evidence verification
# ---------------------------------------------------------------------------

class EvidenceError(ValueError):
    pass


def _digest(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class EvidenceRecord:
    """A reproducible test record: request, response and expectation."""

    finding_key: str
    request: dict[str, Any]
    response: dict[str, Any]
    expected_status: int
    expectation: str
    captured_at: str = ""
    digest: str = ""

    def computed_digest(self) -> str:
        return _digest({"request": self.request, "response": self.response,
                        "expected_status": self.expected_status,
                        "expectation": self.expectation})

    def verify_integrity(self) -> bool:
        if not self.digest:
            return False
        return hmac.compare_digest(self.digest, self.computed_digest())

    def as_payload(self) -> dict[str, Any]:
        return {"finding_key": self.finding_key, "request": self.request,
                "response": self.response, "expected_status": self.expected_status,
                "expectation": self.expectation, "captured_at": self.captured_at}


def seal_record(record: EvidenceRecord) -> EvidenceRecord:
    return EvidenceRecord(record.finding_key, record.request, record.response,
                          record.expected_status, record.expectation,
                          record.captured_at, record.computed_digest())


@dataclass(frozen=True)
class VerificationVerdict:
    finding_key: str
    reproduced: bool
    integrity: bool
    confidence: float
    explanation: str
    requests_needed: int = 1


class EvidenceEngine:
    """Independently confirm findings from recorded, integrity-checked evidence."""

    def __init__(self, *, require_repetition: int = 1):
        if require_repetition < 1:
            raise ValueError("require_repetition must be at least 1")
        self.require_repetition = require_repetition

    def _reproduces(self, record: EvidenceRecord) -> bool:
        expectation = record.expectation.lower().strip()
        # Transport facts may have no HTTP status at all.
        if expectation == "tls-error":
            return bool(record.response.get("tls_error"))
        if expectation == "request-scheme:http":
            return str(record.request.get("url", "")).lower().startswith("http://")
        status = record.response.get("status")
        if status is None:
            return False
        if status != record.expected_status:
            return False
        body = record.response.get("body")
        if expectation in {"allowed", "denied"}:
            allowed = 200 <= int(status) < 300
            return allowed == (expectation == "allowed")
        if expectation.startswith("contains:"):
            needle = record.expectation.split(":", 1)[1]
            return needle in json.dumps(body, default=str)
        if expectation.startswith("status:"):
            return int(expectation.split(":", 1)[1]) == int(status)
        headers = {str(k).lower(): v for k, v in (record.response.get("headers") or {}).items()}
        if expectation.startswith("header-absent:"):
            return expectation.split(":", 1)[1].lower() not in headers
        if expectation.startswith("header-present:"):
            return expectation.split(":", 1)[1].lower() in headers
        if expectation.startswith("header-contains:"):
            _, name, needle = expectation.split(":", 2)
            values = headers.get(name.lower(), [])
            if isinstance(values, str):
                values = [values]
            return any(needle.lower() in str(value).lower() for value in values)
        raise EvidenceError(f"unknown expectation {record.expectation!r}")

    def verify(self, finding: AppFinding,
               records: Sequence[EvidenceRecord]) -> VerificationVerdict:
        relevant = [record for record in records if record.finding_key == finding.key()]
        if not relevant:
            return VerificationVerdict(
                finding.key(), False, True,
                min(finding.confidence, 0.4),
                "no recorded evidence; the finding remains unverified and must "
                "be reported as such", 0)
        integrity = all(record.verify_integrity() for record in relevant)
        if not integrity:
            return VerificationVerdict(
                finding.key(), False, False, 0.0,
                "evidence integrity check failed: the record was modified after "
                "capture, so it cannot support the finding", len(relevant))
        reproduced = [record for record in relevant if self._reproduces(record)]
        if len(reproduced) < self.require_repetition:
            return VerificationVerdict(
                finding.key(), False, True, 0.25,
                f"{len(reproduced)} of {len(relevant)} records reproduced the "
                "expected response", len(relevant))
        confidence = 0.9 if len(reproduced) >= 2 else 0.85
        if finding.category in {"authorization"}:
            confidence = min(0.98, confidence + 0.05)
        return VerificationVerdict(
            finding.key(), True, True, confidence,
            f"reproduced {len(reproduced)}/{len(relevant)} times with intact "
            "evidence digests", len(relevant))

    def dedupe(self, findings: Iterable[AppFinding]) -> list[AppFinding]:
        """Collapse duplicates, keeping the strongest representative."""
        best: dict[tuple[str, str, str], AppFinding] = {}
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for finding in findings:
            key = (finding.category, finding.code, finding.location)
            current = best.get(key)
            if current is None or (severity_rank[finding.severity],
                                   -finding.confidence) < (
                                       severity_rank[current.severity],
                                       -current.confidence):
                best[key] = finding
        return sorted(best.values(), key=lambda f: (severity_rank[f.severity],
                                                    -f.confidence, f.code))


# ---------------------------------------------------------------------------
# 3 - live HTTP assessment (the only network-touching component)
# ---------------------------------------------------------------------------

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DEFAULT_USER_AGENT = "ZEUS-Assessor/9.3 (authorized assessment)"
MAX_PATH_DEPTH = 8
MAX_RESPONSE_BYTES = 512 * 1024
DATETIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _format_time(moment: datetime) -> str:
    return moment.strftime(DATETIME_FORMAT)


def live_authorization(operator: str, scope_reference: str) -> "LiveAuthorization":
    """Create a live-assessment authorization from a named human.

    Agents, bots and automations cannot authorise live traffic against a target:
    the check is made here, not merely in the interface.
    """
    return LiveAuthorization(operator=operator, scope_reference=scope_reference)


def _is_human(actor: str) -> bool:
    name = (actor or "").strip().lower()
    if not name:
        return False
    return not name.startswith(("agent:", "ai:", "bot:", "automation:"))


@dataclass(frozen=True)
class LiveAuthorization:
    """Explicit human authorization: who approved live traffic, and against what."""

    operator: str
    scope_reference: str
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if not _is_human(self.operator):
            raise PermissionError(
                f"live assessment cannot be authorised by {self.operator!r}; a human "
                "operator must approve it")
        if not (self.scope_reference or "").strip():
            raise PermissionError("live assessment requires a scope reference "
                                  "(approval id, ticket or engagement scope)")

    def as_payload(self) -> dict[str, Any]:
        return {"operator": self.operator, "scope_reference": self.scope_reference,
                "issued_at": _format_time(self.issued_at)}


class LiveAssessmentBlocked(PermissionError):
    """Raised when a request would leave the authorized scope or budget."""


@dataclass(frozen=True)
class AuthorisedTarget:
    """One allowlisted origin and the paths that may be requested on it."""

    scheme: str
    host: str
    port: int
    paths: tuple[str, ...] = ("/",)

    def __post_init__(self) -> None:
        scheme = (self.scheme or "").lower()
        if scheme not in {"http", "https"}:
            raise LiveAssessmentBlocked(f"unsupported scheme {self.scheme!r}")
        host = (self.host or "").strip().lower()
        if not host:
            raise LiveAssessmentBlocked("target host is empty")
        if not 1 <= int(self.port) <= 65535:
            raise LiveAssessmentBlocked(f"invalid port {self.port}")
        normalised: list[str] = []
        for path in self.paths:
            path = path if path.startswith("/") else "/" + path
            if path.count("/") > MAX_PATH_DEPTH:
                raise LiveAssessmentBlocked(f"path too deep: {path}")
            if any(segment in path for segment in ("..", "\\", "\r", "\n")):
                raise LiveAssessmentBlocked(f"illegal path segment in {path!r}")
            normalised.append(path)
        object.__setattr__(self, "scheme", scheme)
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "port", int(self.port))
        object.__setattr__(self, "paths", tuple(normalised))

    @classmethod
    def from_url(cls, url: str, paths: Sequence[str] = ("/",)) -> "AuthorisedTarget":
        parts = urlsplit(url if "//" in url else f"//{url}")
        if not parts.hostname:
            raise LiveAssessmentBlocked(f"cannot parse host from {url!r}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return cls(parts.scheme or "https", parts.hostname, port, tuple(paths))

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def allows(self, url: str) -> tuple[bool, str]:
        parts = urlsplit(url)
        if (parts.scheme or "").lower() != self.scheme:
            return False, f"scheme {parts.scheme!r} is not {self.scheme!r}"
        if (parts.hostname or "").lower() != self.host:
            return False, f"host {parts.hostname!r} is not {self.host!r}"
        port = parts.port or (443 if self.scheme == "https" else 80)
        if port != self.port:
            return False, f"port {port} is not {self.port}"
        path = parts.path or "/"
        if path not in self.paths:
            return False, f"path {path!r} is not in the authorized path list"
        return True, "within authorized origin and path"

    def as_payload(self) -> dict[str, Any]:
        return {"origin": self.origin, "paths": list(self.paths)}


@dataclass(frozen=True)
class HttpExchange:
    """The complete, reproducible record of one request/response pair."""

    request: dict[str, Any]
    response: dict[str, Any]
    error: str = ""
    elapsed: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {"request": self.request, "response": self.response,
                "error": self.error, "elapsed": round(self.elapsed, 3)}


@dataclass(frozen=True)
class LiveAssessmentReport:
    authorization: dict[str, Any]
    targets: tuple[dict[str, Any], ...]
    exchanges: tuple[HttpExchange, ...]
    findings: tuple[AppFinding, ...]
    evidence: tuple[EvidenceRecord, ...]
    created_at: str = ""
    digest: str = ""

    def computed_digest(self) -> str:
        return _digest({"authorization": self.authorization,
                         "targets": self.targets,
                         "exchanges": [exchange.as_dict() for exchange in self.exchanges],
                         "findings": [finding.as_dict() for finding in self.findings]})

    def verified(self) -> dict[str, Any]:
        return {"digest": self.digest, "computed": self.computed_digest(),
                "intact": bool(self.digest) and hmac.compare_digest(
                    self.digest, self.computed_digest())}

    def as_dict(self) -> dict[str, Any]:
        return {"authorization": self.authorization, "targets": list(self.targets),
                "exchanges": [exchange.as_dict() for exchange in self.exchanges],
                "findings": [finding.as_dict() for finding in self.findings],
                "evidence": [{"finding_key": record.finding_key,
                              "request": record.request, "response": record.response,
                              "expected_status": record.expected_status,
                              "expectation": record.expectation,
                              "captured_at": record.captured_at,
                              "digest": record.digest}
                             for record in self.evidence],
                "created_at": self.created_at, "digest": self.digest}


class LiveHttpAssessor:
    """Authorized, non-destructive HTTP/HTTPS assessment of allowlisted targets.

    Safety properties, each enforced in code rather than by convention:

    * a :class:`LiveAuthorization` naming a human and a scope reference;
    * every URL is checked against an :class:`AuthorisedTarget` (scheme, host,
      port and exact path) immediately before the request is sent;
    * only ``GET``/``HEAD``/``OPTIONS`` are ever sent, and a state-changing
      method is refused rather than downgraded;
    * the connection goes to the pre-resolved address, so a DNS answer cannot
      redirect the request to a host that was never authorised;
    * redirects are not followed; the response body is capped; each request has
      a timeout and the run has a deadline and a maximum request count.
    """

    def __init__(self, authorization: LiveAuthorization, *, timeout: float = 5.0,
                 max_requests: int = 20, deadline_seconds: float = 60.0,
                 user_agent: str = DEFAULT_USER_AGENT, log: Any = None):
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.authorization = authorization
        self.timeout = float(timeout)
        self.max_requests = int(max_requests)
        self.deadline_seconds = float(deadline_seconds)
        self.user_agent = user_agent
        self.log = log
        self._exchanges: list[HttpExchange] = []
        self._started = 0.0

    # ---- internals ----------------------------------------------------
    def _audit(self, event: str, detail: dict[str, Any]) -> None:
        if self.log is not None:
            try:
                self.log(event, detail)
            except Exception:
                pass

    def _check_method(self, method: str) -> str:
        upper = (method or "GET").upper()
        if upper in STATE_CHANGING_METHODS:
            raise LiveAssessmentBlocked(
                f"{upper} would modify target state; live assessment only sends "
                f"{', '.join(sorted(SAFE_METHODS))}")
        if upper not in SAFE_METHODS:
            raise LiveAssessmentBlocked(f"method {upper} is not allowed")
        return upper

    def _budget(self) -> None:
        if self._started and time.monotonic() - self._started > self.deadline_seconds:
            raise LiveAssessmentBlocked(
                f"assessment deadline of {self.deadline_seconds:.0f}s exceeded")
        if len(self._exchanges) >= self.max_requests:
            raise LiveAssessmentBlocked(
                f"request budget of {self.max_requests} exhausted")

    @staticmethod
    def _resolve(host: str, port: int, timeout: float) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise LiveAssessmentBlocked(f"cannot resolve {host}:{port}: {exc}") from exc
        return [info[4][0] for info in infos]

    def _send(self, target: AuthorisedTarget, url: str, method: str,
              headers: dict[str, str] | None = None) -> HttpExchange:
        allowed, why = target.allows(url)
        if not allowed:
            raise LiveAssessmentBlocked(f"{url}: {why}")
        method = self._check_method(method)
        self._budget()
        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        try:
            addresses = self._resolve(parts.hostname or target.host, target.port,
                                      self.timeout)
        except LiveAssessmentBlocked:
            raise
        request_headers = {"User-Agent": self.user_agent, "Accept": "*/*",
                           "Connection": "close"}
        request_headers.update({k: v for k, v in (headers or {}).items()
                                if k.lower() in {"accept", "user-agent"}})
        request_record = {"method": method, "url": url,
                          "host": parts.hostname, "resolved": addresses,
                          "request_headers": sorted(request_headers)}
        started = time.monotonic()
        address = addresses[0]
        # http.client puts ``host`` in the Host header and connects to ``address``,
        # so SNI and Host name the authorised host while the socket goes to the
        # address we resolved ourselves (no second lookup, no rebinding window).
        hostname = parts.hostname or target.host
        if target.scheme == "https":
            # The OS/bundled root set, not Python's incomplete default store:
            # the live assessor was skipping every host whose issuer is absent
            # there (example.com, 1.1.1.1) as "unverifiable".
            from .trust import client_context
            connection = http.client.HTTPSConnection(
                hostname, target.port, timeout=self.timeout,
                context=client_context())
            connection._create_connection = (  # type: ignore[attr-defined]
                lambda _addr, _timeout=None, _source=None: (
                    socket.create_connection((address, target.port), self.timeout)))
        else:
            connection = http.client.HTTPConnection(hostname, target.port,
                                                    timeout=self.timeout)
            connection._create_connection = (  # type: ignore[attr-defined]
                lambda _addr, _timeout=None, _source=None: (
                    socket.create_connection((address, target.port), self.timeout)))
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", f"{hostname}:{target.port}"
                                 if target.port not in (80, 443) else hostname)
            for name, value in request_headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE_BYTES)
            response_headers = {}
            for name, value in response.getheaders():
                response_headers.setdefault(name.lower(), []).append(value)
            response_record = {
                "status": response.status,
                "reason": response.reason,
                "headers": response_headers,
                "body": raw.decode("utf-8", "replace"),
                "body_bytes": len(raw),
                "truncated": len(raw) >= MAX_RESPONSE_BYTES,
                "via": address,
            }
            exchange = HttpExchange(request_record, response_record, "",
                                    time.monotonic() - started)
        except (ssl.SSLError, ssl.CertificateError) as exc:
            exchange = HttpExchange(
                request_record, {"tls_error": str(exc), "status": None}, str(exc),
                time.monotonic() - started)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            exchange = HttpExchange(request_record, {"status": None}, str(exc),
                                    time.monotonic() - started)
        finally:
            try:
                connection.close()
            except Exception:
                pass
        self._exchanges.append(exchange)
        self._audit("app.live.request", {"url": url, "method": method,
                                       "status": exchange.response.get("status"),
                                       "error": exchange.error})
        return exchange

    # ---- analysis ------------------------------------------------------
    def _finding(self, category: str, code: str, severity: str, title: str,
                 detail: str, proven: bool, confidence: float, location: str,
                 *, remediation: str = "", cwe: Sequence[str] = (),
                 evidence: dict[str, Any] | None = None) -> AppFinding:
        return AppFinding(category, code, severity, title, detail, proven,
                          round(min(max(confidence, 0.0), 0.99), 3), location,
                          remediation, tuple(cwe), dict(evidence or {}))

    @staticmethod
    def _header_list(response: dict[str, Any], name: str) -> list[str]:
        values = (response.get("headers") or {}).get(name.lower(), [])
        return [values] if isinstance(values, str) else list(values)

    def _analyse(self, url: str, exchange: HttpExchange) -> list[AppFinding]:
        findings: list[AppFinding] = []
        response = exchange.response
        if exchange.error and not response.get("status"):
            findings.append(self._finding(
                "transport", "tls-untrusted" if response.get("tls_error") else "transport-error",
                "medium" if response.get("tls_error") else "low",
                "TLS certificate not trusted" if response.get("tls_error")
                else "Transport error",
                f"{url}: {exchange.error}",
                proven=True, confidence=0.9, location=url,
                remediation=("Present a valid certificate chain before any live "
                             "assessment; otherwise the session is not authentic."),
                cwe=("CWE-295",), evidence={"exchange": exchange.as_dict()}))
            return findings

        status = int(response.get("status") or 0)
        if url.lower().startswith("http://"):
            findings.append(self._finding(
                "transport", "http-cleartext", "high", "Plaintext HTTP origin",
                f"{url} responded over HTTP ({status}); no transport encryption.",
                proven=True, confidence=0.92, location=url,
                remediation="Serve the application over HTTPS and redirect HTTP.",
                cwe=("CWE-319",), evidence={"status": status}))

        missing_hsts = status < 400 and url.lower().startswith("https://")
        if missing_hsts and not self._header_list(response, "strict-transport-security"):
            findings.append(self._finding(
                "headers", "hsts-missing", "medium",
                "Strict-Transport-Security absent",
                f"HTTPS response {status} from {url} carries no HSTS header; "
                "downgrade attacks are possible on first visit.",
                proven=True, confidence=1.0, location=url,
                remediation="Send Strict-Transport-Security: max-age=63072000; "
                            "includeSubDomains; preload.",
                cwe=("CWE-319",), evidence={"status": status}))

        if status < 400 and not self._header_list(response, "content-security-policy"):
            findings.append(self._finding(
                "headers", "csp-missing", "low",
                "Content-Security-Policy absent",
                "No CSP header, so injected script has no browser-enforced limit.",
                proven=True, confidence=1.0, location=url,
                remediation="Define a restrictive default-src policy.",
                cwe=("CWE-693",), evidence={"status": status}))

        frames_denied = "deny" in " ".join(self._header_list(response, "x-frame-options")).lower()
        ancestors_denied = "frame-ancestors" in " ".join(
            self._header_list(response, "content-security-policy")).lower()
        if status < 400 and not frames_denied and not ancestors_denied:
            findings.append(self._finding(
                "headers", "clickjacking-unmitigated", "low",
                "Framing protection absent",
                "Neither X-Frame-Options: DENY nor CSP frame-ancestors is set.",
                proven=True, confidence=0.95, location=url,
                remediation="Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                cwe=("CWE-1021",), evidence={"status": status}))

        cookies: list[str] = []
        for value in self._header_list(response, "set-cookie"):
            # A single header value may carry several cookies joined with ", ".
            cookies.extend(part.strip() for part in str(value).split(",") if part.strip())
        for cookie in cookies:
            attributes = [part.strip().lower() for part in cookie.split(";") if part.strip()]
            name = cookie.split("=", 1)[0].strip() or "<unnamed>"
            if "secure" not in attributes and url.lower().startswith("https://"):
                findings.append(self._finding(
                    "session", "cookie-without-secure", "medium",
                    f"Cookie {name} lacks Secure",
                    f"{url} set {name} without the Secure attribute.",
                    proven=True, confidence=1.0, location=f"{url} ({name})",
                    remediation="Add the Secure attribute to every session cookie.",
                    cwe=("CWE-614",), evidence={"cookie": cookie}))
            if "httponly" not in attributes:
                findings.append(self._finding(
                    "session", "cookie-without-httponly", "low",
                    f"Cookie {name} lacks HttpOnly",
                    f"{url} set {name} without HttpOnly, so script can read it.",
                    proven=True, confidence=1.0, location=f"{url} ({name})",
                    remediation="Add HttpOnly to cookies not read by script.",
                    cwe=("CWE-1004",), evidence={"cookie": cookie}))
            domain = next((part.split("=", 1)[1].strip() for part in attributes
                           if part.startswith("domain=")), "")
            if domain.lstrip(".") and "." not in domain.lstrip("."):
                findings.append(self._finding(
                    "session", "cookie-broad-domain", "medium",
                    f"Cookie {name} uses a too-broad Domain",
                    f"Domain={domain} scopes the cookie to every subdomain of {domain}.",
                    proven=True, confidence=0.9, location=f"{url} ({name})",
                    remediation="Scope cookies to the exact host.",
                    cwe=("CWE-1275",), evidence={"cookie": cookie}))

        sysdiff = self._header_list(response, "server")
        if sysdiff and any(char.isdigit() for char in " ".join(sysdiff)) and "/" in \
                " ".join(sysdiff):
            findings.append(self._finding(
                "headers", "version-disclosure", "info",
                "Server version disclosed",
                f"Server header reveals {sysdiff[0]!r}.",
                proven=True, confidence=0.8, location=url,
                remediation="Suppress product versions in the Server header.",
                cwe=("CWE-200",), evidence={"server": sysdiff[0]}))

        allow = " ".join(self._header_list(response, "access-control-allow-origin"))
        credentials = " ".join(self._header_list(
            response, "access-control-allow-credentials")).lower()
        if allow.strip() == "*" and credentials.strip() == "true":
            findings.append(self._finding(
                "cors", "cors-wildcard-with-credentials", "critical",
                "Wildcard CORS with credentials",
                f"{url} allows any origin and credentialed requests.",
                proven=True, confidence=1.0, location=url,
                remediation="Replace '*' with an explicit origin allowlist.",
                cwe=("CWE-942",), evidence={"allow_origin": allow}))

        location = " ".join(self._header_list(response, "location"))
        if 300 <= status < 400 and location:
            findings.append(self._finding(
                "headers", "redirect-observed", "info",
                f"Redirect observed ({status})",
                f"{url} redirects to {location.split(' ')[0]}; ZEUS does not follow "
                "redirects during live assessment.",
                proven=True, confidence=1.0, location=url,
                evidence={"location": location}))

        content_type = " ".join(self._header_list(response, "content-type")).lower()
        body = (response.get("body") or "")
        if "json" in content_type and body.strip().startswith(("{", "[")):
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                findings.extend(self._analyse_json(url, parsed))

        for name, scheme in SECRET_PATTERNS:
            if scheme.search(body):
                findings.append(self._finding(
                    "data-exposure", f"secret-in-body-{name}", "high",
                    "Credential material in response body",
                    f"{url} returned content matching the {name} pattern.",
                    proven=True, confidence=0.75, location=url,
                    remediation="Remove credentials from responses; mask logs.",
                    cwe=("CWE-200",),
                    evidence={"pattern": name, "length": len(body)}))
                break
        return findings

    def _analyse_json(self, url: str, parsed: Any) -> list[AppFinding]:
        findings: list[AppFinding] = []
        keys: set[str] = set()
        fragments: list[dict[str, Any]] = []

        def walk(node: Any, depth: int, path: str) -> None:
            if depth > 12:
                return
            if isinstance(node, dict):
                fragments.append({"path": path, "keys": sorted(map(str, node))[:20]})
                for key, value in node.items():
                    keys.add(str(key))
                    if isinstance(value, (dict, list)):
                        walk(value, depth + 1, f"{path}.{key}")
            elif isinstance(node, list):
                for index, item in enumerate(node[:20]):
                    walk(item, depth + 1, f"{path}[{index}]")

        walk(parsed, 0, "$")
        if not keys:
            return findings
        root_keys: set[str] = set()
        walk_again = parsed if isinstance(parsed, list) else [parsed]
        for entry in walk_again:
            if isinstance(entry, dict):
                root_keys.update(map(str, entry))
        object_keys = root_keys - {"count", "total", "page", "limit", "next", "previous",
                                   "message", "status", "error", "detail", "items",
                                   "results", "data"}
        if len(object_keys) >= 6:
            identity_hints = [key for key in object_keys
                              if key.lower() in {"id", "user_id", "username", "email",
                                                 "account", "owner", "tenant"}]
            findings.append(self._finding(
                "api", "object-exposure" if identity_hints else "api-versioning",
                "medium" if identity_hints else "info",
                "Object identifiers exposed" if identity_hints else "API surface observed",
                f"{url}: {len(object_keys)} object fields, identity hints "
                f"{', '.join(sorted(identity_hints)) or 'none'}.",
                proven=False, confidence=0.6 if identity_hints else 0.4, location=url,
                remediation=("Confirm the caller is authorised for each object; "
                             "bounding-object-level authorization is the common failure."),
                cwe=("CWE-639",) if identity_hints else (),
                evidence={"fields": sorted(object_keys)[:20],
                          "fragments": fragments[:10]}))
        if any(str(key).lower() in {"apikey", "api_key", "secret", "token", "password"}
               for key in keys):
            findings.append(self._finding(
                "data-exposure", "secret-in-json", "high",
                "Credential-shaped field in JSON response",
                f"{url} returned an object containing credential-shaped keys.",
                proven=False, confidence=0.7, location=url,
                remediation="Never serialise secrets; use scoped tokens.",
                cwe=("CWE-200",), evidence={"fields": sorted(keys)[:20]}))
        return findings

    def _records(self, findings: Sequence[AppFinding],
                 exchanges: Sequence[HttpExchange]) -> list[EvidenceRecord]:
        records: list[EvidenceRecord] = []
        stamp = _format_time(datetime.now(timezone.utc))
        for finding in findings:
            for exchange in exchanges:
                if not finding.location or exchange.request.get("url") != finding.location:
                    continue
                status = exchange.response.get("status")
                if status is None:
                    continue
                expectation = self._expectation_for(finding, exchange)
                records.append(seal_record(EvidenceRecord(
                    finding.key(), dict(exchange.request), dict(exchange.response),
                    int(status), expectation, stamp)))
                break
        return records

    @staticmethod
    def _expectation_for(finding: AppFinding, exchange: HttpExchange) -> str:
        response = exchange.response
        codes = {
            "hsts-missing": "header-absent:strict-transport-security",
            "csp-missing": "header-absent:content-security-policy",
            "clickjacking-unmitigated": "header-absent:x-frame-options",
            "cors-wildcard-with-credentials": "header-contains:access-control-allow-origin:*",
            "cookie-without-secure": "header-present:set-cookie",
            "cookie-without-httponly": "header-present:set-cookie",
            "http-cleartext": "request-scheme:http",
        }
        if response.get("tls_error"):
            return "tls-error"
        return codes.get(finding.code, f"status:{response.get('status')}")

    # ---- public API ----------------------------------------------------
    def assess(self, targets: Sequence[AuthorisedTarget],
               paths: Sequence[str] | None = None,
               headers: dict[str, str] | None = None) -> LiveAssessmentReport:
        """Perform the authorized requests and derive findings plus evidence."""
        self._exchanges = []
        self._started = time.monotonic()
        unique: dict[str, AuthorisedTarget] = {}
        for target in targets:
            unique.setdefault(target.origin, target)
        self._audit("app.live.start", {"authorization": self.authorization.as_payload(),
                                      "targets": [t.as_payload() for t in unique.values()],
                                      "max_requests": self.max_requests})
        findings: list[AppFinding] = []
        for target in unique.values():
            requested = tuple(paths) if paths else target.paths
            for path in requested:
                url = f"{target.origin}{path if path.startswith('/') else '/' + path}"
                try:
                    exchange = self._send(target, url, "GET", headers)
                except LiveAssessmentBlocked:
                    raise
                findings.extend(self._analyse(url, exchange))
        deduped = EvidenceEngine().dedupe(findings)
        evidence = self._records(deduped, self._exchanges)
        report = LiveAssessmentReport(
            self.authorization.as_payload(),
            tuple(target.as_payload() for target in unique.values()),
            tuple(self._exchanges), tuple(deduped), tuple(evidence),
            _format_time(datetime.now(timezone.utc)))
        sealed = LiveAssessmentReport(report.authorization, report.targets,
                                      report.exchanges, report.findings,
                                      report.evidence, report.created_at,
                                      report.computed_digest())
        self._audit("app.live.finish", {"digest": sealed.digest,
                                        "requests": len(self._exchanges),
                                        "findings": len(sealed.findings),
                                        "evidence": len(sealed.evidence)})
        return sealed

    def replay(self, report: LiveAssessmentReport,
               target: AuthorisedTarget) -> VerificationVerdict:
        """Re-issue recorded requests to confirm findings independently."""
        engine = EvidenceEngine()
        verdicts: list[VerificationVerdict] = []
        for finding in report.findings:
            matching = [record for record in report.evidence
                        if record.finding_key == finding.key()]
            refreshed: list[EvidenceRecord] = []
            for record in matching:
                url = record.request.get("url", "")
                try:
                    exchange = self._send(target, url, record.request.get("method", "GET"))
                except LiveAssessmentBlocked as exc:
                    verdicts.append(VerificationVerdict(finding.key(), False, False, 0.0,
                                                        f"replay blocked: {exc}"))
                    break
                stamp = _format_time(datetime.now(timezone.utc))
                refreshed.append(seal_record(EvidenceRecord(
                    record.finding_key, dict(exchange.request), dict(exchange.response),
                    int(exchange.response.get("status") or 0), record.expectation, stamp)))
            else:
                verdicts.append(engine.verify(finding, refreshed))
        if not verdicts:
            return VerificationVerdict("", False, True, 0.0,
                                       "no recorded evidence to replay")
        reproduced = sum(1 for verdict in verdicts if verdict.reproduced)
        if reproduced > 0 and not all(verdict.integrity for verdict in verdicts):
            return VerificationVerdict(
                "", False, False, 0.0,
                "replay produced fresh digests, so the record integrity flags are "
                "only meaningful per record (see EvidenceEngine.verify)", len(verdicts))
        return VerificationVerdict(
            "", reproduced > 0, all(verdict.integrity for verdict in verdicts),
            round(reproduced / len(verdicts), 3),
            f"{reproduced}/{len(verdicts)} findings reproduced on replay")
