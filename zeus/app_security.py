"""Application security intelligence: API, authorization, browser and evidence.

Design constraints
------------------
* Nothing here performs network traffic. The engines assess *descriptions* of
  an application: OpenAPI documents, GraphQL schemas, route inventories, and
  observation records captured from authorised testing. Live probing lives in
  the execution layer, behind the scope guard and approval gates.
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
import json
import re
from dataclasses import dataclass, field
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
        status = record.response.get("status")
        if status is None:
            return False
        if status != record.expected_status:
            return False
        expectation = record.expectation.lower().strip()
        body = record.response.get("body")
        if expectation in {"allowed", "denied"}:
            allowed = 200 <= int(status) < 300
            return allowed == (expectation == "allowed")
        if expectation.startswith("contains:"):
            needle = record.expectation.split(":", 1)[1]
            return needle in json.dumps(body, default=str)
        if expectation.startswith("status:"):
            return int(expectation.split(":", 1)[1]) == int(status)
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
