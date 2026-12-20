"""Cantina program intelligence: independent, revalidated program profiles.

Every program has its own profile: description, classification, scope assets,
rewards, exclusions, testing rules, deadlines and the exploit-relevant fields
(``live_testing_allowed``, ``mainnet_poc_policy``, ``user_funds_restriction``,
``network_allowlist``, ``known_issue_fingerprints``, ``researcher_credit_rules``).

Rules that are structural, not policy:

* Two programs never share a profile; every rule is read from that program.
* Scope and authorisation are never inferred from public code or public chain
  data. A field that was not supplied by an official source is marked
  ``unavailable`` — it is never invented.
* Before every assessment and before every live exploit transaction the scope
  is revalidated (:meth:`ProgramStore.revalidate`).
* A public program record may be pulled from the Cantina public API
  (``https://cantina.xyz/api/v0/public/competitions``) or from a local snapshot;
  when the network or the snapshot is missing the profile stays partial.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = ["ProgramProfile", "ProgramStore", "ScopeAsset", "revalidate_scope",
           "CANTINA_PUBLIC_API", "CANTINA_BOUNTIES_API", "CANTINA_COMPETITIONS_API",
           "unavailable_fields"]

# Current public Cantina endpoints (the old /public/competitions path now 404s).
CANTINA_BOUNTIES_API = "https://cantina.xyz/api/v0/bounties"
CANTINA_COMPETITIONS_API = "https://cantina.xyz/api/v0/competitions"
CANTINA_PUBLIC_API = CANTINA_BOUNTIES_API

UNAVAILABLE = "unavailable"
REQUIRED_FIELDS = (
    "name", "description", "classification", "scope", "rewards", "severity_definitions",
    "exclusions", "known_issues", "testing_restrictions", "submission_requirements",
    "eligibility", "deadlines", "status",
)
EXPLOIT_FIELDS = (
    "live_testing_allowed", "mainnet_poc_policy", "user_funds_restriction",
    "network_allowlist", "known_issue_fingerprints", "researcher_credit_rules",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, default=str).encode()
    return hashlib.sha256(blob).hexdigest()


@dataclass
class ScopeAsset:
    """One in-scope asset of a program."""
    name: str
    type: str = "contract"            # contract | repository | domain | url | ip | wildcard | api | other
    address: str = ""
    chain_ids: list[int] = field(default_factory=list)
    url: str = ""
    repository: str = ""
    commit: str = ""
    deployed_version: str = ""
    max_reward: float | None = None
    asset_group: str = ""
    out_of_scope: bool = False

    def matches(self, *, address: str = "", chain_id: int | None = None, url: str = "",
                name: str = "", repository: str = "") -> bool:
        if self.out_of_scope:
            return False
        if address and self.address and address.lower() == self.address.lower():
            return chain_id is None or not self.chain_ids or chain_id in self.chain_ids
        if url and self.url and url.rstrip("/") == url.rstrip("/"):
            return True
        if repository and self.repository and repository.rstrip("/").lower() == self.repository.rstrip("/").lower():
            return True
        if name and self.name.lower() == name.lower():
            return chain_id is None or not self.chain_ids or chain_id in self.chain_ids
        return False

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopeAsset":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


@dataclass
class ProgramProfile:
    slug: str
    program_id: str = ""
    name: str = ""
    source: str = "local"
    description: str = UNAVAILABLE
    classification: str = UNAVAILABLE       # bounty | competition | unavailable
    scope: list[ScopeAsset] = field(default_factory=list)
    repositories: list[str] = field(default_factory=list)
    rewards: dict[str, Any] = field(default_factory=lambda: UNAVAILABLE)
    severity_definitions: Any = UNAVAILABLE
    exclusions: Any = UNAVAILABLE
    known_issues: Any = UNAVAILABLE
    testing_restrictions: Any = UNAVAILABLE
    submission_requirements: Any = UNAVAILABLE
    eligibility: Any = UNAVAILABLE
    deadlines: Any = UNAVAILABLE
    status: str = UNAVAILABLE
    # exploit-relevant fields (directive Part 2.1) — absent means "not established"
    live_testing_allowed: Any = UNAVAILABLE
    mainnet_poc_policy: Any = UNAVAILABLE
    user_funds_restriction: Any = UNAVAILABLE
    network_allowlist: list[int] = field(default_factory=list)
    known_issue_fingerprints: list[str] = field(default_factory=list)
    researcher_credit_rules: Any = UNAVAILABLE
    fetched_at: str = ""
    last_validated: str = ""
    revalidated_for_run: str = ""
    fetch_error: str = ""
    raw_ref: str = ""
    completeness: dict[str, bool] = field(default_factory=dict)

    def evaluate_completeness(self) -> dict[str, bool]:
        missing = []
        out: dict[str, bool] = {}
        for name in REQUIRED_FIELDS + EXPLOIT_FIELDS:
            value = getattr(self, name)
            ok = value not in (None, "", UNAVAILABLE, [], {}) or (name == "network_allowlist" and value == [])
            out[name] = ok
            if not ok:
                missing.append(name)
        self.completeness = out
        self.missing = missing
        return out

    @property
    def missing(self) -> list[str]:
        return list(getattr(self, "_missing", []))

    @missing.setter
    def missing(self, value: list[str]) -> None:
        self._missing = list(value)

    def asset_for(self, *, address: str = "", chain_id: int | None = None, url: str = "",
                  name: str = "", repository: str = "") -> ScopeAsset | None:
        for asset in self.scope:
            if asset.matches(address=address, chain_id=chain_id, url=url, name=name,
                             repository=repository):
                return asset
        return None

    def in_scope(self, *, address: str = "", chain_id: int | None = None, url: str = "",
                 name: str = "", repository: str = "") -> bool:
        return self.asset_for(address=address, chain_id=chain_id, url=url, name=name,
                              repository=repository) is not None

    def live_blocker(self, chain_id: int | None = None) -> str | None:
        """Return why a live transaction is not authorised, or None."""
        if self.classification == UNAVAILABLE:
            return "program classification unavailable — cannot establish authorisation"
        if self.status == UNAVAILABLE:
            return "program status unavailable — scope not confirmed"
        if not self.scope:
            return "program scope unavailable — no asset is authorised"
        if self.live_testing_allowed is False or self.live_testing_allowed == "prohibited":
            return "program prohibits live state-changing / value-moving actions"
        if self.live_testing_allowed is UNAVAILABLE:
            return "program does not state whether live testing is allowed"
        if self.mainnet_poc_policy in ("fork_only", "fork-only", "prohibited"):
            return f"program requires mainnet PoCs to be {self.mainnet_poc_policy}"
        if chain_id is not None and self.network_allowlist and chain_id not in self.network_allowlist:
            return f"chain {chain_id} is not in the program network allowlist"
        return None

    def snapshot_hash(self) -> str:
        blob = {
            "slug": self.slug, "scope": [a.as_dict() for a in self.scope],
            "live_testing_allowed": self.live_testing_allowed,
            "mainnet_poc_policy": self.mainnet_poc_policy,
            "network_allowlist": self.network_allowlist, "status": self.status,
            "exclusions": self.exclusions, "known_issues": self.known_issues,
            "testing_restrictions": self.testing_restrictions,
        }
        return _sha(blob)

    def as_dict(self) -> dict[str, Any]:
        data = {k: getattr(self, k) for k in self.__dataclass_fields__
                if k not in ("scope", "completeness", "_missing")}
        data["scope"] = [a.as_dict() for a in self.scope]
        data["completeness"] = self.completeness
        data["missing"] = self.missing
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProgramProfile":
        payload = {k: v for k, v in data.items() if k in cls.__dataclass_fields__ and k != "scope"}
        scope = [ScopeAsset.from_dict(a) if isinstance(a, dict) else a for a in data.get("scope", [])]
        profile = cls(scope=scope, **{k: v for k, v in payload.items() if k not in ("completeness", "_missing")})
        profile.evaluate_completeness()
        return profile


def unavailable_fields(profile: ProgramProfile) -> list[str]:
    profile.evaluate_completeness()
    return profile.missing


_ID_RX = re.compile(r'["\']?(?:id|uuid)["\']?\s*:\s*["\']([^"\']+)["\']')
_SLUG_RX = re.compile(r'["\']?slug["\']?\s*:\s*["\']([^"\']+)["\']')
_NAME_RX = re.compile(r'["\']?(?:name|title)["\']?\s*:\s*["\']([^"\']+)["\']')


def _candidate_objects(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in ("competitions", "data", "items", "results", "programs"):
            if isinstance(payload.get(key), list):
                return [x for x in payload[key] if isinstance(x, dict)]
        return [payload]
    return []


def _from_cantina(raw: dict[str, Any], slug: str) -> ProgramProfile:
    """Map a Cantina public record onto a profile. Unknown facts stay unavailable."""
    def pick(*keys: str) -> Any:
        for k in keys:
            v = raw.get(k)
            if v not in (None, "", [], {}):
                return v
        return UNAVAILABLE

    profile = ProgramProfile(
        slug=slug,
        program_id=str(pick("id", "uuid", "programId") if pick("id", "uuid", "programId") != UNAVAILABLE else ""),
        name=str(pick("name", "title")) if pick("name", "title") != UNAVAILABLE else slug,
        source="cantina-public-api",
        description=pick("description", "summary", "about") if pick("description", "summary", "about") != UNAVAILABLE else UNAVAILABLE,
        classification="competition" if raw.get("type") in ("competition", "contest", None) else str(raw.get("type")),
        status=pick("status", "state"),
        rewards=pick("rewards", "rewardPool", "totalRewards", "bounty"),
        severity_definitions=pick("severityDefinitions", "severities", "severity"),
        exclusions=pick("exclusions", "outOfScope", "out_of_scope"),
        known_issues=pick("knownIssues", "known_issues"),
        testing_restrictions=pick("testingRestrictions", "rules", "testing_restrictions"),
        submission_requirements=pick("submissionRequirements", "submission_requirements"),
        eligibility=pick("eligibility", "kyc", "kycRequirements"),
        deadlines=pick("deadlines", "endDate", "endsAt", "startDate", "startsAt"),
        live_testing_allowed=pick("liveTestingAllowed", "live_testing_allowed"),
        mainnet_poc_policy=pick("mainnetPocPolicy", "mainnet_poc_policy"),
        user_funds_restriction=pick("userFundsRestriction", "user_funds_restriction"),
        researcher_credit_rules=pick("researcherCreditRules", "disclosureRules", "researcher_credit_rules"),
        fetched_at=_now(),
        raw_ref="cantina-public-api",
    )
    assets_raw = pick("scope", "assets", "assetGroups", "targets")
    if isinstance(assets_raw, list):
        for entry in assets_raw:
            if isinstance(entry, str):
                profile.scope.append(ScopeAsset(name=entry, url=entry if entry.startswith("http") else ""))
            elif isinstance(entry, dict):
                address = str(entry.get("address") or entry.get("contractAddress") or "")
                chain = entry.get("chainId", entry.get("chain_id", entry.get("chain")))
                chain_ids = []
                if isinstance(chain, int):
                    chain_ids = [chain]
                elif isinstance(chain, list):
                    chain_ids = [c for c in chain if isinstance(c, int)]
                repos = entry.get("repository") or entry.get("repo") or ""
                profile.scope.append(ScopeAsset(
                    name=str(entry.get("name") or entry.get("title") or address or entry.get("url") or "asset"),
                    type=str(entry.get("type") or ("contract" if address else "url" if entry.get("url") else "other")),
                    address=address, chain_ids=chain_ids, url=str(entry.get("url") or ""),
                    repository=str(repos), commit=str(entry.get("commit") or ""),
                    deployed_version=str(entry.get("deployedVersion") or entry.get("version") or ""),
                    max_reward=entry.get("maxReward") if isinstance(entry.get("maxReward"), (int, float)) else None,
                    asset_group=str(entry.get("assetGroup") or entry.get("group") or ""),
                    out_of_scope=bool(entry.get("outOfScope") or entry.get("out_of_scope")),
                ))
    networks = pick("networkAllowlist", "network_allowlist", "networks")
    if isinstance(networks, list):
        profile.network_allowlist = [n for n in networks if isinstance(n, int)]
    fingerprints = pick("knownIssueFingerprints", "known_issue_fingerprints")
    if isinstance(fingerprints, list):
        profile.known_issue_fingerprints = [str(x) for x in fingerprints]
    repos_raw = pick("repositories", "repos")
    if isinstance(repos_raw, list):
        profile.repositories = [str(r) for r in repos_raw]
    profile.evaluate_completeness()
    return profile


class ProgramStore:
    """Persistent per-program profiles under ``<root>/programs/<slug>.json``."""

    def __init__(self, root: str | Path, *, timeout: float = 8.0):
        self.root = Path(root).expanduser()
        self.dir = self.root / "programs"
        self.timeout = timeout

    def _path(self, slug: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "-", slug.strip().lower()) or "unknown"
        return self.dir / f"{safe}.json"

    def list_programs(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted(p.stem for p in self.dir.glob("*.json"))

    def save(self, profile: ProgramProfile) -> ProgramProfile:
        self.dir.mkdir(parents=True, exist_ok=True)
        profile.evaluate_completeness()
        self._path(profile.slug).write_text(json.dumps(profile.as_dict(), indent=2, sort_keys=True),
                                             encoding="utf-8")
        return profile

    def load(self, slug: str) -> ProgramProfile | None:
        path = self._path(slug)
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        profile = ProgramProfile.from_dict(data)
        profile.slug = profile.slug or path.stem
        return profile

    def register(self, slug: str, *, name: str = "", description: str = "",
                 classification: str = "", scope: list[dict[str, Any]] | None = None,
                 repositories: list[str] | None = None, rewards: Any = UNAVAILABLE,
                 severity_definitions: Any = UNAVAILABLE, exclusions: Any = UNAVAILABLE,
                 known_issues: Any = UNAVAILABLE, testing_restrictions: Any = UNAVAILABLE,
                 submission_requirements: Any = UNAVAILABLE, eligibility: Any = UNAVAILABLE,
                 deadlines: Any = UNAVAILABLE, status: str = UNAVAILABLE,
                 live_testing_allowed: Any = UNAVAILABLE, mainnet_poc_policy: Any = UNAVAILABLE,
                 user_funds_restriction: Any = UNAVAILABLE, network_allowlist: list[int] | None = None,
                 known_issue_fingerprints: list[str] | None = None,
                 researcher_credit_rules: Any = UNAVAILABLE, source: str = "operator-supplied",
                 **extra: Any) -> ProgramProfile:
        """Create or replace a profile from operator-supplied official data.

        Anything not supplied stays ``unavailable`` — it is never inferred.
        """
        assets = [ScopeAsset.from_dict(a) if isinstance(a, dict) else a for a in (scope or [])]
        profile = ProgramProfile(
            slug=slug, name=name or slug,
            description=description or UNAVAILABLE,
            classification=classification or UNAVAILABLE,
            scope=assets, repositories=list(repositories or []),
            rewards=rewards if rewards not in (None, "") else UNAVAILABLE,
            severity_definitions=severity_definitions if severity_definitions not in (None, "") else UNAVAILABLE,
            exclusions=exclusions if exclusions not in (None, "") else UNAVAILABLE,
            known_issues=known_issues if known_issues not in (None, "") else UNAVAILABLE,
            testing_restrictions=testing_restrictions if testing_restrictions not in (None, "") else UNAVAILABLE,
            submission_requirements=submission_requirements if submission_requirements not in (None, "") else UNAVAILABLE,
            eligibility=eligibility if eligibility not in (None, "") else UNAVAILABLE,
            deadlines=deadlines if deadlines not in (None, "") else UNAVAILABLE,
            status=status or UNAVAILABLE,
            live_testing_allowed=live_testing_allowed,
            mainnet_poc_policy=mainnet_poc_policy,
            user_funds_restriction=user_funds_restriction,
            network_allowlist=list(network_allowlist or []),
            known_issue_fingerprints=list(known_issue_fingerprints or []),
            researcher_credit_rules=researcher_credit_rules,
            source=source, fetched_at=_now(), last_validated=_now(),
        )
        if extra:
            profile.source = source
        return self.save(profile)

    def fetch_cantina(self, slug: str, *, url: str | None = None,
                      snapshot: str | Path | None = None) -> ProgramProfile:
        """Fetch a public Cantina bounty/competition record and store it.

        Tries the live public feed endpoints (bounties then competitions) and
        falls back to ``url`` when given. Unreachable network leaves an honest
        partial profile with ``fetch_error`` set; nothing is invented.
        """
        from .cantina_feed import FeedError, fetch_program, profile_from_feed

        profile: ProgramProfile | None = None
        error = ""
        if snapshot is not None:
            try:
                profile, _raw = fetch_program(slug, snapshot=str(snapshot))
            except Exception as exc:  # snapshot unreadable or slug missing
                error = str(exc)
        if profile is None and not error:
            try:
                profile, _raw = fetch_program(slug, timeout=self.timeout)
            except FeedError as exc:
                error = str(exc)
        if profile is None and url:
            try:
                request = urllib.request.Request(url, headers={
                    "User-Agent": "Mozilla/5.0 (ZEUS-cantina/1.0)", "Accept": "application/json"})
                with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310 - caller-supplied http(s) url
                    payload = json.loads(response.read().decode("utf-8"))
                for obj in _candidate_objects(payload):
                    wanted = slug.lower()
                    text = json.dumps(obj).lower()
                    if (str(obj.get("slug") or "").lower() == wanted
                            or str(obj.get("id") or "").lower() == wanted
                            or wanted in text):
                        profile = profile_from_feed(obj, slug)
                        profile.source = "cantina-public-api"
                        break
                if profile is None:
                    error = f"program {slug!r} not found at {url}"
            except Exception as exc:  # network or parse failure: honest partial profile
                error = f"{type(exc).__name__}: {exc}"
        if profile is None:
            profile = self.load(slug)
            if profile is None:
                profile = ProgramProfile(slug=slug, name=slug, source="cantina-public-api")
            profile.fetch_error = error
            profile.fetched_at = _now()
            profile.evaluate_completeness()
            return self.save(profile)
        profile.fetch_error = ""
        profile.evaluate_completeness()
        return self.save(profile)

    def revalidate(self, slug: str) -> dict[str, Any]:
        """Re-read the program before an assessment or live transaction.

        Local profiles are compared against their stored snapshot; public
        profiles are refreshed from the API when reachable. Any change in scope
        or rules is reported as ``changed`` and invalidates prior validation.
        """
        profile = self.load(slug)
        if profile is None:
            return {"ok": False, "changed": True, "error": f"unknown program {slug!r}"}
        before = profile.snapshot_hash()
        previous_validated = profile.last_validated
        profile.last_validated = _now()
        profile.revalidated_for_run = profile.last_validated
        if (profile.source in ("cantina-public-api", "cantina-feed")
                or profile.raw_ref in ("cantina-public-api", "cantina-feed")
                or "cantina.xyz" in str(profile.raw_ref or "")):
            refreshed = self.fetch_cantina(slug)
            profile = refreshed
            profile.last_validated = _now()
            profile.revalidated_for_run = profile.last_validated
        after = profile.snapshot_hash()
        changed = before != after
        self.save(profile)
        return {"ok": True, "changed": changed, "program": slug,
                "previous_validated": previous_validated, "validated_at": profile.last_validated,
                "fetch_error": profile.fetch_error, "scope_assets": len(profile.scope),
                "missing": profile.missing}

    def check_asset(self, slug: str, *, address: str = "", chain_id: int | None = None,
                    url: str = "", name: str = "", repository: str = "") -> dict[str, Any]:
        """Is this asset in scope right now, according to the program's own scope?"""
        profile = self.load(slug)
        if profile is None:
            return {"ok": False, "in_scope": False, "reason": f"unknown program {slug!r}"}
        asset = profile.asset_for(address=address, chain_id=chain_id, url=url, name=name,
                                  repository=repository)
        if asset is None:
            return {"ok": True, "in_scope": False, "program": slug,
                    "reason": "asset is not in the program's in-scope assets",
                    "scope_assets": len(profile.scope)}
        return {"ok": True, "in_scope": True, "program": slug, "asset": asset.as_dict(),
                "reason": "asset matches an in-scope entry"}


def revalidate_scope(store: ProgramStore, slug: str, **asset) -> dict[str, Any]:
    """Revalidate the program, then check the asset against its fresh scope."""
    result = store.revalidate(slug)
    if not result.get("ok"):
        return {"ok": False, "in_scope": False, "reason": result.get("error", "revalidation failed")}
    check = store.check_asset(slug, **asset)
    check["revalidation"] = result
    if result.get("changed"):
        check["in_scope"] = False
        check["reason"] = "program scope or rules changed during revalidation; re-confirm before acting"
    return check
