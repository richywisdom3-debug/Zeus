"""Cantina public feed: live bounties and competitions.

The old ``/api/v0/public/competitions`` path returns 403/404 from the current
Cantina API. The endpoints that still work without auth are:

* ``https://cantina.xyz/api/v0/bounties``      -> public bug bounty programs
* ``https://cantina.xyz/api/v0/competitions``  -> audit competitions

Each record carries the real scope material: ``assetGroups`` with ``assets``
(repository URLs, descriptions, references), per-severity ``rewards``,
``outOfScope`` groups, rules text in ``instructions`` / ``description`` and
timelines. This module normalises those records into :class:`ProgramProfile`
objects (source ``cantina-feed``) so the rest of ZEUS (program store,
revalidation, scope checks) can use them without inventing fields.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .intel import ProgramProfile, ScopeAsset, _now

__all__ = ["CANTINA_FEED_ENDPOINTS", "FeedError", "list_programs",
           "fetch_program", "profile_from_feed", "scope_from_assets",
           "group_scopes", "cache_dir"]

CANTINA_FEED_ENDPOINTS = {
    "bounty": "https://cantina.xyz/api/v0/bounties",
    "competition": "https://cantina.xyz/api/v0/competitions",
}
LIVE_STATUSES = {"live", "active", "open", "running"}

_URL_RX = re.compile(r"https?://[^\s\"'<>)]+")


class FeedError(RuntimeError):
    """Raised when the Cantina feed cannot be fetched or parsed."""


def cache_dir() -> Path:
    """Where successful feed downloads are cached for offline use."""
    explicit = os.environ.get("ZEUS_CANTINA_CACHE", "").strip()
    root = Path(explicit) if explicit else Path.home() / ".zeus" / "cantina_feed"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _cache_path(kind: str) -> Path:
    return cache_dir() / f"{kind}.json"


def _read_cache(kind: str) -> tuple[Any, bool]:
    path = _cache_path(kind)
    if not path.is_file():
        return None, False
    try:
        return json.loads(path.read_text(encoding="utf-8")), True
    except (OSError, ValueError):
        return None, False


def _write_cache(kind: str, payload: Any) -> None:
    try:
        path = _cache_path(kind)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        # cache is best-effort only; a failed write must never break a live fetch
        return


@dataclass
class FeedProgram:
    id: str
    name: str
    kind: str
    status: str
    url: str
    reward_pot: str = ""
    currency: str = ""
    company: str = ""
    github: str = ""
    start: str = ""
    end: str = ""
    asset_count: int = 0
    groups: list[str] = field(default_factory=list)
    cached: bool = False
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def live(self) -> bool:
        return self.status.lower() in LIVE_STATUSES

    def as_dict(self) -> dict[str, Any]:
        data = {k: v for k, v in self.__dict__.items() if k != "raw"}
        data["live"] = self.live
        return data


def _request_json(url: str, timeout: float = 20.0) -> Any:
    request = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (ZEUS-cantina-feed/1.0)",
                      "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed https endpoint
            return json.loads(response.read().decode("utf-8"))
    except Exception as exc:  # network blocked/offline: caller reports it, never invents data
        raise FeedError(f"cantina feed {url}: {type(exc).__name__}: {exc}") from exc


def _items(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in ("data", "items", "results", "bounties", "competitions"):
            if isinstance(payload.get(key), list):
                return [x for x in payload[key] if isinstance(x, dict)]
    return []


def _feed_record(raw: dict[str, Any], kind: str, *, cached: bool = False) -> FeedProgram:
    company = raw.get("company") or {}
    timeframe = raw.get("timeframe") or {}
    groups = raw.get("assetGroups") or []
    group_names = [str(g.get("name") or "") for g in groups if isinstance(g, dict)]
    count = 0
    for group in groups:
        if isinstance(group, dict):
            count += len(group.get("assets") or [])
    return FeedProgram(
        id=str(raw.get("id") or ""), name=str(raw.get("name") or ""),
        kind=str(raw.get("kind") or kind), status=str(raw.get("status") or ""),
        url=str(raw.get("url") or ""),
        reward_pot=str(raw.get("totalRewardPot") or ""),
        currency=str(raw.get("currencyCode") or ""),
        company=str(company.get("name") or company.get("handle") or ""),
        github=str(company.get("github") or ""),
        start=str(timeframe.get("start") or ""), end=str(timeframe.get("end") or ""),
        asset_count=count, groups=group_names, cached=cached, raw=raw)


def _payload_for(item_kind: str, *, timeout: float, allow_cache: bool) -> tuple[Any, bool]:
    """Fetch a feed payload; on network failure fall back to the last good cache."""
    try:
        payload = _request_json(CANTINA_FEED_ENDPOINTS[item_kind], timeout=timeout)
        _write_cache(item_kind, payload)
        return payload, False
    except FeedError:
        if allow_cache:
            cached, ok = _read_cache(item_kind)
            if ok:
                return cached, True
        raise


def list_programs(kind: str = "all", *, live_only: bool = True, query: str = "",
                  timeout: float = 20.0, allow_cache: bool = True) -> list[FeedProgram]:
    """List Cantina bounties/competitions from the public JSON feed.

    When the network is unavailable the last successfully downloaded feed is
    used and every row is marked ``cached=True`` (stale data is disclosed, never
    presented as live).
    """
    kinds = ["bounty", "competition"] if kind == "all" else [kind]
    out: list[FeedProgram] = []
    errors: list[str] = []
    for item_kind in kinds:
        if item_kind not in CANTINA_FEED_ENDPOINTS:
            raise FeedError(f"unknown kind {item_kind!r}; use bounty, competition or all")
        try:
            payload, cached = _payload_for(item_kind, timeout=timeout,
                                           allow_cache=allow_cache)
        except FeedError as exc:
            errors.append(str(exc))
            continue
        for raw in _items(payload):
            program = _feed_record(raw, item_kind, cached=cached)
            if live_only and not program.live:
                continue
            if query:
                hay = f"{program.name} {program.company} {program.url} {program.github}".lower()
                if query.lower() not in hay:
                    continue
            out.append(program)
    if not out and errors:
        raise FeedError("; ".join(errors))
    out.sort(key=lambda p: (not p.live, -_number(p.reward_pot), p.name.lower()))
    return out


def _number(text: str) -> float:
    try:
        return float(re.sub(r"[^0-9.]", "", str(text or "")) or 0)
    except ValueError:
        return 0.0


def scope_from_assets(raw: dict[str, Any]) -> list[ScopeAsset]:
    """Extract in-scope assets from a bounty/competition record.

    Handles both shapes: top-level ``assets`` lists and ``assetGroups`` with
    nested ``assets`` (description/reference carry repository URLs).
    """
    scope: list[ScopeAsset] = []
    seen: set[str] = set()

    def add(name: str, entry: dict[str, Any] | None, *, out_of_scope: bool,
            group: str = "") -> None:
        entry = entry or {}
        text = " ".join(str(entry.get(k) or "") for k in ("description", "reference", "url"))
        urls = _URL_RX.findall(text)
        repo = next((u for u in urls if "github.com" in u), "")
        url = next((u for u in urls if "github.com" not in u), "") or repo
        address = str(entry.get("address") or entry.get("contractAddress") or "")
        key = f"{name}|{repo}|{url}|{address}|{out_of_scope}"
        if key in seen:
            return
        seen.add(key)
        asset = ScopeAsset(
            name=name, type="repository" if repo else ("url" if url else "other"),
            address=address, url=url, repository=repo,
            asset_group=group, out_of_scope=out_of_scope)
        scope.append(asset)

    groups = raw.get("assetGroups") or []
    if isinstance(groups, list) and groups:
        for group in groups:
            if not isinstance(group, dict):
                continue
            gname = str(group.get("name") or "")
            group_oos = bool(group.get("outOfScope"))
            for entry in group.get("assets") or []:
                if isinstance(entry, dict):
                    add(str(entry.get("name") or entry.get("reference") or "asset"),
                        entry, out_of_scope=group_oos, group=gname)
            for sub in group.get("subGroups") or []:
                if not isinstance(sub, dict):
                    continue
                sub_oos = group_oos or bool(sub.get("outOfScope"))
                for entry in sub.get("assets") or []:
                    if isinstance(entry, dict):
                        add(str(entry.get("name") or entry.get("reference") or "asset"),
                            entry, out_of_scope=sub_oos, group=gname)
    for entry in raw.get("assets") or []:
        if isinstance(entry, str):
            add(entry, {"reference": entry}, out_of_scope=False)
        elif isinstance(entry, dict):
            add(str(entry.get("name") or entry.get("reference") or "asset"), entry,
                out_of_scope=bool(entry.get("outOfScope")))
    for entry in raw.get("scope") or []:
        if isinstance(entry, str):
            add(entry, {"reference": entry}, out_of_scope=False)
        elif isinstance(entry, dict):
            add(str(entry.get("name") or entry.get("reference") or "asset"), entry,
                out_of_scope=bool(entry.get("outOfScope")))
    return scope


def group_scopes(raw: dict[str, Any]) -> list[dict[str, Any]]:
    """Per-group view with reward table (for human triage in the CLI)."""
    out: list[dict[str, Any]] = []
    for group in raw.get("assetGroups") or []:
        if not isinstance(group, dict):
            continue
        rewards = {r.get("severity"): r.get("maxReward")
                   for r in (group.get("rewards") or []) if isinstance(r, dict)}
        assets = []
        for entry in group.get("assets") or []:
            if isinstance(entry, dict):
                assets.append({
                    "name": str(entry.get("name") or ""),
                    "description": str(entry.get("description") or ""),
                    "reference": str(entry.get("reference") or ""),
                })
        out.append({"name": str(group.get("name") or ""),
                    "outOfScope": bool(group.get("outOfScope")),
                    "rewards": rewards, "assets": assets})
    return out


def profile_from_feed(raw: dict[str, Any], slug: str = "") -> ProgramProfile:
    """Normalise one cache/feed record into a ProgramProfile (no invented fields)."""
    record = _feed_record(raw, str(raw.get("kind") or "bounty"))
    ident = slug or record.name.lower().replace(" ", "-")
    rewards = {"total": record.reward_pot, "currency": record.currency}
    group_rewards = []
    for group in raw.get("assetGroups") or []:
        if isinstance(group, dict) and group.get("rewards"):
            group_rewards.append({"group": group.get("name"), "rewards": group.get("rewards")})
    if group_rewards:
        rewards["groups"] = group_rewards
    kind = record.kind or "bounty"
    classification = "bounty" if "bounty" in kind else "competition"
    timeframe = raw.get("timeframe") or {}
    profile = ProgramProfile(
        slug=ident, program_id=record.id, name=record.name or ident,
        source="cantina-feed",
        description=str(raw.get("instructions") or raw.get("description") or "unavailable"),
        classification=classification,
        scope=scope_from_assets(raw),
        rewards=rewards,
        exclusions=("Out-of-scope assets are listed with out_of_scope=true in scope"
                    if any("out of scope" in g.lower() for g in record.groups) else "unavailable"),
        known_issues="unavailable",
        testing_restrictions=str(raw.get("instructions") or "unavailable"),
        submission_requirements=("Cantina platform submission; KYC required"
                                 if raw.get("kycRequired") else "Cantina platform submission"),
        eligibility=("KYC required" if raw.get("kycRequired") else "public"),
        deadlines={"start": timeframe.get("start"), "end": timeframe.get("end")},
        status=record.status or "unavailable",
        fetched_at=_now(), last_validated=_now(),
        raw_ref=CANTINA_FEED_ENDPOINTS.get("bounty" if classification == "bounty" else "competition", ""),
        network_allowlist=[], known_issue_fingerprints=[],
    )
    profile.evaluate_completeness()
    return profile


def fetch_program(slug_or_name: str, *, kind: str = "all", snapshot: str | None = None,
                  timeout: float = 20.0,
                  allow_cache: bool = True) -> tuple[ProgramProfile, dict[str, Any]]:
    """Fetch the matching live or completed Cantina program and return (profile, raw)."""
    if snapshot:
        with open(snapshot, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        for raw in _items(payload):
            record = _feed_record(raw, "bounty")
            if slug_or_name.lower() in (record.name.lower(), record.id.lower()):
                return profile_from_feed(raw, slug_or_name), raw
        raise FeedError(f"program {slug_or_name!r} not found in snapshot")

    wanted = slug_or_name.strip().lower()
    for item_kind in (["bounty", "competition"] if kind == "all" else [kind]):
        payload, _cached = _payload_for(item_kind, timeout=timeout,
                                        allow_cache=allow_cache)
        for raw in _items(payload):
            record = _feed_record(raw, item_kind)
            if wanted in (record.name.lower(), record.id.lower()):
                return profile_from_feed(raw, record.name), raw
    raise FeedError(f"program {slug_or_name!r} not found in the Cantina feed")
