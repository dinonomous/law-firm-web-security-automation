"""Check registry and runner. All of a check's metadata lives on its @check decorator."""

import importlib
import pkgutil
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel

from sentinel import checks
from sentinel.config import Asset
from sentinel.engine.discovery import Surface
from sentinel.engine.identities import Identity
from sentinel.engine.verify import Confidence, Recipe, attempt, confidence
from sentinel.findings import score
from sentinel.safety import evidence
from sentinel.safety.evidence import Exchange

Mode = Literal["safe", "active"]


class Location(BaseModel):
    method: str
    route: str
    parameter: str = ""


@dataclass(frozen=True)
class Candidate:
    location: Location
    recipe: Recipe
    signal: str
    evidence: tuple[Exchange, ...]
    # Overrides the check's default vector when one check covers issues of different weight.
    cvss_vector: str | None = None


@dataclass
class Context:
    asset: Asset
    client: httpx.Client
    identities: Mapping[str, Identity]
    surface: Surface
    active: bool
    # Directory holding scope.toml: checks load their own config files from here.
    config_dir: Path
    # Free-text remarks a check wants in its coverage row, e.g. "HSTS: N/A over http".
    notes: list[str] = field(default_factory=list)


CheckFunc = Callable[[Context], Iterable[Candidate]]


@dataclass(frozen=True)
class CheckSpec:
    id: str
    owasp: str
    cwe: str
    wstg: str
    cvss_vector: str
    mode: Mode
    max_confidence: Confidence
    title: str
    impact: str
    remediation: str
    profile: str | None
    requires: tuple[str, ...]
    func: CheckFunc


class Coverage(BaseModel):
    check_id: str
    asset: str
    status: Literal["ran", "skipped", "errored"]
    detail: str = ""


@dataclass(frozen=True)
class Observation:
    spec: CheckSpec
    candidate: Candidate
    confidence: Confidence
    reproduced: bool
    cvss_vector: str  # the candidate's override, else the check's default


CHECKS: dict[str, CheckSpec] = {}


class SkipCheck(Exception):
    """A check cannot assess the asset (e.g. no log access), as opposed to a bug.

    The runner records it as `skipped`, so prior findings keep their lifecycle status
    instead of being wrongly marked fixed.
    """


def check(
    *,
    id: str,
    owasp: str,
    cwe: str,
    wstg: str,
    cvss_vector: str,
    mode: Mode,
    max_confidence: Confidence,
    title: str,
    impact: str,
    remediation: str,
    profile: str | None = None,
    requires: tuple[str, ...] = (),
) -> Callable[[CheckFunc], CheckFunc]:
    score.cvss(cvss_vector)  # a malformed vector fails at import, not mid-scan

    def register(func: CheckFunc) -> CheckFunc:
        if id in CHECKS:
            raise ValueError(f"duplicate check id {id}")
        CHECKS[id] = CheckSpec(
            id=id,
            owasp=owasp,
            cwe=cwe,
            wstg=wstg,
            cvss_vector=cvss_vector,
            mode=mode,
            max_confidence=max_confidence,
            title=title,
            impact=impact,
            remediation=remediation,
            profile=profile,
            requires=requires,
            func=func,
        )
        return func

    return register


def load_checks() -> dict[str, CheckSpec]:
    for module in pkgutil.iter_modules(checks.__path__):
        importlib.import_module(f"{checks.__name__}.{module.name}")
    return CHECKS


def skip_reason(
    spec: CheckSpec,
    asset: Asset,
    active: bool,
    selected: Collection[str] | None,
    unavailable: Mapping[str, str],
) -> str | None:
    if selected is not None and spec.id not in selected:
        return "not selected (--checks)"
    if spec.profile and spec.profile != asset.profile:
        return f"applies to profile {spec.profile!r} only"
    if spec.mode == "active" and not active:
        return "active check: needs --mode active and allow_active on the asset"
    for role in spec.requires:
        if role in unavailable:
            return f"needs {role}: {unavailable[role]}"
    return None


def skip_all(asset: str, reason: str) -> list[Coverage]:
    return [
        Coverage(check_id=i, asset=asset, status="skipped", detail=reason) for i in sorted(CHECKS)
    ]


def run(
    ctx: Context, unavailable: Mapping[str, str], selected: Collection[str] | None
) -> tuple[list[Observation], list[Coverage]]:
    observations: list[Observation] = []
    coverage: list[Coverage] = []
    for spec in sorted(CHECKS.values(), key=lambda s: s.id):
        row = {"check_id": spec.id, "asset": ctx.asset.name}
        reason = skip_reason(spec, ctx.asset, ctx.active, selected, unavailable)
        if reason:
            coverage.append(Coverage(**row, status="skipped", detail=reason))
            continue
        check_ctx = replace(ctx, notes=[])
        try:
            found = [_verify(check_ctx, spec, c) for c in spec.func(check_ctx)]
        except SkipCheck as e:  # the check opted out: can't assess, so leave lifecycle untouched
            coverage.append(Coverage(**row, status="skipped", detail=evidence.redact(str(e))))
            continue
        except Exception as e:  # the one broad boundary: a failing check never ends the scan
            detail = evidence.redact(f"{type(e).__name__}: {e}")
            coverage.append(Coverage(**row, status="errored", detail=detail))
            continue
        observations += found
        coverage.append(Coverage(**row, status="ran", detail="; ".join(check_ctx.notes)))
    return observations, coverage


def _verify(ctx: Context, spec: CheckSpec, candidate: Candidate) -> Observation:
    vector = candidate.cvss_vector or spec.cvss_vector
    score.cvss(vector)  # a malformed override errors this check, not the whole scan
    # Independent reproduction: the recipe is replayed from scratch with fresh placeholders.
    signal, _ = attempt(ctx.client, ctx.identities, candidate.recipe)
    reproduced = signal is not None
    level = confidence(reproduced, spec.max_confidence)
    return Observation(spec, candidate, level, reproduced, vector)
