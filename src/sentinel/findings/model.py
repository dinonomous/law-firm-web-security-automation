"""The normalized finding schema (the brief's fields) and the run report that carries it.

Pure data: scoring, lifecycle tracking and every output format build on these models.
"""

import json
from typing import Literal

from pydantic import BaseModel

from sentinel.config import Asset, Scoring
from sentinel.engine.registry import Coverage, Location
from sentinel.engine.verify import Confidence, Outcome, Recipe
from sentinel.findings.score import Priority, Severity
from sentinel.safety.evidence import Exchange

Lifecycle = Literal["new", "recurring", "fixed", "reopened"]


class Cvss(BaseModel):
    vector: str
    score: float


class Retest(BaseModel):
    outcome: Outcome
    at: str
    reason: str = ""


class Finding(BaseModel):
    # Field names follow the brief's schema (owasp_category, lifecycle_status).
    id: str
    check_id: str
    title: str
    owasp_category: str
    cwe: str
    wstg: str
    asset: str
    location: Location
    severity: Severity
    cvss: Cvss
    priority: Priority
    confidence: Confidence
    verification_status: Literal["reproduced", "not-reproduced"]
    signal: str
    evidence: list[Exchange]
    impact: str
    remediation: str
    replay: Recipe
    lifecycle_status: Lifecycle
    first_seen: str
    last_seen: str
    escalated: bool
    # Set when an open finding this run did not observe was replayed (or could not be).
    retest: Retest | None = None
    compliance: list[str] = []


def schema_json() -> str:
    """The committed schemas/finding.schema.json; a unit test keeps the two identical."""
    return json.dumps(Finding.model_json_schema(), indent=2, sort_keys=True)


class Run(BaseModel):
    id: str
    command: Literal["scan", "retest"] = "scan"
    started_at: str
    mode: str
    sentinel_version: str
    baseline: bool
    gate_tripped_by: list[str]


class Report(BaseModel):
    run: Run
    scoring: Scoring
    assets: list[Asset]
    findings: list[Finding]
    fixed: list[Finding]
    untested: list[Finding]
    coverage: list[Coverage]
    checks: dict[str, str]  # check id -> title, for the coverage section
    routes: dict[str, list[str]] = {}  # asset -> routes known after this run
    new_routes: dict[str, list[str]] = {}  # asset -> routes absent from the previous run
