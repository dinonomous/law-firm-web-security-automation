"""The normalized finding schema and the run report. report.json is canonical."""

import json
from typing import Literal

from pydantic import BaseModel

from sentinel.evidence import Exchange
from sentinel.registry import Location
from sentinel.score import Priority, Severity
from sentinel.verify import Confidence, Recipe

Lifecycle = Literal["new", "recurring", "fixed", "reopened"]


class Cvss(BaseModel):
    vector: str
    score: float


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


def schema_json() -> str:
    """The committed schemas/finding.schema.json; a unit test keeps the two identical."""
    return json.dumps(Finding.model_json_schema(), indent=2, sort_keys=True)
