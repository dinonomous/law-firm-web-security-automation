from pathlib import Path
from typing import Any

import pytest

from sentinel.evidence import Exchange
from sentinel.registry import Coverage, Location
from sentinel.report import Cvss, Finding
from sentinel.score import Priority
from sentinel.state import diff, fingerprint, gate, load, save
from sentinel.verify import Recipe, Request

T0, T1 = "2026-11-01T00:00:00+00:00", "2026-11-02T00:00:00+00:00"
LOC = Location(method="GET", route="/", parameter="content-security-policy")
FP = fingerprint("A02-HEADERS", "client-portal", LOC)


def _finding(**overrides: Any) -> Finding:
    fields: dict[str, Any] = {
        "id": FP,
        "check_id": "A02-HEADERS",
        "title": "t",
        "owasp_category": "A02",
        "cwe": "CWE-693",
        "wstg": "WSTG-CONF-14",
        "asset": "client-portal",
        "location": LOC,
        "severity": "Medium",
        "cvss": Cvss(vector="CVSS:4.0/x", score=5.3),
        "priority": Priority(score=5.3, band="P3", factors={}),
        "confidence": "certain",
        "verification_status": "reproduced",
        "signal": "header absent",
        "evidence": [],
        "impact": "i",
        "remediation": "r",
        "replay": Recipe(requests=[Request(path="/")], oracle="header-weak"),
        "lifecycle_status": "new",
        "first_seen": T0,
        "last_seen": T0,
        "escalated": False,
    }
    return Finding(**fields | overrides)


def _coverage(status: str) -> list[Coverage]:
    return [Coverage(check_id="A02-HEADERS", asset="client-portal", status=status)]  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("prior_status", "seen", "coverage", "expected", "bucket"),
    [
        (None, True, "ran", "new", "observed"),
        ("new", True, "ran", "recurring", "observed"),
        ("recurring", True, "ran", "recurring", "observed"),
        ("reopened", True, "ran", "recurring", "observed"),
        ("fixed", True, "ran", "reopened", "observed"),
        ("new", False, "ran", "fixed", "fixed"),
        ("recurring", False, "ran", "fixed", "fixed"),
        ("reopened", False, "ran", "fixed", "fixed"),
        # Coverage rule: a check that did not run cleanly never fixes anything.
        ("recurring", False, "skipped", "recurring", "untested"),
        ("recurring", False, "errored", "recurring", "untested"),
        ("new", False, "skipped", "new", "untested"),
        ("fixed", False, "ran", "fixed", None),
        ("fixed", False, "skipped", "fixed", None),
    ],
)
def test_lifecycle_transitions(
    prior_status: str | None, seen: bool, coverage: str, expected: str, bucket: str | None
) -> None:
    prior = None if prior_status is None else {FP: _finding(lifecycle_status=prior_status)}
    current = [_finding()] if seen else []
    result = diff(prior, current, _coverage(coverage), T1)
    assert result.tracked[FP].lifecycle_status == expected
    buckets = {"observed": result.observed, "fixed": result.fixed, "untested": result.untested}
    for name, findings in buckets.items():
        assert [f.id for f in findings] == ([FP] if name == bucket else [])
    if seen:
        assert result.tracked[FP].last_seen == T1
        assert result.tracked[FP].first_seen == (T1 if prior is None else T0)
    else:
        assert result.tracked[FP].last_seen == T0


def test_other_asset_coverage_does_not_fix() -> None:
    prior = {FP: _finding(lifecycle_status="recurring")}
    coverage = [Coverage(check_id="A02-HEADERS", asset="marketing-site", status="ran")]
    assert diff(prior, [], coverage, T1).tracked[FP].lifecycle_status == "recurring"


@pytest.mark.parametrize(
    ("old", "new", "escalated"),
    [
        ({}, {}, False),
        ({"priority": Priority(score=5.3, band="P3", factors={})},
         {"priority": Priority(score=6.9, band="P2", factors={})}, True),
        ({"priority": Priority(score=6.9, band="P2", factors={})},
         {"priority": Priority(score=5.3, band="P3", factors={})}, False),
        ({"confidence": "tentative"}, {"confidence": "firm"}, True),
        ({"confidence": "firm"}, {"confidence": "certain"}, False),
    ],
)  # fmt: skip
def test_escalation(old: dict[str, Any], new: dict[str, Any], escalated: bool) -> None:
    prior = {FP: _finding(lifecycle_status="recurring", **old)}
    assert diff(prior, [_finding(**new)], _coverage("ran"), T1).observed[0].escalated is escalated


def test_baseline_never_trips_gate() -> None:
    high = _finding(severity="High", confidence="firm")
    assert gate(diff(None, [high], _coverage("ran"), T1), baseline=True) == []
    assert gate(diff({}, [high], _coverage("ran"), T1), baseline=False) != []


@pytest.mark.parametrize(
    ("prior_status", "overrides", "trips"),
    [
        (None, {"severity": "High", "confidence": "firm"}, True),
        (None, {"severity": "Critical", "confidence": "certain"}, True),
        (None, {"severity": "High", "confidence": "tentative"}, False),
        (None, {"severity": "Medium", "confidence": "certain"}, False),
        ("fixed", {"severity": "High", "confidence": "certain"}, True),
        ("recurring", {"severity": "High", "confidence": "certain"}, False),
        ("recurring", {"severity": "High", "confidence": "firm",
                       "priority": Priority(score=8.5, band="P1", factors={})}, True),
    ],
)  # fmt: skip
def test_gate(prior_status: str | None, overrides: dict[str, Any], trips: bool) -> None:
    prior = {} if prior_status is None else {FP: _finding(lifecycle_status=prior_status)}
    result = diff(prior, [_finding(**overrides)], _coverage("ran"), T1)
    assert bool(gate(result, baseline=False)) is trips


def test_fingerprint_ignores_concrete_values() -> None:
    a = fingerprint("A01-IDOR", "client-portal", Location(method="GET", route="/rest/basket/{id}"))
    b = fingerprint("A01-IDOR", "client-portal", Location(method="GET", route="/rest/basket/{id}"))
    c = fingerprint("A01-IDOR", "marketing-site", Location(method="GET", route="/rest/basket/{id}"))
    assert a == b != c
    assert len(a) == 64


def test_state_round_trip_drops_evidence(tmp_path: Path) -> None:
    exchange = Exchange(
        method="GET", url="http://x/", status=200, request_headers=[], request_body="",
        response_headers=[], response_body="BODY-MARKER", response_bytes=11,
        response_sha256="0" * 64, truncated=False,
    )  # fmt: skip
    path = tmp_path / "nested" / "state.json"
    assert load(path) is None
    save(path, {FP: _finding(evidence=[exchange])})
    assert "BODY-MARKER" not in path.read_text()
    loaded = load(path)
    assert loaded is not None
    assert loaded[FP].evidence == []
    assert loaded[FP].replay.oracle == "header-weak"
