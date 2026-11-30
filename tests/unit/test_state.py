import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sentinel.engine.registry import Location
from sentinel.engine.verify import Outcome
from sentinel.findings.model import Finding, Lifecycle, Retest
from sentinel.findings.score import Priority
from sentinel.findings.state import State, StateError, diff, fingerprint, gate, load, save
from sentinel.safety.evidence import Exchange

T0, T1 = "2026-11-01T00:00:00+00:00", "2026-11-02T00:00:00+00:00"
LOC = Location(method="GET", route="/", parameter="content-security-policy")
FP = fingerprint("A02-HEADERS", "client-portal", LOC)
FindingFactory = Callable[..., Finding]


def _retest(outcome: Outcome | None) -> dict[str, Retest]:
    return {} if outcome is None else {FP: Retest(outcome=outcome, at=T1, reason="why")}


@pytest.mark.parametrize(
    ("prior_status", "seen", "replay", "expected", "bucket"),
    [
        (None, True, None, "new", "observed"),
        ("new", True, None, "recurring", "observed"),
        ("recurring", True, None, "recurring", "observed"),
        ("reopened", True, None, "recurring", "observed"),
        ("fixed", True, None, "reopened", "observed"),
        # Unseen and the replay stays silent: the only way to become fixed.
        ("new", False, "fixed", "fixed", "fixed"),
        ("recurring", False, "fixed", "fixed", "fixed"),
        ("reopened", False, "fixed", "fixed", "fixed"),
        # Unseen but the replay fires: the scan missed it, it stays open.
        ("new", False, "still-vulnerable", "recurring", "observed"),
        ("reopened", False, "still-vulnerable", "recurring", "observed"),
        # Replay could not run, or was never attempted: status untouched.
        ("recurring", False, "not-retested", "recurring", "untested"),
        ("new", False, "not-retested", "new", "untested"),
        ("recurring", False, None, "recurring", "untested"),
        # Already fixed findings are not replayed and stay fixed.
        ("fixed", False, None, "fixed", None),
        ("fixed", False, "still-vulnerable", "fixed", None),
    ],
)
def test_lifecycle_transitions(
    prior_status: Lifecycle | None,
    seen: bool,
    replay: Outcome | None,
    expected: Lifecycle,
    bucket: str | None,
    make_finding: FindingFactory,
) -> None:
    prior = None if prior_status is None else {FP: make_finding(lifecycle_status=prior_status)}
    current = [make_finding()] if seen else []
    result = diff(prior, current, _retest(replay), T1)
    assert result.tracked[FP].lifecycle_status == expected
    buckets = {"observed": result.observed, "fixed": result.fixed, "untested": result.untested}
    for name, findings in buckets.items():
        assert [f.id for f in findings] == ([FP] if name == bucket else [])
    replayed = not seen and replay is not None and bucket is not None
    assert result.tracked[FP].retest == (_retest(replay)[FP] if replayed else None)
    if seen or (replay == "still-vulnerable" and bucket):
        assert result.tracked[FP].last_seen == T1
        assert result.tracked[FP].first_seen == (T1 if prior is None else T0)
    else:
        assert result.tracked[FP].last_seen == T0


@pytest.mark.parametrize(
    ("old", "new", "escalated"),
    [
        ({}, {}, False),
        (
            {"priority": Priority(score=5.3, band="P3", factors={})},
            {"priority": Priority(score=6.9, band="P2", factors={})},
            True,
        ),
        (
            {"priority": Priority(score=6.9, band="P2", factors={})},
            {"priority": Priority(score=5.3, band="P3", factors={})},
            False,
        ),
        ({"confidence": "tentative"}, {"confidence": "firm"}, True),
        ({"confidence": "firm"}, {"confidence": "certain"}, False),
    ],
)
def test_escalation(
    old: dict[str, Any], new: dict[str, Any], escalated: bool, make_finding: FindingFactory
) -> None:
    prior = {FP: make_finding(lifecycle_status="recurring", **old)}
    assert diff(prior, [make_finding(**new)], {}, T1).observed[0].escalated is escalated


def test_baseline_never_trips_gate(make_finding: FindingFactory) -> None:
    high = make_finding(severity="High", confidence="firm")
    assert gate(diff(None, [high], {}, T1), baseline=True) == []
    assert gate(diff({}, [high], {}, T1), baseline=False) != []


@pytest.mark.parametrize(
    ("prior_status", "overrides", "trips"),
    [
        (None, {"severity": "High", "confidence": "firm"}, True),
        (None, {"severity": "Critical", "confidence": "certain"}, True),
        (None, {"severity": "High", "confidence": "tentative"}, False),
        (None, {"severity": "Medium", "confidence": "certain"}, False),
        ("fixed", {"severity": "High", "confidence": "certain"}, True),
        ("recurring", {"severity": "High", "confidence": "certain"}, False),
        (
            "recurring",
            {
                "severity": "High",
                "confidence": "firm",
                "priority": Priority(score=8.5, band="P1", factors={}),
            },
            True,
        ),
    ],
)
def test_gate(
    prior_status: str | None, overrides: dict[str, Any], trips: bool, make_finding: FindingFactory
) -> None:
    prior = {} if prior_status is None else {FP: make_finding(lifecycle_status=prior_status)}
    result = diff(prior, [make_finding(**overrides)], {}, T1)
    assert bool(gate(result, baseline=False)) is trips


def test_fingerprint_ignores_concrete_values() -> None:
    a = fingerprint("A01-IDOR", "client-portal", Location(method="GET", route="/rest/basket/{id}"))
    b = fingerprint("A01-IDOR", "client-portal", Location(method="GET", route="/rest/basket/{id}"))
    c = fingerprint("A01-IDOR", "marketing-site", Location(method="GET", route="/rest/basket/{id}"))
    assert a == b != c
    assert len(a) == 64


def test_state_round_trip_drops_evidence(tmp_path: Path, make_finding: FindingFactory) -> None:
    exchange = Exchange(
        method="GET",
        url="http://x/",
        status=200,
        request_headers=[],
        request_body="",
        response_headers=[],
        response_body="BODY-MARKER",
        response_bytes=11,
        response_sha256="0" * 64,
        truncated=False,
    )
    path = tmp_path / "nested" / "state.json"
    assert load(path) is None
    save(path, State(findings={FP: make_finding(evidence=[exchange])}, routes={"a": ["/z", "/b"]}))
    assert "BODY-MARKER" not in path.read_text()
    loaded = load(path)
    assert loaded is not None
    assert loaded.findings[FP].evidence == []
    assert loaded.findings[FP].replay.oracle == "header-weak"
    assert loaded.routes == {"a": ["/b", "/z"]}


def test_old_flat_state_is_refused(tmp_path: Path, make_finding: FindingFactory) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps({FP: make_finding().model_dump()}))
    with pytest.raises(StateError):
        load(path)
