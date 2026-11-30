from collections.abc import Callable, Iterator, Sequence
from typing import TypedDict

import httpx
import pytest

from sentinel.engine import registry
from sentinel.engine.registry import Candidate, Context, Location, check, load_checks, run
from sentinel.engine.verify import ORACLES, Confidence, Recipe, Request

VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"


class Meta(TypedDict):
    owasp: str
    cwe: str
    wstg: str
    cvss_vector: str
    max_confidence: Confidence
    title: str
    impact: str
    remediation: str


META: Meta = {
    "owasp": "A00",
    "cwe": "CWE-0",
    "wstg": "WSTG-X",
    "cvss_vector": VECTOR,
    "max_confidence": "certain",
    "title": "t",
    "impact": "i",
    "remediation": "r",
}


@pytest.fixture
def ctx(make_context: Callable[..., Context], monkeypatch: pytest.MonkeyPatch) -> Context:
    monkeypatch.setattr(registry, "CHECKS", {})
    calls = iter([True, False])  # replay of /a reproduces, replay of /b does not

    def flaky(responses: Sequence[httpx.Response], args: object) -> str | None:
        return "fired" if next(calls) else None

    monkeypatch.setitem(ORACLES, "test-flaky", flaky)
    return make_context(lambda r: httpx.Response(200), profile="juice-shop")


def _candidate(route: str, vector: str | None = None) -> Candidate:
    recipe = Recipe(requests=[Request(path=route)], oracle="test-flaky")
    return Candidate(Location(method="GET", route=route), recipe, "fired", (), vector)


def test_runner_applicability_coverage_and_confidence(ctx: Context) -> None:
    @check(id="T-SAFE", mode="safe", **META)
    def safe(c: Context) -> Iterator[Candidate]:
        c.notes.append("a note")
        yield _candidate("/a")
        yield _candidate("/b")

    @check(id="T-ACTIVE", mode="active", **META)
    def active(c: Context) -> Iterator[Candidate]:
        yield _candidate("/never")

    @check(id="T-PROFILE", mode="safe", profile="other-app", **META)
    def profiled(c: Context) -> Iterator[Candidate]:
        yield _candidate("/never")

    @check(id="T-ADMIN", mode="safe", requires=("admin",), **META)
    def admin_only(c: Context) -> Iterator[Candidate]:
        yield _candidate("/never")

    @check(id="T-BOOM", mode="safe", **META)
    def boom(c: Context) -> Iterator[Candidate]:
        raise RuntimeError("token=eyJabc.eyJdef.ghi leaked in an error")
        yield

    @check(id="T-UNSELECTED", mode="safe", **META)
    def unselected(c: Context) -> Iterator[Candidate]:
        yield _candidate("/never")

    selected = {"T-SAFE", "T-ACTIVE", "T-PROFILE", "T-ADMIN", "T-BOOM"}
    observations, coverage = run(ctx, {"admin": "no credentials"}, selected)

    rows = {c.check_id: (c.status, c.detail) for c in coverage}
    assert rows["T-SAFE"] == ("ran", "a note")
    assert rows["T-ACTIVE"][0] == "skipped"
    assert rows["T-PROFILE"] == ("skipped", "applies to profile 'other-app' only")
    assert rows["T-ADMIN"] == ("skipped", "needs admin: no credentials")
    assert rows["T-UNSELECTED"] == ("skipped", "not selected (--checks)")
    status, detail = rows["T-BOOM"]
    assert status == "errored"
    assert "eyJ" not in detail
    assert [c.check_id for c in coverage] == sorted(rows)

    # /a reproduced on replay (Certain); /b was observed once only (Firm).
    assert [(o.candidate.location.route, o.confidence) for o in observations] == [
        ("/a", "certain"),
        ("/b", "firm"),
    ]


def test_bad_vector_rejected_at_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(registry, "CHECKS", {})
    with pytest.raises(Exception, match="CVSS"):
        check(id="T-BAD", mode="safe", **META | {"cvss_vector": "CVSS:4.0/AV:Q"})


def test_check_modules_auto_discovered() -> None:
    assert {"A02-HEADERS", "A10-ERROR-HANDLING"} <= set(load_checks())


LOW = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N"


def test_candidate_vector_overrides_check_default(ctx: Context) -> None:
    @check(id="T-VECTORS", mode="safe", **META)
    def vectors(c: Context) -> Iterator[Candidate]:
        yield _candidate("/a", LOW)
        yield _candidate("/b")

    observations, _ = run(ctx, {}, None)
    assert [o.cvss_vector for o in observations] == [LOW, VECTOR]


def test_malformed_candidate_vector_errors_only_that_check(ctx: Context) -> None:
    @check(id="T-BAD-OVERRIDE", mode="safe", **META)
    def bad(c: Context) -> Iterator[Candidate]:
        yield _candidate("/a", "CVSS:4.0/AV:Q")

    observations, coverage = run(ctx, {}, None)
    assert observations == []
    assert coverage[0].status == "errored"
