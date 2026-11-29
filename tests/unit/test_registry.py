from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

import httpx
import pytest

from sentinel import http, registry
from sentinel.config import Asset
from sentinel.discovery import Baseline, Surface
from sentinel.identities import Identity
from sentinel.registry import Candidate, Context, Location, check, run
from sentinel.verify import ORACLES, Recipe, Request

VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
META = {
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
def ctx(make_asset: Callable[..., Asset], monkeypatch: pytest.MonkeyPatch) -> Context:
    monkeypatch.setattr(registry, "CHECKS", {})
    calls = iter([True, False])  # replay of /a reproduces, replay of /b does not

    def flaky(responses: Sequence[httpx.Response], args: object) -> str | None:
        return "fired" if next(calls) else None

    monkeypatch.setitem(ORACLES, "test-flaky", flaky)
    asset = make_asset(profile="juice-shop")
    transport = httpx.MockTransport(lambda r: httpx.Response(200))
    client = http.client(asset, active=False, run_id="r", transport=transport)
    surface = Surface((), {"/": Baseline(404, None, False)})
    anonymous = {"anonymous": Identity("anonymous")}
    return Context(asset, client, anonymous, surface, active=False, config_dir=Path("config"))


def _candidate(route: str) -> Candidate:
    recipe = Recipe(requests=[Request(path=route)], oracle="test-flaky")
    return Candidate(Location(method="GET", route=route), recipe, "fired", ())


def test_runner_applicability_coverage_and_confidence(ctx: Context) -> None:
    @check(id="T-SAFE", mode="safe", **META)  # type: ignore[arg-type]
    def safe(c: Context) -> Iterator[Candidate]:
        c.notes.append("a note")
        yield _candidate("/a")
        yield _candidate("/b")

    @check(id="T-ACTIVE", mode="active", **META)  # type: ignore[arg-type]
    def active(c: Context) -> Iterator[Candidate]:
        yield _candidate("/never")

    @check(id="T-PROFILE", mode="safe", profile="other-app", **META)  # type: ignore[arg-type]
    def profiled(c: Context) -> Iterator[Candidate]:
        yield _candidate("/never")

    @check(id="T-ADMIN", mode="safe", requires=("admin",), **META)  # type: ignore[arg-type]
    def admin_only(c: Context) -> Iterator[Candidate]:
        yield _candidate("/never")

    @check(id="T-BOOM", mode="safe", **META)  # type: ignore[arg-type]
    def boom(c: Context) -> Iterator[Candidate]:
        raise RuntimeError("token=eyJabc.eyJdef.ghi leaked in an error")
        yield

    @check(id="T-UNSELECTED", mode="safe", **META)  # type: ignore[arg-type]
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
        check(id="T-BAD", mode="safe", **META | {"cvss_vector": "CVSS:4.0/AV:Q"})  # type: ignore[arg-type]
