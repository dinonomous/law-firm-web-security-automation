import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from sentinel.cli import main
from sentinel.engine.registry import Location
from sentinel.engine.verify import Recipe, Request
from sentinel.findings.model import Finding
from sentinel.findings.state import State, fingerprint, load, save
from sentinel.safety import http

SCOPE = Path(__file__).parents[2] / "config" / "scope.toml"


def _run(tmp_path: Path, scope_text: str, *extra: str) -> int:
    config = tmp_path / "scope.toml"
    config.write_text(scope_text)
    state = str(tmp_path / "state.json")
    return main(["scan", "--config", str(config), "--state", state, "--out", str(tmp_path), *extra])


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("expires = 2027-12-31", "expires = 2020-01-01"),
        ('"http://localhost:3000"', '"http://localhost:3000@evil.example"'),
        ('reference = "LOCAL-LAB-001"', 'reference = ""'),
    ],
)
def test_refusals_exit_2_before_any_request(tmp_path: Path, old: str, new: str) -> None:
    assert _run(tmp_path, SCOPE.read_text().replace(old, new, 1)) == 2
    assert not (tmp_path / "report.json").exists()


def test_unknown_check_id_exits_2(tmp_path: Path) -> None:
    assert _run(tmp_path, SCOPE.read_text(), "--checks", "A99-NOPE") == 2


def test_corrupt_state_exits_2(tmp_path: Path) -> None:
    (tmp_path / "state.json").write_text("{not json")
    assert _run(tmp_path, SCOPE.read_text()) == 2


SMALL_SCOPE = """
[scoring.criticality]
high = 1.0
[scoring.sensitivity]
privileged = 1.0
[scoring.bands]
P1 = 8.0
P4 = 0.0
[[assets]]
name = "client-portal"
url = "http://portal.test"
owner = "portal owner"
criticality = "high"
data_sensitivity = "privileged"
rate_limit_rps = 50
request_budget = 200
[assets.authorization]
reference = "T-1"
approver = "tester"
expires = 2099-01-01
"""
OLD = Location(method="GET", route="/old", parameter="content-security-policy")


def _target(monkeypatch: pytest.MonkeyPatch, csp_on_old: bool) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"content-security-policy": "default-src 'self'"}
        if request.url.path == "/old" and not csp_on_old:
            headers = {}
        return httpx.Response(200, headers=headers, html="<html></html>")

    real = http.client
    monkeypatch.setattr(
        http,
        "client",
        lambda asset, **kw: real(asset, **kw, transport=httpx.MockTransport(handler)),
    )


def _seed(tmp_path: Path, make_finding: Callable[..., Finding], **overrides: object) -> Path:
    """State holding one open A02 finding on a route this scan's check no longer looks at,
    i.e. exactly what a discovery miss looks like."""
    finding = make_finding(
        id=fingerprint("A02-HEADERS", "client-portal", OLD),
        location=OLD,
        lifecycle_status="recurring",
        replay=Recipe(
            requests=[Request(path="/old")],
            oracle="header-weak",
            args={"header": "content-security-policy"},
        ),
        **overrides,
    )
    path = tmp_path / "state.json"
    save(path, State(findings={finding.id: finding}, routes={"client-portal": ["/gone"]}))
    (tmp_path / "scope.toml").write_text(SMALL_SCOPE)
    return path


def _main(tmp_path: Path, *argv: str) -> int:
    common = ["--config", str(tmp_path / "scope.toml"), "--state", str(tmp_path / "state.json")]
    return main([argv[0], *common, "--out", str(tmp_path / "out"), *argv[1:]])


@pytest.mark.parametrize(
    ("csp_on_old", "checks", "replay_limit", "lifecycle", "outcome"),
    [
        # The check ran and did not see it: replay decides.
        (False, "A02-HEADERS", None, "recurring", "still-vulnerable"),
        (True, "A02-HEADERS", None, "fixed", "fixed"),
        # The check did not run: nothing is replayed, nothing is fixed.
        (True, "A10-ERROR-HANDLING", None, "recurring", "not-retested"),
        # A recipe that cannot judge itself: the fresh check run is the retest.
        (False, "A02-HEADERS", "one-time id", "fixed", "fixed"),
    ],
)
def test_scan_fixes_only_on_silent_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    make_finding: Callable[..., Finding],
    csp_on_old: bool,
    checks: str,
    replay_limit: str | None,
    lifecycle: str,
    outcome: str,
) -> None:
    state_path = _seed(tmp_path, make_finding)
    if replay_limit:
        loaded = load(state_path)
        assert loaded is not None
        for f in loaded.findings.values():
            f.replay.replay_limit = replay_limit
        save(state_path, loaded)
    _target(monkeypatch, csp_on_old)
    assert _main(tmp_path, "scan", "--checks", checks) == 0
    after = load(state_path)
    assert after is not None
    tracked = after.findings[fingerprint("A02-HEADERS", "client-portal", OLD)]
    assert tracked.lifecycle_status == lifecycle
    assert tracked.retest is not None
    assert tracked.retest.outcome == outcome
    assert after.routes["client-portal"] == []  # the mock root page links nothing
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    assert data["new_routes"] == {"client-portal": []}


@pytest.mark.parametrize(
    ("csp_on_old", "replay_limit", "lifecycle", "outcome"),
    [
        (False, None, "recurring", "still-vulnerable"),
        (True, None, "fixed", "fixed"),
        # retest has no fresh check run to fall back on.
        (True, "one-time id", "recurring", "not-retested"),
    ],
)
def test_retest_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    make_finding: Callable[..., Finding],
    csp_on_old: bool,
    replay_limit: str | None,
    lifecycle: str,
    outcome: str,
) -> None:
    state_path = _seed(tmp_path, make_finding)
    if replay_limit:
        loaded = load(state_path)
        assert loaded is not None
        for f in loaded.findings.values():
            f.replay.replay_limit = replay_limit
        save(state_path, loaded)
    _target(monkeypatch, csp_on_old)
    assert _main(tmp_path, "retest") == 0
    after = load(state_path)
    assert after is not None
    tracked = next(iter(after.findings.values()))
    assert (tracked.lifecycle_status, tracked.retest and tracked.retest.outcome) == (
        lifecycle,
        outcome,
    )
    assert after.routes == {"client-portal": ["/gone"]}  # retest never rediscovers
    for name in (
        "report.json",
        "report.md",
        "report.html",
        "report.sarif",
    ):
        assert (tmp_path / "out" / name).exists()
    assert not (tmp_path / "out" / "alerts.json").exists()  # retest never alerts


def test_retest_without_state_exits_2(tmp_path: Path) -> None:
    (tmp_path / "scope.toml").write_text(SMALL_SCOPE)
    assert _main(tmp_path, "retest") == 2
