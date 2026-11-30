import base64
import hashlib
import re
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from sentinel.config import load
from sentinel.engine.registry import Coverage, Location, load_checks
from sentinel.findings.score import Priority
from sentinel.output.report import (
    Cvss,
    Finding,
    Report,
    Retest,
    Run,
    compliance,
    html_page,
    markdown,
    ordered,
    schema_json,
    summarize,
    write,
)
from sentinel.safety.evidence import Exchange

SCHEMA = Path(__file__).parents[2] / "schemas" / "finding.schema.json"


def test_committed_schema_matches_model() -> None:
    # Regenerate: uv run python -c 'from sentinel.report import schema_json; print(schema_json())'
    assert SCHEMA.read_text() == schema_json() + "\n"


def _report(findings: list[Finding], baseline: bool = False) -> Report:
    scope = load(Path(__file__).parents[2] / "config" / "scope.toml", date(2026, 1, 1))
    return Report(
        run=Run(
            id="r1",
            started_at="2026-11-02T00:00:00+00:00",
            mode="active",
            sentinel_version="0.1.0",
            baseline=baseline,
            gate_tripped_by=[],
        ),
        scoring=scope.scoring,
        assets=scope.assets,
        findings=ordered(findings),
        fixed=[],
        untested=[],
        coverage=[Coverage(check_id="A02-HEADERS", asset="client-portal", status="ran")],
        checks={"A02-HEADERS": "Missing or weak security header"},
    )


def test_findings_ordered_by_priority_then_stable_keys(
    make_finding: Callable[..., Finding],
) -> None:
    low = make_finding(asset="marketing-site", priority=Priority(score=3.0, band="P4", factors={}))
    high = make_finding(priority=Priority(score=5.3, band="P3", factors={}))
    tie = make_finding(id="b", location=Location(method="GET", route="/", parameter="x-frame"))
    assert [f.asset for f in ordered([low, high])] == ["client-portal", "marketing-site"]
    assert ordered([tie, high]) == ordered([high, tie])


def test_markdown_sections_and_inert_target_text(make_finding: Callable[..., Finding]) -> None:
    text = markdown(_report([make_finding(signal="<script>alert(1)</script> | x")], True))
    for heading in (
        "## Summary",
        "## How findings are scored",
        "## Findings by priority",
        "## Coverage",
        "## Limitations",
        "Baseline run",
    ):
        assert heading in text
    assert "<script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt; \\| x" in text


def test_write_is_deterministic(tmp_path: Path, make_finding: Callable[..., Finding]) -> None:
    findings = [make_finding(), make_finding(id="b", asset="marketing-site")]
    write(tmp_path / "a", _report(findings))
    write(tmp_path / "b", _report(list(reversed(findings))))
    for name in ("report.json", "report.md"):
        assert (tmp_path / "a" / name).read_text() == (tmp_path / "b" / name).read_text()


def test_every_check_category_has_compliance_controls() -> None:
    for spec in load_checks().values():
        controls = compliance(spec.owasp)
        for framework in ("ASVS 5.0 V", "SOC 2 CC", "ISO 27001:2022 A."):
            assert any(c.startswith(framework) for c in controls), (spec.id, framework)
    assert compliance("A99:2025 Nothing") == []


PORTAL_READ = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
LOW_READ = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
NO_READ = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"


def _f(
    make_finding: Callable[..., Finding], check: str, band: str, score: float, **kw: Any
) -> Finding:
    return make_finding(
        id=f"{check}-{kw.get('asset', 'client-portal')}-{score}",
        check_id=check,
        impact=f"impact of {check}",
        priority=Priority(score=score, band=band, factors={}),
        **kw,
    )


def test_exec_summary_from_data(make_finding: Callable[..., Finding]) -> None:
    findings = [
        _f(make_finding, "A01-IDOR", "P1", 9.0, cvss=Cvss(vector=PORTAL_READ, score=9.0)),
        _f(make_finding, "A01-IDOR", "P1", 8.5, lifecycle_status="reopened"),
        _f(make_finding, "A02-HEADERS", "P2", 6.9, escalated=True),
        _f(make_finding, "A05-SQLI-BOOL", "P3", 5.0),
        _f(make_finding, "A07-SESSION", "P4", 2.0, asset="marketing-site"),
    ]
    rep = _report(findings)
    rep.fixed = [_f(make_finding, "A10-ERROR-HANDLING", "P3", 5.0, lifecycle_status="fixed")]
    s = summarize(rep)
    assert s.posture == (
        "Action needed: 5 open findings across 2 of 2 assets, 2 P1, 1 P2. "
        "Most urgent: t on client-portal."
    )
    # Top 3 distinct checks, in priority order, from each check's impact sentence.
    assert [r.split("]")[0] for r in s.risks] == ["[A01-IDOR", "[A02-HEADERS", "[A05-SQLI-BOOL"]
    assert "impact of A01-IDOR" in s.risks[0]
    assert s.privileged.startswith("Yes. 1 confirmed finding on client-portal")
    assert s.trend == "Since the last run: 4 new, 1 reopened, 1 fixed, 0 unchanged, 1 escalated."
    # One line per band and asset, with the owner, each check title once.
    assert s.priorities[0] == "P1 on client-portal (owner: " + rep.assets[0].owner + "): t"
    assert s.priorities[1].startswith("P2 on client-portal")
    assert s.priorities[1].endswith("): Missing or weak security header")
    assert len(s.priorities) == 2


@pytest.mark.parametrize(
    ("findings", "baseline", "posture", "privileged", "trend"),
    [
        ([], False, "No open security findings", "No confirmed finding on client-portal", "Since"),
        (
            [("P3", NO_READ)],
            True,
            "No urgent issues: 1 open finding",
            "1 weaken",
            "This is the baseline",
        ),
        # A low confidentiality impact (a banner, a header) is not exposure of client data.
        ([("P2", LOW_READ)], False, "Action needed", "No confirmed", "Since"),
        # Tentative never counts as exposure.
        ([("P1", PORTAL_READ, "tentative")], False, "Action needed", "No confirmed", "Since"),
    ],
)
def test_exec_summary_negative_cases(
    make_finding: Callable[..., Finding],
    findings: list[tuple[str, ...]],
    baseline: bool,
    posture: str,
    privileged: str,
    trend: str,
) -> None:
    made = [
        _f(
            make_finding,
            "A02-HEADERS",
            band,
            5.0,
            cvss=Cvss(vector=vector, score=5.0),
            confidence=rest[0] if rest else "certain",
        )
        for band, vector, *rest in findings
    ]
    s = summarize(_report(made, baseline))
    assert s.posture.startswith(posture)
    assert privileged in s.privileged
    assert s.trend.startswith(trend)
    if not made:
        assert s.priorities == ["No P1 or P2 findings: handle the rest in the normal patch cycle."]


def test_exec_summary_for_retest(make_finding: Callable[..., Finding]) -> None:
    rep = _report([make_finding(retest=Retest(outcome="still-vulnerable", at="t"))])
    rep.run.command = "retest"
    rep.untested = [make_finding(id="u", retest=Retest(outcome="not-retested", at="t"))]
    assert summarize(rep).trend == (
        "Retest of open findings: 1 still vulnerable, 0 fixed, 1 could not be retested."
    )


def test_html_is_inert_and_csp_hash_matches(make_finding: Callable[..., Finding]) -> None:
    exchange = Exchange(
        method="GET",
        url="http://x/?q=<script>",
        status=200,
        request_headers=[("x-test", "<img src=x onerror=alert(1)>")],
        request_body="",
        response_headers=[],
        response_body="<script>alert(document.cookie)</script>",
        response_bytes=10,
        response_sha256="0" * 64,
        truncated=False,
    )
    page = html_page(_report([make_finding(signal="<b>sig</b>", evidence=[exchange])]))
    assert "<script" not in page.lower()
    assert "&lt;script&gt;alert(document.cookie)&lt;/script&gt;" in page
    assert "&lt;b&gt;sig&lt;/b&gt;" in page
    style = re.search(r"<style>(.*?)</style>", page, re.S)
    csp = re.search(r"style-src 'sha256-([^']+)'", page)
    assert style and csp
    assert base64.b64encode(hashlib.sha256(style.group(1).encode()).digest()).decode() == csp.group(
        1
    )
    assert "default-src 'none'" in page
    assert 'name="color-scheme" content="light dark"' in page
    assert "light-dark(" in page and "prefers-color-scheme: dark" in page
    assert "@container" in page
    assert re.search(r'role="region" tabindex="0" aria-labelledby="findings-caption"', page)
    assert '<caption id="findings-caption">' in page
    assert '<th scope="col">' in page
    assert "<details>" in page
    assert " style=" not in page  # inline style attributes would be blocked by the CSP


def test_step_summary_and_all_formats_deterministic(
    tmp_path: Path, make_finding: Callable[..., Finding]
) -> None:
    findings = [make_finding(), make_finding(id="b", asset="marketing-site")]
    summary = tmp_path / "summary.md"
    summary.write_text("earlier step\n")
    write(tmp_path / "a", _report(findings), env={"GITHUB_STEP_SUMMARY": str(summary)})
    write(tmp_path / "b", _report(list(reversed(findings))), env={})
    for name in ("report.json", "report.md", "report.html"):
        assert (tmp_path / "a" / name).read_text() == (tmp_path / "b" / name).read_text()
    assert summary.read_text() == "earlier step\n" + (tmp_path / "a" / "report.md").read_text()


def test_attack_surface_lists_new_routes(make_finding: Callable[..., Finding]) -> None:
    rep = _report([])
    rep.routes = {"client-portal": ["/api/a", "/api/new"]}
    rep.new_routes = {"client-portal": ["/api/new"]}
    text = markdown(rep)
    assert "- `client-portal`: 2 routes known; 1 new since the last run.\n  - `/api/new`" in text
    rep.run.baseline = True
    assert "first route list recorded" in markdown(rep)
