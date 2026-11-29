from collections.abc import Callable
from datetime import date
from pathlib import Path

from sentinel.config import load
from sentinel.registry import Coverage, Location
from sentinel.report import Finding, Report, Run, markdown, ordered, schema_json, write
from sentinel.score import Priority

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
