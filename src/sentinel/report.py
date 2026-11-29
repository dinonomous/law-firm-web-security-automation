"""The normalized finding schema and the run report. report.json is canonical."""

import html
import json
from collections import Counter
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from sentinel.config import Asset, Scoring
from sentinel.evidence import Exchange
from sentinel.registry import Coverage, Location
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


class Run(BaseModel):
    id: str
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


def ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -f.priority.score,
            -f.cvss.score,
            f.asset,
            f.check_id,
            f.location.route,
            f.location.parameter,
        ),
    )


def _cell(text: str) -> str:
    # Signals and details can carry target-controlled text: keep it inert in Markdown.
    escaped = html.escape(text, quote=False).replace("\n", " ")
    for char in "\\|*_`":
        escaped = escaped.replace(char, "\\" + char)
    return escaped


def _location(f: Finding) -> str:
    loc = f.location
    return _cell(f"{loc.method} {loc.route}" + (f" [{loc.parameter}]" if loc.parameter else ""))


def _counts(values: list[str]) -> str:
    return ", ".join(f"{v} {n}" for v, n in sorted(Counter(values).items())) or "none"


def markdown(report: Report) -> str:
    run, findings = report.run, report.findings
    out = [
        "# sentinel scan report",
        "",
        f"Run `{run.id}`, started {run.started_at}, mode `{run.mode}`, "
        f"sentinel {run.sentinel_version}.",
        "",
    ]
    if run.baseline:
        out += [
            "> **Baseline run.** No earlier state existed, so every finding is `new`, no alert "
            "is sent and the CI gate passes. Later runs are compared against this one.",
            "",
        ]
    top = findings[0] if findings else None
    out += [
        "## Summary",
        "",
        f"- **{len(findings)} findings** on {len({f.asset for f in findings})} of "
        f"{len(report.assets)} assets. Severity: {_counts([f.severity for f in findings])}.",
        f"- Priority bands: {_counts([f.priority.band for f in findings])}.",
        f"- Lifecycle: {_counts([f.lifecycle_status for f in findings])}; "
        f"fixed this run: {len(report.fixed)}; open but not re-tested: {len(report.untested)}.",
        f"- Highest priority: {_cell(top.title)} on `{top.asset}` "
        f"({top.priority.band}, {top.priority.score})."
        if top
        else "- Nothing found.",
        "- CI gate: "
        + (
            f"**tripped** by {len(run.gate_tripped_by)} finding(s)."
            if run.gate_tripped_by
            else "passed (no new, reopened or escalated High/Critical finding at Firm or above)."
        ),
        "",
        "## How findings are scored",
        "",
        "Technical **severity** is the CVSS 4.0 rating of the check's vector (Low < 4.0 <= "
        "Medium < 7.0 <= High < 9.0 <= Critical). Business **priority** adds asset context:",
        "",
        "`priority = CVSS 4.0 base score x criticality factor x data-sensitivity factor`",
        "",
        "| Asset | Criticality | Factor | Data sensitivity | Factor |",
        "|---|---|---|---|---|",
    ]
    for a in report.assets:
        out.append(
            f"| `{a.name}` | {a.criticality} | {report.scoring.criticality[a.criticality]} "
            f"| {a.data_sensitivity} | {report.scoring.sensitivity[a.data_sensitivity]} |"
        )
    bands = sorted(report.scoring.bands.items(), key=lambda b: b[1], reverse=True)
    out += [
        "",
        "Bands: " + ", ".join(f"{n} >= {floor}" for n, floor in bands) + ". The same issue "
        "therefore ranks higher on the client portal (privileged client data) than on the "
        "public marketing site. **Confidence** is a gate, not a score input: *certain* = the "
        "oracle fired and fired again on an independent replay, *firm* = fired once or capped "
        "by the check, *tentative* = heuristic only (reported, never alerts or fails CI).",
        "",
        "## Findings by priority",
        "",
    ]
    if findings:
        out += [
            "| Priority | Severity (CVSS) | Asset | Finding | Location | Confidence | "
            "Verification | Lifecycle |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for f in findings:
            lifecycle = f.lifecycle_status + (" (escalated)" if f.escalated else "")
            out.append(
                f"| {f.priority.band} ({f.priority.score}) | {f.severity} ({f.cvss.score}) "
                f"| `{f.asset}` | {_cell(f.title)} | {_location(f)} | {f.confidence} "
                f"| {f.verification_status} | {lifecycle} |"
            )
        out += ["", "### What to do", ""]
        by_check: dict[str, list[Finding]] = {}
        for f in findings:
            by_check.setdefault(f.check_id, []).append(f)
        for check_id, group in sorted(by_check.items()):
            first = group[0]
            out += [
                f"**{check_id}** ({first.owasp_category}, {first.cwe}, {first.wstg})",
                "",
                f"- Impact: {_cell(first.impact)}",
                f"- Remediation: {_cell(first.remediation)}",
                "- Observed: "
                + "; ".join(f"`{f.asset}` {_location(f)}: {_cell(f.signal)}" for f in group),
                "",
            ]
    else:
        out += ["No findings.", ""]
    for heading, items in (
        ("Fixed this run", report.fixed),
        ("Open but not re-tested this run", report.untested),
    ):
        if items:
            out += [f"## {heading}", ""]
            out += [
                f"- {_cell(f.title)} on `{f.asset}` {_location(f)}, last seen {f.last_seen}"
                for f in items
            ]
            out.append("")
    out += ["## Coverage", "", "| Check | Asset | Status | Detail |", "|---|---|---|---|"]
    out += [
        f"| {c.check_id} | `{c.asset}` | {c.status} | {_cell(c.detail)} |" for c in report.coverage
    ]
    out += [
        "",
        "## Limitations",
        "",
        f"- This build runs {len(report.checks)} checks: {', '.join(sorted(report.checks))}. "
        "OWASP categories without a check are not tested by this run.",
        "- A check marked skipped or errored proves nothing about that asset; its earlier "
        "findings keep their status instead of being marked fixed.",
        "- Discovery mines `/api` and `/rest` routes from same-origin bundles and links one hop "
        "from the root page. Routes built at runtime or only visible after login can be missed.",
        "- HSTS and TLS findings do not apply to the plain-http lab assets and are not scored.",
        "- Automated checks do not replace human review of business logic, authorization "
        "intent and anything that needs judgement about real client data.",
        "",
    ]
    return "\n".join(out)


def write(out_dir: Path, report: Report) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(report.model_dump_json(indent=2) + "\n")
    (out_dir / "report.md").write_text(markdown(report))
