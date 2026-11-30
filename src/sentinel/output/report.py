"""The normalized finding schema and the run report. report.json is canonical; Markdown and
HTML are renderings of it, and both share one data-driven executive summary."""

import base64
import hashlib
import html
import json
import os
import tomllib
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Literal

import jinja2
from pydantic import BaseModel

from sentinel.config import Asset, Scoring
from sentinel.safety.evidence import Exchange
from sentinel.engine.registry import Coverage, Location
from sentinel.findings.score import URGENT, Priority, Severity
from sentinel.engine.verify import RANK, Confidence, Outcome, Recipe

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


@cache
def _compliance_map() -> dict[str, dict[str, list[str]]]:
    return tomllib.loads(files("sentinel").joinpath("data/compliance.toml").read_text("utf-8"))


def compliance(owasp_category: str) -> list[str]:
    """Controls for a category such as "A05:2025 Injection", keyed by its "A05" prefix."""
    entry = _compliance_map().get(owasp_category.split(":")[0], {})
    return (
        [f"ASVS 5.0 {c}" for c in entry.get("asvs", [])]
        + [f"SOC 2 {c}" for c in entry.get("soc2", [])]
        + [f"ISO 27001:2022 {c}" for c in entry.get("iso27001", [])]
    )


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


def is_open(report: Report) -> list[Finding]:
    """Still-open findings: seen this run, plus open ones this run could not retest."""
    return ordered(report.findings + report.untested)


def exposes_data(finding: Finding, assets: Mapping[str, Asset]) -> bool:
    """The privileged-data rule the exec summary states: a finding at Firm or above on a
    privileged asset whose CVSS vector rates confidentiality impact High (VC:H or SC:H).
    Low-impact reads (a header, a version banner) would make every portal finding "exposure"."""
    asset = assets.get(finding.asset)
    metrics = finding.cvss.vector.split("/")
    return (
        asset is not None
        and asset.data_sensitivity == "privileged"
        and RANK[finding.confidence] >= RANK["firm"]
        and any(m in metrics for m in ("VC:H", "SC:H"))
    )


@dataclass(frozen=True)
class Summary:
    """Plain-text sentences; each renderer escapes them for its own format."""

    posture: str
    risks: list[str]
    privileged: str
    trend: str
    priorities: list[str]


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def summarize(report: Report) -> Summary:
    findings = is_open(report)
    assets = {a.name: a for a in report.assets}
    title = {f.check_id: report.checks.get(f.check_id, f.title) for f in findings}
    bands = Counter(f.priority.band for f in findings)
    urgent = sum(bands[b] for b in URGENT)
    if not findings:
        posture = f"No open security findings on the {_plural(len(assets), 'asset')} in scope."
    else:
        top = findings[0]
        posture = (
            f"{'Action needed' if urgent else 'No urgent issues'}: "
            f"{_plural(len(findings), 'open finding')} across "
            f"{len({f.asset for f in findings})} of {_plural(len(assets), 'asset')}, "
            + ", ".join(f"{bands[b]} {b}" for b in URGENT)
            + f". Most urgent: {title[top.check_id]} on {top.asset}."
        )
    risks: list[str] = []
    for f in findings:
        if len(risks) < 3 and not any(r.startswith(f"[{f.check_id}]") for r in risks):
            risks.append(f"[{f.check_id}] {f.impact} ({f.asset}, {f.priority.band})")
    privileged = sorted(a.name for a in report.assets if a.data_sensitivity == "privileged")
    exposed = [f for f in findings if exposes_data(f, assets)]
    if not privileged:
        exposure = "No asset in scope holds privileged client data."
    elif exposed:
        names = sorted({title[f.check_id] for f in exposed})
        exposure = (
            f"Yes. {_plural(len(exposed), 'confirmed finding')} on {', '.join(privileged)} "
            f"let an attacker read data they should not: {'; '.join(names)}."
        )
    else:
        exposure = (
            f"No confirmed finding on {', '.join(privileged)} directly exposes data; "
            f"{sum(f.asset in privileged for f in findings)} weaken its defences."
        )
    life = Counter(f.lifecycle_status for f in report.findings)
    if report.run.command == "retest":
        retested = report.findings + report.fixed + report.untested
        outcomes = Counter(f.retest.outcome for f in retested if f.retest)
        trend = (
            f"Retest of open findings: {outcomes['still-vulnerable']} still vulnerable, "
            f"{outcomes['fixed']} fixed, {outcomes['not-retested']} could not be retested."
        )
    elif report.run.baseline:
        trend = "This is the baseline run, so there is no earlier run to compare against."
    else:
        trend = (
            f"Since the last run: {life['new']} new, {life['reopened']} reopened, "
            f"{len(report.fixed)} fixed, {life['recurring']} unchanged, "
            f"{sum(f.escalated for f in report.findings)} escalated."
        )
    # One line per band and asset, naming its owner; titles keep priority order (findings is
    # sorted by priority score) and repeat once only.
    groups: dict[tuple[str, str], list[str]] = {}
    for f in findings:
        if f.priority.band in URGENT:
            names = groups.setdefault((f.priority.band, f.asset), [])
            if title[f.check_id] not in names:
                names.append(title[f.check_id])
    priorities = [
        f"{band} on {asset} (owner: {assets[asset].owner if asset in assets else 'unassigned'}): "
        + "; ".join(names)
        for (band, asset), names in sorted(groups.items(), key=lambda g: URGENT.index(g[0][0]))
    ] or [f"No {' or '.join(URGENT)} findings: handle the rest in the normal patch cycle."]
    return Summary(posture, risks, exposure, trend, priorities)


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


def surface(report: Report) -> list[tuple[str, str, list[str]]]:
    """(asset, sentence, routes new since the last run) for the attack-surface diff."""
    rows = []
    for asset, routes in sorted(report.routes.items()):
        new = report.new_routes.get(asset, [])
        known = f"{_plural(len(routes), 'route')} known"
        if report.run.command == "retest":
            sentence = f"{known}; a retest does not rediscover routes."
        elif report.run.baseline:
            sentence = f"{known}; first route list recorded."
        else:
            sentence = f"{known}; {len(new)} new since the last run."
        rows.append((asset, sentence, new))
    return rows


def limitations(report: Report) -> list[str]:
    return [
        f"This build runs {len(report.checks)} checks: {', '.join(sorted(report.checks))}. "
        "OWASP categories without a check are not tested by this run.",
        "A check marked skipped or errored proves nothing about that asset; its earlier "
        "findings keep their status instead of being marked fixed.",
        "A finding is marked fixed only when its stored replay recipe runs with fresh "
        "identities and the oracle stays silent. Recipes holding a one-time value (the CAPTCHA "
        "replay) or judged outside HTTP (log signals) are re-judged only by a fresh scan, so "
        "sentinel retest reports them not-retested. Recipes carry no custom request headers "
        "and no values chained from one response into a later request.",
        "Compliance mappings (ASVS 5.0, SOC 2, ISO 27001:2022) are per OWASP category and "
        "indicative; they need review by compliance before use in a client questionnaire.",
        "Discovery mines /api and /rest routes from same-origin bundles and links one hop "
        "from the root page. Routes built at runtime or only visible after login can be missed.",
        "HSTS and TLS findings do not apply to the plain-http lab assets and are not scored.",
        "Automated checks do not replace human review of business logic, authorization "
        "intent and anything that needs judgement about real client data.",
    ]


PRIVILEGED_RULE = (
    "Exposure rule: an open finding at Firm confidence or above, on an asset holding "
    "privileged data, whose CVSS vector rates confidentiality impact High (VC:H or SC:H)."
)


def markdown(report: Report) -> str:
    run, findings = report.run, report.findings
    summary = summarize(report)
    out = [
        f"# sentinel {run.command} report",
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
    out += [
        "## Executive summary",
        "",
        f"**Posture.** {_cell(summary.posture)}",
        "",
        "**Top risks.**",
        "",
        *[f"{i}. {_cell(r)}" for i, r in enumerate(summary.risks, 1)],
        *([] if summary.risks else ["None."]),
        "",
        f"**Is privileged client data exposed?** {_cell(summary.privileged)} "
        f"_{_cell(PRIVILEGED_RULE)}_",
        "",
        f"**Trend.** {_cell(summary.trend)}",
        "",
        "**Recommended priorities.**",
        "",
        *[f"- {_cell(p)}" for p in summary.priorities],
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
                f"- Controls: {_cell(', '.join(first.compliance) or 'not mapped')}",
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
                + (f": {_cell(f.retest.reason)}" if f.retest else "")
                for f in items
            ]
            out.append("")
    out += ["## Coverage", ""]
    if run.command == "retest":
        out += ["Retest run: no checks or discovery ran; only stored replay recipes.", ""]
    else:
        out += ["| Check | Asset | Status | Detail |", "|---|---|---|---|"]
        out += [
            f"| {c.check_id} | `{c.asset}` | {c.status} | {_cell(c.detail)} |"
            for c in report.coverage
        ]
    out += ["", "## Attack surface", ""]
    for asset, sentence, new in surface(report):
        out.append(f"- `{asset}`: {_cell(sentence)}" + "".join(f"\n  - `{_cell(r)}`" for r in new))
    if not report.routes:
        out.append("- No routes discovered.")
    out += [
        "",
        "## Limitations",
        "",
        *[f"- {_cell(line)}" for line in limitations(report)],
        "",
    ]
    return "\n".join(out)


# Explicit autoescape: select_autoescape() keys on the file extension and would leave a
# .j2 template unescaped, and evidence is attacker-controlled.
_TEMPLATES = jinja2.Environment(
    loader=jinja2.PackageLoader("sentinel"),
    autoescape=True,
    undefined=jinja2.StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


def html_page(report: Report) -> str:
    """Single file, no JavaScript. The CSP allows only this exact stylesheet, by hash."""
    css = files("sentinel").joinpath("templates/report.css").read_text("utf-8")
    css_hash = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    return _TEMPLATES.get_template("report.html.j2").render(
        run=report.run,
        report=report,
        summary=summarize(report),
        open_findings=is_open(report),
        surface=surface(report),
        limitations=limitations(report),
        privileged_rule=PRIVILEGED_RULE,
        bands=sorted(report.scoring.bands.items(), key=lambda b: b[1], reverse=True),
        urgent=URGENT,
        css=css,
        css_hash=css_hash,
    )


def write(out_dir: Path, report: Report, env: Mapping[str, str] = os.environ) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    text = markdown(report)
    (out_dir / "report.json").write_text(report.model_dump_json(indent=2) + "\n")
    (out_dir / "report.md").write_text(text)
    (out_dir / "report.html").write_text(html_page(report))
    if summary_path := env.get("GITHUB_STEP_SUMMARY"):
        with Path(summary_path).open("a", encoding="utf-8") as summary:
            summary.write(text)
