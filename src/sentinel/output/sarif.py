"""SARIF 2.1.0 for GitHub code scanning. DAST results have no source line, so every result
points at the scope file that authorized the scan, and our fingerprint tells them apart."""

import json
from pathlib import Path
from typing import Any

from sentinel.findings.model import Finding, Report
from sentinel.output.report import is_open

SCOPE_FILE = "config/scope.toml"
_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning"}


def _result(f: Finding) -> dict[str, Any]:
    route = f"{f.location.method} {f.location.route}"
    return {
        "ruleId": f.check_id,
        "level": _LEVEL.get(f.severity, "note"),
        "message": {"text": f"{f.title} on {f.asset} at {route}: {f.signal}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": SCOPE_FILE},
                    "region": {"startLine": 1},
                }
            }
        ],
        "partialFingerprints": {"sentinel/v1": f.id},
        "properties": {
            "security-severity": str(f.cvss.score),
            "asset": f.asset,
            "priority": f"{f.priority.band} ({f.priority.score})",
            "confidence": f.confidence,
            "lifecycle": f.lifecycle_status,
        },
    }


def sarif(report: Report) -> dict[str, Any]:
    # Untested findings are still open: leaving them out would make code scanning close them.
    findings = is_open(report)
    rules: dict[str, dict[str, Any]] = {}
    for f in sorted(findings, key=lambda f: f.check_id):
        rule = rules.setdefault(
            f.check_id,
            {
                "id": f.check_id,
                "name": f.check_id.replace("-", ""),
                "shortDescription": {"text": report.checks.get(f.check_id, f.title)},
                "fullDescription": {"text": f.impact},
                "help": {"text": f.remediation},
                "properties": {
                    "security-severity": "0.0",
                    "tags": ["security", f.owasp_category, f.cwe, *f.compliance],
                },
            },
        )
        # GitHub reads severity per rule; one check can rate candidates differently (A02
        # rates each header), so the rule carries the worst of them.
        worst = max(float(rule["properties"]["security-severity"]), f.cvss.score)
        rule["properties"]["security-severity"] = str(worst)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sentinel",
                        "version": report.run.sentinel_version,
                        "rules": [rules[i] for i in sorted(rules)],
                    }
                },
                "automationDetails": {"id": f"sentinel/{report.run.command}/"},
                "results": [_result(f) for f in findings],
            }
        ],
    }


def write(out_dir: Path, report: Report) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    text = json.dumps(sarif(report), indent=2, sort_keys=True)
    (out_dir / "report.sarif").write_text(text + "\n")
