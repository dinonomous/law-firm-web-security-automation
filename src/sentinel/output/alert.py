"""One alert per run, only for what changed and matters. A stub by default (alerts.json and
stdout); with ALERT_WEBHOOK_URL set it also POSTs a Slack-compatible message.

Anti-fatigue: never on a baseline run; only new, reopened or escalated findings that are
High/Critical or P1/P2, at Firm confidence or above. Recurring findings never re-alert.
"""

import json
import logging
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx

from sentinel.config import Asset
from sentinel.safety.evidence import redact
from sentinel.findings.model import Finding, Run
from sentinel.findings.score import URGENT
from sentinel.engine.verify import RANK

log = logging.getLogger("sentinel.alert")


def select(findings: list[Finding], baseline: bool) -> list[Finding]:
    if baseline:
        return []
    return [
        f
        for f in findings
        if (f.lifecycle_status in ("new", "reopened") or f.escalated)
        and (f.severity in ("High", "Critical") or f.priority.band in URGENT)
        and RANK[f.confidence] >= RANK["firm"]
    ]


def run_link(env: Mapping[str, str], out_dir: Path) -> str:
    if all(k in env for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID")):
        return (
            f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/"
            f"{env['GITHUB_RUN_ID']}"
        )
    return str(out_dir / "report.html")


def payload(run: Run, assets: list[Asset], alerts: list[Finding], link: str) -> dict[str, Any]:
    """Built from an allowlist of fields: ids, titles, asset, owner, priority, link. Never
    signals or evidence, since the webhook is a third party outside the firm's boundary."""
    owners = {a.name: a.owner for a in assets}
    items = [
        {
            "id": f.id,
            "check_id": f.check_id,
            # Titles carry the location parameter, which can be an account name.
            "title": redact(f.title),
            "asset": f.asset,
            "owner": owners.get(f.asset, "unassigned"),
            "severity": f.severity,
            "priority": f.priority.band,
            "lifecycle": "escalated" if f.escalated else f.lifecycle_status,
        }
        for f in alerts
    ]
    lines = [f"sentinel run {run.id}: {len(items)} finding(s) need attention. Report: {link}"]
    for asset in sorted({i["asset"] for i in items}):
        lines.append(f"*{asset}* (owner: {owners.get(asset, 'unassigned')})")
        lines += [
            f"- {i['priority']} {i['severity']} {i['lifecycle']}: {i['title']} "
            f"[{i['check_id']} {i['id'][:12]}]"
            for i in items
            if i["asset"] == asset
        ]
    return {"run": run.id, "link": link, "findings": items, "text": "\n".join(lines)}


def send(
    out_dir: Path,
    message: dict[str, Any],
    env: Mapping[str, str] = os.environ,
    transport: httpx.BaseTransport | None = None,
) -> bool:
    """Write alerts.json always; print and POST only when there is something to say."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "alerts.json").write_text(json.dumps(message, indent=2, sort_keys=True) + "\n")
    if not message["findings"]:
        return False
    print(message["text"])
    url = env.get("ALERT_WEBHOOK_URL")
    if not url:
        return False
    if not url.startswith("https://"):
        log.warning("ALERT_WEBHOOK_URL is not https; alert not sent")
        return False
    # Not a scan target, so it bypasses the scope guard by design; it receives only the
    # allowlisted payload above. The URL is a secret and is never logged.
    try:
        with httpx.Client(transport=transport, timeout=10.0) as client:
            client.post(url, json={"text": message["text"]}).raise_for_status()
    except (httpx.HTTPError, httpx.InvalidURL) as e:
        log.warning("alert webhook failed: %s", type(e).__name__)
        return False
    return True
