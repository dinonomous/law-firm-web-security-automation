import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from sentinel.findings.model import Finding
from sentinel.findings.score import Priority
from sentinel.output.alert import payload, run_link, select, send
from sentinel.safety.evidence import Exchange
from tests.unit.test_report import _report

P1 = Priority(score=8.5, band="P1", factors={})


@pytest.mark.parametrize(
    ("overrides", "alerts"),
    [
        ({"lifecycle_status": "new", "severity": "High", "confidence": "firm"}, True),
        ({"lifecycle_status": "reopened", "severity": "Critical"}, True),
        ({"lifecycle_status": "recurring", "severity": "High", "escalated": True}, True),
        # P1/P2 counts even at Medium severity: business priority, not CVSS alone.
        ({"lifecycle_status": "new", "severity": "Medium", "priority": P1}, True),
        ({"lifecycle_status": "recurring", "severity": "Critical"}, False),
        ({"lifecycle_status": "new", "severity": "Medium"}, False),
        ({"lifecycle_status": "new", "severity": "High", "confidence": "tentative"}, False),
    ],
)
def test_select(
    overrides: dict[str, Any], alerts: bool, make_finding: Callable[..., Finding]
) -> None:
    finding = make_finding(**overrides)
    assert bool(select([finding], baseline=False)) is alerts
    assert select([finding], baseline=True) == []


def _exchange() -> Exchange:
    return Exchange(
        method="GET",
        url="http://x/",
        status=200,
        request_headers=[],
        request_body="",
        response_headers=[],
        response_body="EVIDENCE-BODY",
        response_bytes=1,
        response_sha256="0" * 64,
        truncated=False,
    )


def test_payload_never_carries_evidence(make_finding: Callable[..., Finding]) -> None:
    finding = make_finding(
        severity="High",
        signal="SIGNAL-TEXT",
        evidence=[_exchange()],
        title="CSP missing: admin@corp.example",
    )
    rep = _report([finding])
    message = payload(rep.run, rep.assets, [finding], "https://ci/run/1")
    text = json.dumps(message)
    assert "EVIDENCE-BODY" not in text and "SIGNAL-TEXT" not in text
    assert "admin@corp.example" not in text
    assert message["findings"][0]["owner"] == rep.assets[0].owner
    assert "CSP missing" in message["text"] and "https://ci/run/1" in message["text"]


def test_run_link() -> None:
    env = {
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_REPOSITORY": "o/r",
        "GITHUB_RUN_ID": "7",
    }
    assert run_link(env, Path("reports")) == "https://github.com/o/r/actions/runs/7"
    assert run_link({}, Path("reports")) == "reports/report.html"


@pytest.mark.parametrize(
    ("url", "status", "posted", "sent"),
    [
        (None, 200, False, False),
        ("https://hooks.test/x", 200, True, True),
        ("https://hooks.test/x", 500, True, False),  # a failing webhook never fails the scan
        ("http://hooks.test/x", 200, False, False),  # never post a secret URL in clear text
    ],
)
def test_send(
    tmp_path: Path,
    make_finding: Callable[..., Finding],
    capsys: pytest.CaptureFixture[str],
    url: str | None,
    status: int,
    posted: bool,
    sent: bool,
) -> None:
    seen: list[httpx.Request] = []

    def hook(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status)

    rep = _report([])
    message = payload(rep.run, rep.assets, [make_finding(severity="High")], "link")
    env = {"ALERT_WEBHOOK_URL": url} if url else {}
    assert send(tmp_path, message, env, httpx.MockTransport(hook)) is sent
    assert bool(seen) is posted
    if seen:
        assert set(json.loads(seen[0].content)) == {"text"}
    assert json.loads((tmp_path / "alerts.json").read_text()) == message
    assert "need attention" in capsys.readouterr().out


def test_nothing_to_alert_writes_empty_file_only(tmp_path: Path) -> None:
    rep = _report([])
    message = payload(rep.run, rep.assets, [], "link")
    assert send(tmp_path, message, {"ALERT_WEBHOOK_URL": "https://hooks.test/x"}) is False
    assert json.loads((tmp_path / "alerts.json").read_text())["findings"] == []
