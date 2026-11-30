"""Shared unit-test fixtures (no network: every client runs on httpx.MockTransport).

Layout: one test file per check module, tests/unit/test_aNN_<module>.py, mirrored by
tests/ground_truth/test_aNN_<module>.py. New check modules add files; they never edit
shared ones.
"""

from collections.abc import Callable, Mapping
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from sentinel.config import Asset, Authorization
from sentinel.engine.discovery import Baseline, Surface
from sentinel.engine.identities import Identity
from sentinel.engine.registry import Context, Location
from sentinel.engine.verify import Recipe, Request
from sentinel.findings.model import Cvss, Finding
from sentinel.findings.score import Priority
from sentinel.findings.state import fingerprint
from sentinel.safety import http


@pytest.fixture
def make_asset() -> Callable[..., Asset]:
    def make(**overrides: Any) -> Asset:
        fields: dict[str, Any] = {
            "name": "client-portal",
            "url": "http://portal.test",
            "owner": "test owner",
            "criticality": "high",
            "data_sensitivity": "privileged",
            "authorization": Authorization(
                reference="TEST-1", approver="tester", expires=date(2099, 1, 1)
            ),
            "rate_limit_rps": 50,
            "request_budget": 100,
            "login_path": "/rest/user/login",
            "register_path": "/api/Users",
            "self_register": True,
            "allow_active": True,
        }
        return Asset(**fields | overrides)

    return make


Handler = Callable[[httpx.Request], httpx.Response]


@pytest.fixture
def make_context(make_asset: Callable[..., Asset]) -> Callable[..., Context]:
    """A check Context whose HTTP traffic goes to `handler`; extra kwargs are asset fields."""

    def make(
        handler: Handler,
        *,
        surface: Surface | None = None,
        identities: Mapping[str, Identity] | None = None,
        active: bool = False,
        **asset_fields: Any,
    ) -> Context:
        asset = make_asset(**asset_fields)
        transport = httpx.MockTransport(handler)
        client = http.client(asset, active=active, run_id="r", transport=transport)
        default = Surface((), {p: Baseline(404, None, False) for p in ("/", "/api/", "/rest/")})
        return Context(
            asset,
            client,
            identities or {"anonymous": Identity("anonymous")},
            surface or default,
            active and asset.allow_active,
            Path(__file__).parents[2] / "config",
        )

    return make


@pytest.fixture
def make_finding() -> Callable[..., Finding]:
    """A valid client-portal A02-HEADERS finding; tests override what they exercise."""
    loc = Location(method="GET", route="/", parameter="content-security-policy")
    fp = fingerprint("A02-HEADERS", "client-portal", loc)

    def make(**overrides: Any) -> Finding:
        fields: dict[str, Any] = {
            "id": fp,
            "check_id": "A02-HEADERS",
            "title": "t",
            "owasp_category": "A02",
            "cwe": "CWE-693",
            "wstg": "WSTG-CONF-14",
            "asset": "client-portal",
            "location": loc,
            "severity": "Medium",
            "cvss": Cvss(vector="CVSS:4.0/x", score=5.3),
            "priority": Priority(score=5.3, band="P3", factors={}),
            "confidence": "certain",
            "verification_status": "reproduced",
            "signal": "header absent",
            "evidence": [],
            "impact": "i",
            "remediation": "r",
            "replay": Recipe(requests=[Request(path="/")], oracle="header-weak"),
            "lifecycle_status": "new",
            "first_seen": "2026-11-01T00:00:00+00:00",
            "last_seen": "2026-11-01T00:00:00+00:00",
            "escalated": False,
        }
        return Finding(**fields | overrides)

    return make
