from collections.abc import Callable

import httpx
import pytest

from sentinel.checks.a02_misconfig import header_weak, security_headers
from sentinel.registry import Context
from sentinel.score import cvss


def _response(status: int = 200, text: str = "", **headers: str) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/api/x")
    return httpx.Response(status, text=text, headers=headers, request=request)


@pytest.mark.parametrize(
    ("header", "headers", "fires"),
    [
        ("content-security-policy", {}, True),
        ("content-security-policy", {"content-security-policy": "default-src 'self'"}, False),
        ("x-content-type-options", {"x-content-type-options": "nosniff"}, False),
        ("x-content-type-options", {"x-content-type-options": "sniff-away"}, True),
        ("x-frame-options", {"x-frame-options": "SAMEORIGIN"}, False),
        ("x-frame-options", {"content-security-policy": "frame-ancestors 'none'"}, False),
        ("x-frame-options", {"x-frame-options": "ALLOW-FROM https://a.test"}, True),
        ("x-frame-options", {}, True),
        ("referrer-policy", {"referrer-policy": "strict-origin-when-cross-origin"}, False),
        ("referrer-policy", {"referrer-policy": "no-referrer, unsafe-url"}, True),
        ("permissions-policy", {"feature-policy": "payment 'self'"}, True),
        ("permissions-policy", {"permissions-policy": "camera=()"}, False),
        ("strict-transport-security", {"strict-transport-security": "max-age=0"}, True),
        ("strict-transport-security", {"strict-transport-security": "max-age=31536000"}, False),
    ],
)
def test_header_oracle(header: str, headers: dict[str, str], fires: bool) -> None:
    assert (header_weak([_response(**headers)], {"header": header}) is not None) is fires


def test_headers_one_finding_per_header_and_hsts_note(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(200, headers={"x-content-type-options": "nosniff"}))
    found = {c.location.parameter for c in security_headers(ctx)}
    assert found == {
        "content-security-policy",
        "permissions-policy",
        "referrer-policy",
        "x-frame-options",
    }
    assert ctx.notes == ["strict-transport-security: not applicable over http"]


def test_each_header_scored_on_its_own_vector(make_context: Callable[..., Context]) -> None:
    candidates = security_headers(make_context(lambda r: httpx.Response(200)))
    severity = {c.location.parameter: cvss(c.cvss_vector or "")[1] for c in candidates}
    assert severity == {
        "content-security-policy": "Medium",
        "x-frame-options": "Medium",
        "x-content-type-options": "Low",
        "referrer-policy": "Low",
        "permissions-policy": "Low",
    }
