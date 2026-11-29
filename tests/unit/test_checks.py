from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from sentinel import http
from sentinel.checks.a02_misconfig import header_weak, security_headers
from sentinel.checks.a10_exceptions import error_handling, error_leak
from sentinel.config import Asset
from sentinel.discovery import Baseline, Surface
from sentinel.identities import Identity
from sentinel.registry import Context, load_checks

JUICE_500 = (
    "<title>Error: Unexpected path: /api/x</title><h1>OWASP Juice Shop (Express ^4.22.1)</h1>"
    "<li>at /juice-shop/build/routes/angular.js:18:18</li>"
)
NGINX_404 = "<html><center><h1>404 Not Found</h1></center><hr><center>nginx/1.30.8</center>"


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


@pytest.mark.parametrize(
    ("status", "text", "fires"),
    [
        (500, JUICE_500, True),
        (
            413,
            "PayloadTooLargeError<li>at readStream (/app/node_modules/raw-body/index.js:1:2)",
            True,
        ),
        (500, "Internal Server Error", False),
        (404, NGINX_404, False),  # a version banner on a 4xx is not an unhandled error
        (405, NGINX_404.replace("404 Not Found", "405 Not Allowed"), False),
        (200, JUICE_500, False),
        (500, 'Traceback (most recent call last):\n  File "/app/views.py", line 12', True),
        (502, "<hr>Apache Tomcat/9.0.1", True),
    ],
)
def test_error_leak_oracle(status: int, text: str, fires: bool) -> None:
    assert (error_leak([_response(status, text)], {}) is not None) is fires


def _ctx(
    make_asset: Callable[..., Asset],
    handler: Callable[[httpx.Request], httpx.Response],
    **asset: object,
) -> Context:
    target = make_asset(**asset)
    client = http.client(target, active=False, run_id="r", transport=httpx.MockTransport(handler))
    not_found = {p: Baseline(500, None, True) for p in ("/", "/api/", "/rest/")}
    anonymous = {"anonymous": Identity("anonymous")}
    return Context(target, client, anonymous, Surface((), not_found), False, Path("config"))


def test_headers_one_finding_per_header_and_hsts_note(make_asset: Callable[..., Asset]) -> None:
    ctx = _ctx(
        make_asset, lambda r: httpx.Response(200, headers={"x-content-type-options": "nosniff"})
    )
    found = {c.location.parameter for c in security_headers(ctx)}
    assert found == {
        "content-security-policy",
        "permissions-policy",
        "referrer-policy",
        "x-frame-options",
    }
    assert ctx.notes == ["strict-transport-security: not applicable over http"]


def test_error_handling_one_finding_per_prefix(make_asset: Callable[..., Asset]) -> None:
    def portal(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith(("/api/", "/rest/")):
            return httpx.Response(500, text=JUICE_500)
        return httpx.Response(200, text="<html>shell</html>")

    candidates = list(error_handling(_ctx(make_asset, portal)))
    assert [c.location.route for c in candidates] == ["/api/*", "/rest/*"]
    assert {c.location.method for c in candidates} == {"*"}
    rest = candidates[1]
    assert [r.method for r in rest.recipe.requests] == ["GET", "POST", "POST", "POST"]
    assert all("sentinel-" not in r.path or "{{random}}" in r.path for r in rest.recipe.requests)


def test_error_handling_silent_on_plain_404_site(make_asset: Callable[..., Asset]) -> None:
    ctx = _ctx(
        make_asset,
        lambda r: httpx.Response(404, text=NGINX_404),
        login_path=None,
        register_path=None,
        self_register=False,
    )
    assert list(error_handling(ctx)) == []


def test_check_modules_auto_discovered() -> None:
    assert {"A02-HEADERS", "A10-ERROR-HANDLING"} <= set(load_checks())
