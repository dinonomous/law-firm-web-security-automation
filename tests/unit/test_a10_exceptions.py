from collections.abc import Callable

import httpx
import pytest

from sentinel.checks.a10_exceptions import error_handling, error_leak
from sentinel.engine.registry import Context

JUICE_500 = (
    "<title>Error: Unexpected path: /api/x</title><h1>OWASP Juice Shop (Express ^4.22.1)</h1>"
    "<li>at /juice-shop/build/routes/angular.js:18:18</li>"
)
NGINX_404 = "<html><center><h1>404 Not Found</h1></center><hr><center>nginx/1.30.8</center>"


def _response(status: int = 200, text: str = "", **headers: str) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/api/x")
    return httpx.Response(status, text=text, headers=headers, request=request)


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


def test_error_handling_one_finding_per_prefix(make_context: Callable[..., Context]) -> None:
    def portal(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith(("/api/", "/rest/")):
            return httpx.Response(500, text=JUICE_500)
        return httpx.Response(200, text="<html>shell</html>")

    candidates = list(error_handling(make_context(portal)))
    assert [c.location.route for c in candidates] == ["/api/*", "/rest/*"]
    assert {c.location.method for c in candidates} == {"*"}
    rest = candidates[1]
    assert [r.method for r in rest.recipe.requests] == ["GET", "POST", "POST", "POST"]
    assert all("sentinel-" not in r.path or "{{random}}" in r.path for r in rest.recipe.requests)


def test_error_handling_silent_on_plain_404_site(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(404, text=NGINX_404),
        login_path=None,
        register_path=None,
        self_register=False,
    )
    assert list(error_handling(ctx)) == []
