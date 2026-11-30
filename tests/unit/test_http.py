import time
from collections.abc import Callable

import httpx
import pytest

from sentinel.config import Asset
from sentinel.safety import http
from sentinel.safety.scope import OutOfScope

DESIGNATED = {"/rest/user/login", "/api/Users"}


@pytest.mark.parametrize(
    ("method", "path", "writes", "allowed"),
    [
        ("GET", "/anything", False, True),
        ("HEAD", "/anything", False, True),
        ("OPTIONS", "/anything", False, True),
        ("POST", "/rest/user/login", False, True),
        ("POST", "/api/Users", False, True),
        ("POST", "/api/Feedbacks", False, False),
        ("PUT", "/api/Users", False, False),
        ("POST", "/api/Feedbacks", True, True),
        ("PATCH", "/api/Feedbacks", True, True),
        ("DELETE", "/api/Feedbacks", True, False),
        ("DELETE", "/rest/user/login", True, False),
    ],
)
def test_method_policy(method: str, path: str, writes: bool, allowed: bool) -> None:
    assert http.method_allowed(method, path, DESIGNATED, writes) is allowed


Handler = Callable[[httpx.Request], httpx.Response]


def _client(asset: Asset, handler: Handler, active: bool = False) -> httpx.Client:
    return http.client(asset, active=active, run_id="run-1", transport=httpx.MockTransport(handler))


def test_redirect_to_out_of_scope_host_is_never_sent(make_asset: Callable[..., Asset]) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "http://evil.example/steal"})

    with pytest.raises(OutOfScope):
        _client(make_asset(), handler).get("/")
    assert seen == ["http://portal.test/"]


def test_absolute_out_of_scope_url_refused(make_asset: Callable[..., Asset]) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    client = _client(make_asset(), handler)
    for url in ("http://portal.test:8443/", "http://portal.test@evil.example/"):
        with pytest.raises(OutOfScope):
            client.get(url)
    assert seen == []


def test_two_key_active_mode(make_asset: Callable[..., Asset]) -> None:
    ok = lambda r: httpx.Response(201)  # noqa: E731
    with pytest.raises(http.Refused):
        _client(make_asset(), ok, active=False).post("/api/Feedbacks", json={})
    with pytest.raises(http.Refused):
        _client(make_asset(allow_active=False), ok, active=True).post("/api/Feedbacks", json={})
    assert _client(make_asset(), ok, active=True).post("/api/Feedbacks", json={}).status_code == 201
    with pytest.raises(http.Refused):
        _client(make_asset(), ok, active=True).delete("/api/Feedbacks/1")


def test_registration_designated_only_when_self_register(make_asset: Callable[..., Asset]) -> None:
    ok = lambda r: httpx.Response(201)  # noqa: E731
    assert _client(make_asset(), ok).post("/api/Users", json={}).status_code == 201
    with pytest.raises(http.Refused):
        _client(make_asset(self_register=False), ok).post("/api/Users", json={})


def test_budget_exhaustion(make_asset: Callable[..., Asset]) -> None:
    client = _client(make_asset(request_budget=2), lambda r: httpx.Response(200))
    client.get("/")
    client.get("/")
    with pytest.raises(http.Refused, match="budget"):
        client.get("/")


def test_rate_limit_spaces_requests(make_asset: Callable[..., Asset]) -> None:
    client = _client(make_asset(rate_limit_rps=20), lambda r: httpx.Response(200))
    start = time.monotonic()
    for _ in range(3):
        client.get("/")
    assert time.monotonic() - start >= 0.09


def test_run_headers_and_no_cookie_persistence(make_asset: Callable[..., Asset]) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, headers={"Set-Cookie": "token=abc; Path=/"})

    client = _client(make_asset(), handler)
    client.get("/")
    client.get("/")
    assert seen[1].headers["User-Agent"].startswith("sentinel/")
    assert seen[1].headers["X-Sentinel-Run"] == "run-1"
    assert "cookie" not in seen[1].headers


def test_every_exchange_carries_sanitized_evidence(make_asset: Callable[..., Asset]) -> None:
    client = _client(make_asset(), lambda r: httpx.Response(200, json={"password": "hunter2"}))
    response = client.post("/rest/user/login", json={"email": "a@b.example", "password": "pw"})
    exchange = http.evidence_of(response)
    assert exchange.status == 200
    assert "hunter2" not in exchange.response_body
    assert "a@b.example" not in exchange.request_body
