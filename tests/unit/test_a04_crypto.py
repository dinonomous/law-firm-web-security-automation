import base64
import json
from collections.abc import Callable

import httpx

from sentinel.checks.a04_crypto import (
    SENSITIVE_ANON,
    SENSITIVE_AUTH,
    bearer_token,
    decode_jwt,
    secret_keys,
    sensitive_data,
    sensitive_field,
    token_analysis,
    token_weak,
)
from sentinel.engine.discovery import Baseline, Surface
from sentinel.engine.identities import Identity
from sentinel.engine.registry import Context


def _jwt(payload: dict[str, object], header: dict[str, object] | None = None) -> str:
    # Built at runtime so no literal token string lands in the repo.
    header = header or {"alg": "RS256", "typ": "JWT"}

    def enc(data: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{enc(header)}.{enc(payload)}.sig"


def _authed(jwt: str) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/", headers={"Authorization": f"Bearer {jwt}"})
    return httpx.Response(200, request=request)


def test_decode_jwt_roundtrip_and_garbage() -> None:
    decoded = decode_jwt(_jwt({"data": {"id": 1}}))
    assert decoded is not None
    assert decoded[1] == {"data": {"id": 1}}
    assert decode_jwt("not-a-jwt") is None
    assert decode_jwt("a.b.c") is None


def test_secret_keys_skips_empty_and_masked() -> None:
    body = {"data": {"password": "deadbeefcafe", "totpSecret": "", "deluxeToken": "ab12"}}
    assert secret_keys(body) == ["deluxeToken", "password"]
    assert secret_keys({"password": "****************"}) == []
    assert secret_keys({"role": "customer"}) == []


def test_token_weak_claims_fires_only_on_exposed_secret() -> None:
    leaky = _authed(_jwt({"data": {"password": "9283f1b2e966"}}))
    clean = _authed(_jwt({"data": {"role": "customer"}, "exp": 99}))
    assert token_weak([leaky], {"aspect": "claims"}) is not None
    assert token_weak([clean], {"aspect": "claims"}) is None


def test_token_weak_algorithm_flags_only_none() -> None:
    none_alg = _authed(_jwt({"data": {}}, header={"alg": "none"}))
    rs256 = _authed(_jwt({"data": {}}, header={"alg": "RS256"}))
    assert token_weak([none_alg], {"aspect": "algorithm"}) is not None
    assert token_weak([rs256], {"aspect": "algorithm"}) is None


def test_token_weak_without_bearer_is_silent() -> None:
    bare = httpx.Response(200, request=httpx.Request("GET", "http://x.test/"))
    assert bearer_token(bare) is None
    assert token_weak([bare], {"aspect": "claims"}) is None


def test_token_analysis_reports_claims_for_portal(make_context: Callable[..., Context]) -> None:
    jwt = _jwt({"data": {"password": "9283f1b2e966", "role": "customer"}})
    ctx = make_context(
        lambda r: httpx.Response(200, text="shell"),
        identities={
            "anonymous": Identity("anonymous"),
            "customer_a": Identity("customer_a", token=jwt),
        },
    )
    candidates = list(token_analysis(ctx))
    assert [c.location.parameter for c in candidates] == ["claims"]
    assert candidates[0].location.route == "/rest/user/login"
    assert "password" in candidates[0].signal
    assert ctx.notes == ["token expiry reported by A07-SESSION"]


def test_sensitive_field_oracle() -> None:
    def resp(body: str, status: int = 200, ctype: str = "application/json") -> httpx.Response:
        request = httpx.Request("GET", "http://x.test/rest/memories")
        return httpx.Response(status, text=body, headers={"content-type": ctype}, request=request)

    stored = resp('{"data":[{"User":{"password":"9283f1b2e966"}}]}')
    masked = resp('{"data":{"password":"****************"}}')
    html = resp("<html>pass</html>", ctype="text/html")
    # Identical stored value across both probes -> stable -> fires.
    assert sensitive_field([stored, stored], {}) is not None
    assert sensitive_field([masked, masked], {}) is None
    # Any non-JSON / non-success probe aborts the comparison.
    assert sensitive_field([stored, html], {}) is None
    assert sensitive_field([stored, resp("{}", status=404)], {}) is None


def test_sensitive_field_ignores_per_request_secret() -> None:
    def resp(secret: str) -> httpx.Response:
        request = httpx.Request("GET", "http://x.test/rest/2fa/status")
        body = f'{{"secret":"{secret}"}}'
        return httpx.Response(
            200, text=body, headers={"content-type": "application/json"}, request=request
        )

    # A fresh enrolment secret each call (differs between probes) must not be flagged.
    assert sensitive_field([resp("AAAA1111"), resp("BBBB2222")], {}) is None


def _surface(*routes: str) -> Surface:
    return Surface(routes, {p: Baseline(404, None, False) for p in ("/", "/api/", "/rest/")})


def test_sensitive_data_finds_leaky_route(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/memories":
            body = '{"data":[{"User":{"password":"9283f1b2e966","deluxeToken":"ab12"}}]}'
            return httpx.Response(200, text=body, headers={"content-type": "application/json"})
        return httpx.Response(200, text='{"ok":true}', headers={"content-type": "application/json"})

    ctx = make_context(
        handler,
        surface=_surface("/rest/memories", "/api/Products"),
        identities={
            "anonymous": Identity("anonymous"),
            "customer_a": Identity("customer_a", token="t"),
        },
    )
    found = list(sensitive_data(ctx))
    assert [c.location.route for c in found] == ["/rest/memories"]
    assert "password" in found[0].signal
    # Reachable anonymously here, so the anonymous (PR:N) vector is used.
    assert found[0].cvss_vector == SENSITIVE_ANON


def test_sensitive_data_falls_back_to_auth_role(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if not request.headers.get("authorization"):
            return httpx.Response(401, text="no auth")
        body = '{"data":[{"deluxeToken":"ab12"}]}'
        return httpx.Response(200, text=body, headers={"content-type": "application/json"})

    ctx = make_context(
        handler,
        surface=_surface("/api/Users"),
        identities={
            "anonymous": Identity("anonymous"),
            "customer_a": Identity("customer_a", token="t"),
        },
    )
    found = list(sensitive_data(ctx))
    assert [c.location.route for c in found] == ["/api/Users"]
    assert found[0].cvss_vector == SENSITIVE_AUTH  # needed auth, so PR:L


def test_sensitive_data_silent_when_clean(make_context: Callable[..., Context]) -> None:
    clean = '{"id":1,"name":"apple"}'
    ctx = make_context(
        lambda r: httpx.Response(200, text=clean, headers={"content-type": "application/json"}),
        surface=_surface("/api/Products"),
        identities={
            "anonymous": Identity("anonymous"),
            "customer_a": Identity("customer_a", token="t"),
        },
    )
    assert list(sensitive_data(ctx)) == []
