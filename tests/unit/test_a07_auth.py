import base64
import json
from collections.abc import Callable

import httpx

from sentinel.checks.a07_auth import (
    no_expiry,
    no_lockout,
    rate_limit,
    register_enum,
    session_expiry,
    user_enum,
    weak_accepted,
    weak_password,
)
from sentinel.engine.identities import Identity
from sentinel.engine.registry import Context


def _jwt(payload: dict[str, object]) -> str:
    def enc(data: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{enc({'alg': 'RS256'})}.{enc(payload)}.sig"


def _resp(status: int, text: str = "", **headers: str) -> httpx.Response:
    request = httpx.Request("POST", "http://x.test/rest/user/login")
    return httpx.Response(status, text=text, headers=headers, request=request)


def _authed(jwt: str) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/", headers={"Authorization": f"Bearer {jwt}"})
    return httpx.Response(200, request=request)


def _custa(**attrs: str) -> dict[str, Identity]:
    token = attrs.pop("token", None)
    return {
        "anonymous": Identity("anonymous"),
        "customer_a": Identity(
            "customer_a", token=token, attrs={"email": "known@sentinel.test"} | attrs
        ),
    }


# --- oracles ---------------------------------------------------------------


def test_no_lockout_oracle() -> None:
    assert no_lockout([_resp(401) for _ in range(15)], {}) is not None
    assert no_lockout([_resp(429)] + [_resp(401)] * 14, {}) is None  # rate limiting present
    assert no_lockout([_resp(401, "too many attempts")], {}) is None
    assert no_lockout([_resp(401, **{"retry-after": "30"})], {}) is None
    assert no_lockout([_resp(400)], {}) is None  # login not exercised


def test_register_enum_oracle() -> None:
    assert register_enum([_resp(400, "email must be unique"), _resp(201)], {}) is not None
    assert register_enum([_resp(400), _resp(400)], {}) is None
    assert register_enum([_resp(201), _resp(201)], {}) is None


def test_no_expiry_oracle() -> None:
    assert no_expiry([_authed(_jwt({"data": {}, "iat": 1}))], {}) is not None
    assert no_expiry([_authed(_jwt({"data": {}, "exp": 999}))], {}) is None
    assert (
        no_expiry([httpx.Response(200, request=httpx.Request("GET", "http://x.test/"))], {}) is None
    )


def test_weak_accepted_oracle() -> None:
    assert weak_accepted([_resp(201)], {}) is not None
    assert weak_accepted([_resp(400, "password too weak")], {}) is None


# --- checks ----------------------------------------------------------------


def test_rate_limit_fires_when_all_attempts_rejected(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(401, text="Invalid"), identities=_custa())
    found = list(rate_limit(ctx))
    assert len(found) == 1
    assert len(found[0].evidence) == 15
    assert found[0].location.route == "/rest/user/login"


def test_rate_limit_silent_when_locked(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(429, text="slow down"), identities=_custa())
    assert list(rate_limit(ctx)) == []


def test_user_enum_fires_on_registration_differential(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if request.url.path == "/api/Users":
            if "known@sentinel.test" in body:
                return httpx.Response(400, text="email must be unique")
            return httpx.Response(201, text='{"status":"success"}')
        return httpx.Response(401, text="Invalid email or password.")  # login control

    ctx = make_context(handler, identities=_custa())
    found = list(user_enum(ctx))
    assert len(found) == 1
    assert found[0].location.parameter == "email"
    assert ctx.notes == ["login negative control: flow does not leak existence"]


def test_user_enum_skips_without_self_register(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(200), identities=_custa(), self_register=False, register_path=None
    )
    assert list(user_enum(ctx)) == []


def test_session_fires_on_token_without_exp(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(200, text="shell"),
        identities=_custa(token=_jwt({"data": {}, "iat": 1})),
    )
    found = list(session_expiry(ctx))
    assert len(found) == 1
    assert found[0].location.route == "/rest/user/login"


def test_session_silent_when_token_has_exp(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(200, text="shell"),
        identities=_custa(token=_jwt({"data": {}, "exp": 999})),
    )
    assert list(session_expiry(ctx)) == []


def test_weak_password_fires_when_accepted(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(201, text='{"status":"success"}'), identities=_custa(), active=True
    )
    found = list(weak_password(ctx))
    assert len(found) == 1
    assert found[0].location.route == "/api/Users"


def test_weak_password_silent_when_rejected(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(400, text="password too short"), identities=_custa(), active=True
    )
    assert list(weak_password(ctx)) == []
