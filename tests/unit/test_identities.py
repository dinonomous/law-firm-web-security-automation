import json
from collections.abc import Callable

import httpx

from sentinel.config import Asset
from sentinel.engine.identities import Identity, auth_headers, provision
from sentinel.safety import http


def _juice_shop(fail_register: bool = False) -> tuple[httpx.MockTransport, list[dict[str, str]]]:
    registered: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if request.url.path == "/api/Users":
            if fail_register:
                return httpx.Response(400, json={"message": "nope"})
            registered.append(body)
            return httpx.Response(201, json={"status": "success"})
        known = {r["email"]: r["password"] for r in registered} | {"boss@x.test": "env-pw"}
        if known.get(body["email"]) != body["password"]:
            return httpx.Response(401, text="Invalid email or password.")
        token = f"tok-{body['email']}"
        return httpx.Response(200, json={"authentication": {"token": token, "bid": 7}})

    return httpx.MockTransport(handler), registered


def _client(asset: Asset, transport: httpx.MockTransport) -> httpx.Client:
    return http.client(asset, active=False, run_id="r1", transport=transport)


def test_self_register_customers_and_admin_from_env(make_asset: Callable[..., Asset]) -> None:
    transport, registered = _juice_shop()
    asset = make_asset(credentials_env="JS")
    env = {"JS_ADMIN_EMAIL": "boss@x.test", "JS_ADMIN_PASSWORD": "env-pw"}
    identities, unavailable = provision(_client(asset, transport), asset, "r1", env)
    assert unavailable == {}
    assert set(identities) == {"anonymous", "customer_a", "customer_b", "admin"}
    assert [r["email"] for r in registered] == [
        "sentinel-customer-a-r1@sentinel.test",
        "sentinel-customer-b-r1@sentinel.test",
    ]
    assert registered[0]["password"] != registered[1]["password"]
    assert identities["customer_b"].attrs["basket_id"] == "7"
    assert identities["anonymous"].token is None


def test_admin_unavailable_without_env(make_asset: Callable[..., Asset]) -> None:
    transport, _ = _juice_shop()
    asset = make_asset(credentials_env="JS")
    identities, unavailable = provision(_client(asset, transport), asset, "r1", {})
    assert "admin" not in identities
    assert unavailable["admin"] == "no credentials in JS_ADMIN_EMAIL / JS_ADMIN_PASSWORD"


def test_failed_registration_reason_has_no_secrets(make_asset: Callable[..., Asset]) -> None:
    transport, _ = _juice_shop(fail_register=True)
    asset = make_asset()
    _, unavailable = provision(_client(asset, transport), asset, "r1", {})
    assert unavailable["customer_a"] == "registration failed: HTTP 400"


def test_asset_without_login_has_only_anonymous(make_asset: Callable[..., Asset]) -> None:
    asset = make_asset(login_path=None, register_path=None, self_register=False)
    transport = httpx.MockTransport(lambda r: httpx.Response(500))
    identities, unavailable = provision(_client(asset, transport), asset, "r1", {})
    assert list(identities) == ["anonymous"]
    assert set(unavailable.values()) == {"asset has no login"}


def test_token_never_in_repr_and_sent_both_ways() -> None:
    identity = Identity("customer_a", "secret-token")
    assert "secret-token" not in repr(identity)
    assert auth_headers(identity) == {
        "Authorization": "Bearer secret-token",
        "Cookie": "token=secret-token",
    }
