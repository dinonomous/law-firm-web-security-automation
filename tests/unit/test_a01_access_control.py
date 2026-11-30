from collections.abc import Callable

import httpx
import pytest

from sentinel.checks.a01_access_control import (
    CORS_CREDENTIALED,
    CORS_WILDCARD,
    access_bypass,
    access_matrix,
    cors,
    cors_open,
    idor,
    idor_read,
    mass_assign,
    mass_assignment,
)
from sentinel.engine.identities import Identity
from sentinel.engine.registry import Context


def _resp(
    status: int, *, content: bytes = b"", headers: dict[str, str] | None = None
) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/")
    return httpx.Response(status, content=content, headers=headers or {}, request=request)


def _json_resp(status: int, payload: object) -> httpx.Response:
    request = httpx.Request("POST", "http://x.test/")
    return httpx.Response(status, json=payload, request=request)


# --- access-bypass oracle ---------------------------------------------------------------
@pytest.mark.parametrize(
    ("role", "denied", "fires"),
    [
        (_resp(200, content=b"users"), _resp(401, content=b"denied"), True),  # bypass
        (_resp(403, content=b"nope"), _resp(401, content=b"denied"), False),  # role denied
        (_resp(200, content=b"same"), _resp(200, content=b"same"), False),  # public, no escalation
    ],
)
def test_access_bypass_oracle(role: httpx.Response, denied: httpx.Response, fires: bool) -> None:
    assert (access_bypass([role, denied], {"role": "customer_a"}) is not None) is fires


# --- idor-read oracle -------------------------------------------------------------------
B = b'{"id":7}'
A = b'{"id":6}'


@pytest.mark.parametrize(
    ("responses", "fires"),
    [
        ([_resp(200, content=B), _resp(200, content=B), _resp(200, content=A), _resp(401)], True),
        # A's view of B differs from B's own view -> not B's object
        (
            [_resp(200, content=B), _resp(200, content=b"x"), _resp(200, content=A), _resp(401)],
            False,
        ),
        # A's view of B equals A's own object -> indistinguishable
        ([_resp(200, content=B), _resp(200, content=B), _resp(200, content=B), _resp(401)], False),
        # the object is anonymously readable -> not an access-control failure
        (
            [
                _resp(200, content=B),
                _resp(200, content=B),
                _resp(200, content=A),
                _resp(200, content=B),
            ],
            False,
        ),
    ],
)
def test_idor_oracle(responses: list[httpx.Response], fires: bool) -> None:
    assert (idor_read(responses, {}) is not None) is fires


# --- mass-assignment oracle -------------------------------------------------------------
@pytest.mark.parametrize(
    ("resp", "fires"),
    [
        (_json_resp(201, {"data": {"role": "admin"}}), True),
        (_json_resp(201, {"data": {"role": "customer"}}), False),
        (_json_resp(401, {"error": "nope"}), False),
    ],
)
def test_mass_assignment_oracle(resp: httpx.Response, fires: bool) -> None:
    assert (mass_assignment([resp], {"role": "admin"}) is not None) is fires


# --- cors-open oracle -------------------------------------------------------------------
@pytest.mark.parametrize(
    ("headers", "fires"),
    [
        ({"access-control-allow-origin": "*"}, True),
        (
            {
                "access-control-allow-origin": "https://a.test",
                "access-control-allow-credentials": "true",
            },
            True,
        ),
        ({"content-type": "text/html"}, False),
    ],
)
def test_cors_oracle(headers: dict[str, str], fires: bool) -> None:
    assert (cors_open([_resp(200, headers=headers)], {}) is not None) is fires


# --- check functions --------------------------------------------------------------------
def test_access_matrix_fires_on_bypass_not_on_denied(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        authed = "authorization" in request.headers
        path = request.url.path
        if path in ("/api/Users", "/rest/user/authentication-details"):
            return (
                httpx.Response(200, json={"data": [{"x": 1}]})
                if authed
                else httpx.Response(401, text="no")
            )
        if path == "/rest/order-history/orders":
            return httpx.Response(403, text='{"error":"Malicious activity detected"}')
        return httpx.Response(404)

    ids = {"anonymous": Identity("anonymous"), "customer_a": Identity("customer_a", token="t")}
    ctx = make_context(handler, identities=ids, profile="juice-shop")
    found = {(c.location.method, c.location.route) for c in access_matrix(ctx)}
    # The two admin-only list endpoints bypass; the properly protected one (403) does not.
    assert found == {("GET", "/api/Users"), ("GET", "/rest/user/authentication-details")}


def test_cors_wildcard_is_low_credentialed_is_high(make_context: Callable[..., Context]) -> None:
    wildcard = make_context(
        lambda r: httpx.Response(200, headers={"access-control-allow-origin": "*"})
    )
    [c] = list(cors(wildcard))
    assert c.cvss_vector == CORS_WILDCARD
    reflected = make_context(
        lambda r: httpx.Response(
            200,
            headers={
                "access-control-allow-origin": "https://evil.test",
                "access-control-allow-credentials": "true",
            },
        )
    )
    [c2] = list(cors(reflected))
    assert c2.cvss_vector == CORS_CREDENTIALED
    silent = make_context(lambda r: httpx.Response(200))
    assert list(cors(silent)) == []


def test_mass_assign_fires_when_role_echoed(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/Users":
            return httpx.Response(201, json={"status": "success", "data": {"role": "admin"}})
        return httpx.Response(404)

    ctx = make_context(handler, active=True)
    [c] = list(mass_assign(ctx))
    assert c.location.route == "/api/Users"
    assert c.location.parameter == "role"

    customer = make_context(
        lambda r: httpx.Response(201, json={"data": {"role": "customer"}}), active=True
    )
    assert list(mass_assign(customer)) == []


def test_idor_fires_cross_user(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "authorization" not in request.headers:
            return httpx.Response(401, text="no auth")
        bid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, content=f'{{"id":{bid},"Products":[]}}'.encode())

    ids = {
        "anonymous": Identity("anonymous"),
        "customer_a": Identity("customer_a", token="ta", attrs={"basket_id": "6"}),
        "customer_b": Identity("customer_b", token="tb", attrs={"basket_id": "7"}),
    }
    ctx = make_context(handler, identities=ids, profile="juice-shop")
    [c] = list(idor(ctx))
    assert c.location.route == "/rest/basket/{id}"

    # When every basket returns the same body, A's view of B is indistinguishable from A's own.
    same = make_context(
        lambda r: (
            httpx.Response(200, content=b"same")
            if "authorization" in r.headers
            else httpx.Response(401)
        ),
        identities=ids,
        profile="juice-shop",
    )
    assert list(idor(same)) == []
