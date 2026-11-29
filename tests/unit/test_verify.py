from collections.abc import Callable

import httpx
import pytest

from sentinel import http
from sentinel.config import Asset
from sentinel.identities import Identity
from sentinel.verify import Recipe, Request, confidence, execute, resolve

IDENTITIES = {
    "anonymous": Identity("anonymous"),
    "customer_b": Identity("customer_b", "tok-b", {"basket_id": "8"}),
}


@pytest.mark.parametrize(
    ("reproduced", "cap", "expected"),
    [
        (True, "certain", "certain"),
        (False, "certain", "firm"),
        (True, "firm", "firm"),
        (False, "firm", "firm"),
        (True, "tentative", "tentative"),
        (False, "tentative", "tentative"),
    ],
)
def test_confidence(reproduced: bool, cap: str, expected: str) -> None:
    assert confidence(reproduced, cap) == expected  # type: ignore[arg-type]


def test_placeholders_resolved_at_replay_time() -> None:
    first = resolve("/api/sentinel-{{random}}", IDENTITIES)
    second = resolve("/api/sentinel-{{random}}", IDENTITIES)
    assert first != second
    assert resolve("/rest/basket/{{customer_b.basket_id}}", IDENTITIES) == "/rest/basket/8"
    assert resolve('{"e":"{{pad:5}}"}', IDENTITIES) == '{"e":"AAAAA"}'
    assert resolve('{"email":"x"}', IDENTITIES) == '{"email":"x"}'
    with pytest.raises(ValueError, match="unknown placeholder"):
        resolve("{{nope}}", IDENTITIES)
    with pytest.raises(KeyError):
        resolve("{{admin.basket_id}}", IDENTITIES)


def test_execute_sends_role_auth_and_body(make_asset: Callable[..., Asset]) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    client = http.client(
        make_asset(), active=False, run_id="r", transport=httpx.MockTransport(handler)
    )
    recipe = Recipe(
        requests=[
            Request(path="/rest/basket/{{customer_b.basket_id}}", role="customer_b"),
            Request(
                method="POST",
                path="/rest/user/login",
                body='{"email":',
                content_type="application/json",
            ),
        ],
        oracle="unused",
    )
    execute(client, IDENTITIES, recipe)
    assert seen[0].url.path == "/rest/basket/8"
    assert seen[0].headers["Authorization"] == "Bearer tok-b"
    assert "authorization" not in seen[1].headers
    assert seen[1].content == b'{"email":'
    assert seen[1].headers["Content-Type"] == "application/json"
