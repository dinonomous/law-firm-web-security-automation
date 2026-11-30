from collections.abc import Callable, Mapping, Sequence

import httpx
import pytest

from sentinel.config import Asset
from sentinel.engine.identities import Identity
from sentinel.engine.verify import (
    Confidence,
    Recipe,
    Request,
    confidence,
    execute,
    oracle,
    replay,
    resolve,
)
from sentinel.safety import http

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
def test_confidence(reproduced: bool, cap: Confidence, expected: Confidence) -> None:
    assert confidence(reproduced, cap) == expected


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


@oracle("test-status-200")
def _status_200(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    return "got 200" if responses[-1].status_code == 200 else None


@pytest.mark.parametrize(
    ("recipe", "status", "outcome", "reason"),
    [
        (
            Recipe(requests=[Request(path="/")], oracle="test-status-200"),
            200,
            "still-vulnerable",
            "got 200",
        ),
        (
            Recipe(requests=[Request(path="/")], oracle="test-status-200"),
            404,
            "fixed",
            "oracle did not fire",
        ),
        # Anything that stops the replay from running proves nothing.
        (
            Recipe(
                requests=[Request(path="/")], oracle="test-status-200", replay_limit="one-time id"
            ),
            200,
            "not-retested",
            "one-time id",
        ),
        (
            Recipe(requests=[Request(path="/")], oracle="gone"),
            200,
            "not-retested",
            "not in this build",
        ),
        (
            Recipe(requests=[Request(path="/", role="admin")], oracle="test-status-200"),
            200,
            "not-retested",
            "identity value unavailable: admin",
        ),
        (
            Recipe(requests=[Request(path="/b/{{customer_b.email}}")], oracle="test-status-200"),
            200,
            "not-retested",
            "customer_b.email",
        ),
        (
            Recipe(requests=[Request(method="POST", path="/x")], oracle="test-status-200"),
            200,
            "not-retested",
            "Refused",
        ),
        (
            Recipe(requests=[Request(path="/{{nope}}")], oracle="test-status-200"),
            200,
            "not-retested",
            "ValueError",
        ),
    ],
)
def test_replay_outcomes(
    recipe: Recipe, status: int, outcome: str, reason: str, make_asset: Callable[..., Asset]
) -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(status))
    # Safe mode: the POST recipe is refused by the method policy, not sent.
    client = http.client(make_asset(), active=False, run_id="r", transport=transport)
    got, why = replay(client, IDENTITIES, recipe)
    assert got == outcome
    assert reason in why


def test_replay_unreachable_target_is_not_retested(make_asset: Callable[..., Asset]) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    client = http.client(
        make_asset(), active=False, run_id="r", transport=httpx.MockTransport(down)
    )
    recipe = Recipe(requests=[Request(path="/")], oracle="test-status-200")
    assert replay(client, IDENTITIES, recipe) == (
        "not-retested",
        "replay could not run: ConnectError",
    )
