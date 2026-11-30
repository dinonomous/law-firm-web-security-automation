from collections.abc import Callable

import httpx
import pytest

from sentinel.checks.a06_insecure_design import (
    captcha_replay,
    captcha_replay_accepted,
    negative_qty,
    negative_quantity,
)
from sentinel.engine.identities import Identity
from sentinel.engine.registry import Context

CUSTOMER_A = Identity("customer_a", token="t", attrs={"basket_id": "1"})


def _basket(quantity: int | None) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/rest/basket/1")
    products = [] if quantity is None else [{"BasketItem": {"quantity": quantity}}]
    return httpx.Response(
        200, json={"status": "success", "data": {"id": 1, "Products": products}}, request=request
    )


def _feedback(status: int) -> httpx.Response:
    request = httpx.Request("POST", "http://x.test/api/Feedbacks")
    return httpx.Response(status, json={"status": "success"}, request=request)


# --- negative-quantity oracle -----------------------------------------------------------
@pytest.mark.parametrize(
    ("basket", "fires"),
    [
        (_basket(-1), True),
        (_basket(3), False),
        (_basket(None), False),
    ],
)
def test_negative_quantity_oracle(basket: httpx.Response, fires: bool) -> None:
    # The POST response is ignored by the oracle; only the read-back basket matters.
    assert (negative_quantity([_feedback(200), basket], {}) is not None) is fires


# --- captcha-replay oracle --------------------------------------------------------------
@pytest.mark.parametrize(
    ("statuses", "fires"),
    [
        ((201, 201), True),  # same captcha accepted twice
        ((201, 401), False),  # second submission rejected -> single-use
        ((401, 401), False),
    ],
)
def test_captcha_replay_oracle(statuses: tuple[int, ...], fires: bool) -> None:
    responses = [_feedback(s) for s in statuses]
    assert (captcha_replay_accepted(responses, {}) is not None) is fires


# --- check functions --------------------------------------------------------------------
def test_negative_qty_check_reads_back_basket(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/BasketItems":
            return httpx.Response(200, json={"status": "success", "data": {"quantity": -1}})
        if request.url.path.startswith("/rest/basket/"):
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"id": 1, "Products": [{"BasketItem": {"quantity": -1}}]},
                },
            )
        return httpx.Response(404)

    ctx = make_context(handler, identities={"customer_a": CUSTOMER_A}, active=True)
    [c] = list(negative_qty(ctx))
    assert c.location.route == "/api/BasketItems"
    assert c.location.parameter == "quantity"

    def clean(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/rest/basket/"):
            return httpx.Response(
                200, json={"status": "success", "data": {"id": 1, "Products": []}}
            )
        return httpx.Response(400, text="quantity must be positive")

    ctx2 = make_context(clean, identities={"customer_a": CUSTOMER_A}, active=True)
    assert list(negative_qty(ctx2)) == []


def test_captcha_replay_check_fires_when_reusable(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/captcha":
            return httpx.Response(200, json={"captchaId": 0, "captcha": "1+1", "answer": "2"})
        if request.url.path == "/api/Feedbacks":
            return httpx.Response(201, json={"status": "success", "data": {"id": 1}})
        return httpx.Response(404)

    ctx = make_context(handler, active=True)
    [c] = list(captcha_replay(ctx))
    assert c.location.route == "/api/Feedbacks"
    assert c.location.parameter == "captcha"
    # The recipe bakes in this run's CAPTCHA id: a later replay must not pass for a fix.
    assert c.recipe.replay_limit

    posts = iter([201, 401])  # the control is single-use: only the first post succeeds

    def single_use(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/captcha":
            return httpx.Response(200, json={"captchaId": 0, "captcha": "1+1", "answer": "2"})
        return httpx.Response(next(posts), text="used")

    ctx2 = make_context(single_use, active=True)
    assert list(captcha_replay(ctx2)) == []
