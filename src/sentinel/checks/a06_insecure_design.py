"""A06:2025 Insecure Design - business-logic weaknesses.

Both oracles were proven against the live container before the claim is made:

* NEGATIVE-QTY    - the shop accepts a basket line item with a negative quantity, which
  drives order totals below zero (refund / free-goods abuse).
* CAPTCHA-REPLAY  - the same CAPTCHA answer is accepted more than once, so the anti-
  automation control on the feedback form does not actually stop automation.

Both bind to the juice-shop profile: they exercise that application's own write flows and
only ever touch objects owned by the scanner's identities (its basket, its feedback).

The CAPTCHA recipe carries the concrete id/answer fetched at scan time so the replay is
self-contained within the run. Juice Shop never consumes a correct answer, so the two
feedback posts both succeed on detection and again on the independent reproduction. A
later replay would send a stale id and be rejected, which would look like a fix, so the
recipe is marked `replay_limit`: only a fresh run of this check re-judges the finding.
"""

import json
from collections.abc import Iterator, Mapping, Sequence

import httpx

from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, attempt, oracle
from sentinel.safety.http import evidence_of

# Negative quantity -> negative price: a client can manipulate the order total. Integrity high.
NEGATIVE_QTY = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"  # 7.1 High
# Replayable CAPTCHA: the anti-automation control is missing. Low impact (spam / automation).
CAPTCHA_REPLAY = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"  # 2.3 Low

# Add one unit of a product with a negative quantity to the scanner's own basket, then read
# the basket back. The POST creates the line item; the GET re-confirms it persisted, so the
# reproduction still fires even though Juice Shop rejects a duplicate add of the same product.
NEGATIVE_QTY_BODY = '{"BasketId":{{customer_a.basket_id}},"ProductId":1,"quantity":-1}'


@oracle("negative-quantity")
def negative_quantity(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """The read-back basket holds a line item with a negative quantity."""
    basket = responses[-1]
    if not basket.is_success:
        return None
    try:
        payload = basket.json()
    except ValueError:
        return None
    data = payload.get("data") if isinstance(payload, dict) else None
    products = data.get("Products") if isinstance(data, dict) else None
    if not isinstance(products, list):
        return None
    for product in products:
        item = product.get("BasketItem") if isinstance(product, dict) else None
        quantity = item.get("quantity") if isinstance(item, dict) else None
        if isinstance(quantity, int) and quantity < 0:
            return f"the shop accepted a basket line item with negative quantity ({quantity})"
    return None


@oracle("captcha-replay")
def captcha_replay_accepted(
    responses: Sequence[httpx.Response], args: Mapping[str, str]
) -> str | None:
    """Two or more submissions with the same CAPTCHA answer were accepted."""
    accepted = sum(1 for r in responses if r.is_success)
    if accepted < 2:
        return None
    return (
        f"the same CAPTCHA answer was accepted {accepted} times; the control is not single-use, "
        "so it does not prevent automated submissions"
    )


@check(
    id="A06-NEGATIVE-QTY",
    owasp="A06:2025 Insecure Design",
    cwe="CWE-840",
    wstg="WSTG-BUSL-01",
    cvss_vector=NEGATIVE_QTY,
    mode="active",
    max_confidence="certain",
    title="Basket accepts negative quantity",
    impact=(
        "A shopper can put a negative quantity in the basket, pushing the order total below "
        "the real price and turning a purchase into a refund or free goods."
    ),
    remediation=(
        "Validate quantity as a positive integer server-side on add and update, and reject the "
        "request instead of storing the line item."
    ),
    profile="juice-shop",
    requires=("customer_a",),
)
def negative_qty(ctx: Context) -> Iterator[Candidate]:
    recipe = Recipe(
        requests=[
            Request(
                method="POST",
                path="/api/BasketItems",
                body=NEGATIVE_QTY_BODY,
                content_type="application/json",
                role="customer_a",
            ),
            Request(path="/rest/basket/{{customer_a.basket_id}}", role="customer_a"),
        ],
        oracle="negative-quantity",
    )
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        yield Candidate(
            Location(method="POST", route="/api/BasketItems", parameter="quantity"),
            recipe,
            signal,
            tuple(evidence_of(r) for r in responses),
        )


@check(
    id="A06-CAPTCHA-REPLAY",
    owasp="A06:2025 Insecure Design",
    cwe="CWE-799",
    wstg="WSTG-BUSL-07",
    cvss_vector=CAPTCHA_REPLAY,
    mode="active",
    max_confidence="certain",
    title="CAPTCHA answer can be replayed",
    impact=(
        "The feedback form's CAPTCHA can be solved once and reused, so it does not stop a script "
        "from submitting in bulk; any action relying on this control can be automated."
    ),
    remediation=(
        "Invalidate a CAPTCHA the moment it is answered and bind it to a single request, so a "
        "solved challenge cannot be submitted a second time."
    ),
    profile="juice-shop",
)
def captcha_replay(ctx: Context) -> Iterator[Candidate]:
    captcha = ctx.client.get("/rest/captcha")
    try:
        body = captcha.json()
        captcha_id = int(body["captchaId"])
        answer = str(body["answer"])
    except (ValueError, KeyError, TypeError):
        ctx.notes.append("captcha endpoint returned no id/answer; replay not tested")
        return
    # json.dumps keeps the body valid JSON; {{random}} survives as literal text and is
    # resolved per request so each post has a distinct comment.
    feedback = json.dumps(
        {
            "comment": "sentinel anti-automation probe {{random}}",
            "rating": 1,
            "captchaId": captcha_id,
            "captcha": answer,
        }
    )
    post = Request(
        method="POST", path="/api/Feedbacks", body=feedback, content_type="application/json"
    )
    recipe = Recipe(
        requests=[post, post],
        oracle="captcha-replay",
        replay_limit="recipe holds a one-time CAPTCHA id; re-judged only by a fresh scan",
    )
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        yield Candidate(
            Location(method="POST", route="/api/Feedbacks", parameter="captcha"),
            recipe,
            signal,
            tuple(evidence_of(r) for r in responses),
        )
