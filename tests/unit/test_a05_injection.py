import html
import re
from collections.abc import Callable
from urllib.parse import parse_qs

import httpx

from sentinel.checks.a05_injection import (
    SSTI_EXPECTED,
    SSTI_PROBE,
    XSS_MARKER,
    sqli_bool,
    sqli_boolean,
    ssti_arith,
    ssti_check,
    xss_reflect,
    xss_reflect_check,
)
from sentinel.engine.discovery import Baseline, Surface
from sentinel.engine.identities import Identity
from sentinel.engine.registry import Context

SEARCH = "/rest/products/search"


def _surface(*routes: str) -> Surface:
    return Surface(routes, {"/": Baseline(404, None, False)})


def _req() -> httpx.Request:
    return httpx.Request("GET", "http://x.test" + SEARCH)


def _json(rows: int) -> httpx.Response:
    return httpx.Response(
        200, json={"status": "success", "data": [{"id": i} for i in range(rows)]}, request=_req()
    )


def _html(text: str) -> httpx.Response:
    return httpx.Response(
        200, text=text, headers={"content-type": "text/html; charset=utf-8"}, request=_req()
    )


# --- SQLI-BOOL oracle ---------------------------------------------------------------------


def test_sqli_oracle_positive() -> None:
    # baseline 0, true payload 56, false payload 0: the differential proof.
    assert sqli_boolean([_json(0), _json(56), _json(0)], {}) is not None


def test_sqli_oracle_negative_param_ignored() -> None:
    # A parameter that does not reach SQL returns the same rows for every payload.
    assert sqli_boolean([_json(3), _json(3), _json(3)], {}) is None


def test_sqli_oracle_negative_not_a_list() -> None:
    obj = httpx.Response(200, json={"status": "success"}, request=_req())
    assert sqli_boolean([obj, obj, obj], {}) is None


def test_sqli_check_finds_injectable_param(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        return _json(56 if "OR 1=1" in q else 0)

    ctx = make_context(handler, surface=_surface(SEARCH))
    found = list(sqli_bool(ctx))
    assert [(c.location.route, c.location.parameter) for c in found] == [(SEARCH, "q")]
    assert "56 rows" in found[0].signal
    assert len(found[0].evidence) == 3


def test_sqli_check_silent_when_param_ignored(make_context: Callable[..., Context]) -> None:
    # Endpoint returns the same list whatever q is: no differential, no finding.
    ctx = make_context(lambda r: _json(5), surface=_surface(SEARCH))
    assert list(sqli_bool(ctx)) == []


def test_sqli_check_skips_non_json_route(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: _html("<html>shell</html>"), surface=_surface("/"))
    assert list(sqli_bool(ctx)) == []


# --- XSS-REFLECT oracle -------------------------------------------------------------------


def test_xss_oracle_positive() -> None:
    resp = _html(f"<p>{XSS_MARKER}</p>")
    assert xss_reflect([resp], {"marker": XSS_MARKER}) is not None


def test_xss_oracle_negative_escaped() -> None:
    resp = _html(f"<p>{html.escape(XSS_MARKER)}</p>")
    assert xss_reflect([resp], {"marker": XSS_MARKER}) is None


def test_xss_oracle_negative_json_reflection() -> None:
    resp = httpx.Response(
        200,
        text=f'{{"q":"{XSS_MARKER}"}}',
        headers={"content-type": "application/json"},
        request=_req(),
    )
    assert xss_reflect([resp], {"marker": XSS_MARKER}) is None


def test_xss_check_finds_unescaped_reflection(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _html(f"<p>searched for {request.url.params.get('q', '')}</p>")

    ctx = make_context(handler, surface=_surface(SEARCH))
    found = list(xss_reflect_check(ctx))
    assert [(c.location.route, c.location.parameter) for c in found] == [(SEARCH, "q")]


def test_xss_check_silent_when_escaped(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _html(f"<p>{html.escape(request.url.params.get('q', ''))}</p>")

    ctx = make_context(handler, surface=_surface(SEARCH))
    assert list(xss_reflect_check(ctx)) == []


# --- SSTI oracle --------------------------------------------------------------------------


def test_ssti_oracle_positive() -> None:
    resp = _html(f"<p>{SSTI_EXPECTED}</p>")
    assert ssti_arith([resp], {"expected": SSTI_EXPECTED, "raw": SSTI_PROBE}) is not None


def test_ssti_oracle_negative_reflected_raw() -> None:
    # The sink echoes the expression without evaluating it: not SSTI.
    resp = _html(f"<p>{SSTI_PROBE}</p>")
    assert ssti_arith([resp], {"expected": SSTI_EXPECTED, "raw": SSTI_PROBE}) is None


def _ssti_handler(evaluate: bool) -> Callable[[httpx.Request], httpx.Response]:
    store: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            store["u"] = parse_qs(request.content.decode())["username"][0]
            return _html("saved")
        username = store.get("u", "")
        if evaluate:
            username = re.sub(r"#\{(\d+)\*(\d+)\}", lambda m: str(int(m[1]) * int(m[2])), username)
        return _html(f"<h1>{username}</h1>")

    return handler


def _active_ctx(make_context: Callable[..., Context], evaluate: bool) -> Context:
    return make_context(
        _ssti_handler(evaluate),
        surface=_surface("/profile"),
        identities={"anonymous": Identity("anonymous"), "customer_a": Identity("customer_a", "t")},
        active=True,
    )


def test_ssti_check_finds_evaluating_sink(make_context: Callable[..., Context]) -> None:
    found = list(ssti_check(_active_ctx(make_context, evaluate=True)))
    assert [(c.location.route, c.location.parameter) for c in found] == [("/profile", "username")]
    assert SSTI_EXPECTED in found[0].signal


def test_ssti_check_silent_when_reflected_raw(make_context: Callable[..., Context]) -> None:
    assert list(ssti_check(_active_ctx(make_context, evaluate=False))) == []
