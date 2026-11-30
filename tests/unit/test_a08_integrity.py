from collections.abc import Callable

import httpx

from sentinel.checks.a08_integrity import (
    sri,
    sri_missing,
    third_party_gaps,
    upload,
    upload_unvalidated,
)
from sentinel.engine.identities import Identity
from sentinel.engine.registry import Context

_IDENTITIES = {"anonymous": Identity("anonymous"), "customer_a": Identity("customer_a", token="t")}

CDN = '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js"></script>'
PRECONNECT = '<link rel="preconnect" href="https://fonts.googleapis.com">'


def _page(html: str, url: str = "http://marketing.test/") -> httpx.Response:
    return httpx.Response(200, text=html, request=httpx.Request("GET", url))


def test_third_party_gaps_flags_only_loadable_cross_origin_without_integrity() -> None:
    assert third_party_gaps(_page(CDN)) == [
        "script cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js"
    ]
    # preconnect loads nothing; same-origin and integrity-protected are fine.
    assert third_party_gaps(_page(PRECONNECT)) == []
    assert third_party_gaps(_page('<script src="/js/site.js"></script>')) == []
    with_sri = CDN.replace("></script>", ' integrity="sha384-abc"></script>')
    assert third_party_gaps(_page(with_sri)) == []
    assert third_party_gaps(_page('<link rel="stylesheet" href="https://cdn.test/a.css">')) == [
        "link cdn.test/a.css"
    ]


def test_sri_missing_oracle() -> None:
    assert sri_missing([_page(CDN)], {}) is not None
    assert sri_missing([_page(PRECONNECT)], {}) is None


def test_sri_check_fires_on_cdn_script(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(200, text=f"<html>{CDN}</html>"))
    found = list(sri(ctx))
    assert len(found) == 1
    assert found[0].location.route == "/"
    assert "cdnjs.cloudflare.com" in found[0].signal


def test_sri_check_silent_on_clean_page(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(200, text="<html><script src='/app.js'></script></html>")
    )
    assert list(sri(ctx)) == []


def _status(status: int) -> httpx.Response:
    return httpx.Response(status, request=httpx.Request("POST", "http://x.test/file-upload"))


def test_upload_unvalidated_oracle() -> None:
    assert upload_unvalidated([_status(204), _status(500)], {}) is not None
    assert upload_unvalidated([_status(500), _status(500)], {}) is None  # type also rejected
    assert upload_unvalidated([_status(204), _status(204)], {}) is None  # no size limit either


def test_upload_check_fires_when_type_accepted_size_rejected(
    make_context: Callable[..., Context],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return (
            httpx.Response(204) if "text/html" in request.content.decode() else httpx.Response(500)
        )

    ctx = make_context(handler, active=True, identities=_IDENTITIES)
    found = list(upload(ctx))
    assert len(found) == 1
    assert found[0].location.route == "/file-upload"
    assert found[0].location.parameter == "type"


def test_upload_check_silent_when_type_rejected(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(415), active=True, identities=_IDENTITIES)
    assert list(upload(ctx)) == []
