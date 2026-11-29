from collections.abc import Callable
from urllib.parse import quote

import httpx

from sentinel import http
from sentinel.config import Asset
from sentinel.discovery import Baseline, Surface, discover, is_not_found, mine_routes, prefix_of

SHELL = b"<html><script src='main.js'></script><link href='/assets/app.css'>" + (
    b'<a href="/about.html">About</a><a href="https://fonts.example/x">font</a>'
    b'<a href="mailto:x@y.test">mail</a></html>'
)
BUNDLE = (
    'a.get("/api/Products");b.post(`${this.hostServer}/rest/basket/${id}/checkout`);'
    'c(\'/rest/products/search?q=\'+q);d="/api/Challenges/?key=x";e="/static/logo.png"'
)


def _error_page(path: str) -> bytes:
    # Juice Shop's 500 page echoes the path twice, URL-encoded.
    return f"<title>Error: Unexpected path: {path}</title><h2>Unexpected path: {path}</h2>".encode()


def _handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    raw = request.url.raw_path.decode()
    if path in ("/", "/about.html") or prefix_of(path) == "/assets/":
        return httpx.Response(200, content=SHELL if path != "/about.html" else b"about us")
    if path == "/main.js":
        return httpx.Response(200, text=BUNDLE)
    if path == "/api/Products":
        return httpx.Response(200, json={"data": []})
    if prefix_of(path) in ("/api/", "/rest/"):
        return httpx.Response(500, content=_error_page(raw))
    return httpx.Response(200, content=SHELL)


def _surface(make_asset: Callable[..., Asset]) -> tuple[httpx.Client, object]:
    client = http.client(
        make_asset(), active=False, run_id="r", transport=httpx.MockTransport(_handler)
    )
    return client, discover(client)


def test_mine_routes_quoted_and_template_literals() -> None:
    assert mine_routes(BUNDLE) == {
        "/api/Products",
        "/rest/basket/{param}/checkout",
        "/rest/products/search",
        "/api/Challenges",
    }


def test_discover_routes_and_prefix_baselines(make_asset: Callable[..., Asset]) -> None:
    _, surface = _surface(make_asset)
    assert surface.routes == (  # type: ignore[attr-defined]
        "/about.html",
        "/api/Challenges",
        "/api/Products",
        "/assets/app.css",
        "/main.js",
        "/rest/basket/{param}/checkout",
        "/rest/products/search",
    )
    assert sorted(surface.not_found) == ["/", "/api/", "/assets/", "/rest/"]  # type: ignore[attr-defined]
    assert surface.not_found["/api/"].status == 500  # type: ignore[attr-defined]
    assert surface.not_found["/api/"].digest is not None  # type: ignore[attr-defined]


def test_is_not_found_per_prefix(make_asset: Callable[..., Asset]) -> None:
    client, surface = _surface(make_asset)
    notes: list[str] = []
    nf = lambda path: is_not_found(surface, client.get(path), notes)  # type: ignore[arg-type]  # noqa: E731
    assert nf("/.git/HEAD")  # SPA shell under /
    assert nf("/a")  # short path must not strip "/a" out of "/assets" in the shell
    assert nf("/api/no-such-route")  # echoed path stripped
    assert nf("/rest/" + quote("<b>x</b>"))  # URL-encoded echo stripped
    assert not nf("/api/Products")  # real API content
    assert not nf("/about.html")  # real page under /
    assert nf("/api/x" + "y" * 40)  # different length echo, same page
    assert notes == []  # every baseline here was stable


def test_unknown_prefix_falls_back_to_root(make_asset: Callable[..., Asset]) -> None:
    client, surface = _surface(make_asset)
    assert is_not_found(surface, client.get("/ftp/x"), [])  # type: ignore[arg-type]


def test_unstable_baseline_is_noted_once(make_asset: Callable[..., Asset]) -> None:
    client = http.client(
        make_asset(),
        active=False,
        run_id="r",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text=r.url.path * 2)),
    )
    surface = Surface((), {"/": Baseline(404, "d", False), "/x/": Baseline(200, None, False)})
    notes: list[str] = []
    assert is_not_found(surface, client.get("/x/a"), notes)
    assert is_not_found(surface, client.get("/x/b"), notes)
    assert not is_not_found(surface, client.get("/other"), notes)  # stable "/" baseline: 404
    assert notes == ["baseline for /x/ unstable: same-status responses treated as not found"]
