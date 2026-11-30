"""Map the attack surface: routes from same-origin pages and bundles, and what "not found"
looks like under each path prefix (the SPA answers 200 for everything, its API answers 500)."""

import hashlib
import re
import secrets
from dataclasses import dataclass
from urllib.parse import quote

import httpx

from sentinel.safety import scope

_LINK = re.compile(r"""(?:href|src)\s*=\s*["']([^"'#]+)""", re.I)
# Quoted or template-literal strings; group 1 starts at the /api/ or /rest/ segment.
_ROUTE_LITERAL = re.compile(r"""["'`][^"'`\s]*?(/(?:api|rest)/[^"'`\s]*)["'`]""")
_TEMPLATE_EXPR = re.compile(r"\$\{[^}]*\}")


@dataclass(frozen=True)
class Baseline:
    status: int
    # None when the two probes disagreed: then only the status is compared.
    digest: str | None
    echoes: bool


@dataclass(frozen=True)
class Surface:
    routes: tuple[str, ...]
    not_found: dict[str, Baseline]


def prefix_of(path: str) -> str:
    head, sep, _ = path.lstrip("/").partition("/")
    return f"/{head}/" if sep else "/"


def mine_routes(js: str) -> set[str]:
    routes = set()
    for literal in _ROUTE_LITERAL.findall(js):
        route = re.split(r"[?#]", _TEMPLATE_EXPR.sub("{param}", literal))[0].rstrip("/")
        routes.add(route)
    return routes


def links(page: httpx.Response) -> set[str]:
    allowed = {scope.origin(page.url)}
    paths = set()
    for raw in _LINK.findall(page.text):
        try:
            url = page.url.join(raw.strip())
            scope.require(url, allowed)
        except (scope.OutOfScope, httpx.InvalidURL):
            continue
        paths.add(url.path)
    return paths


def _digest(response: httpx.Response, strip_echo: bool) -> str:
    body = response.content
    if strip_echo:
        url = response.request.url
        for echo in sorted(
            {url.path, quote(url.path), url.raw_path.decode()}, key=len, reverse=True
        ):
            body = body.replace(echo.encode(), b"")
    return hashlib.sha256(body).hexdigest()


def _baseline(client: httpx.Client, prefix: str) -> Baseline:
    first, second = (client.get(f"{prefix}sentinel-{secrets.token_hex(6)}") for _ in range(2))
    # Error pages that echo the requested path (raw or URL-encoded) only compare equal with
    # the echo removed. Pages that never echo are compared whole, so a short path like "/a"
    # cannot strip "</a>" out of an SPA shell.
    echoes = first.request.url.path.encode() in first.content
    digest = _digest(first, echoes)
    stable = first.status_code == second.status_code and digest == _digest(second, echoes)
    return Baseline(first.status_code, digest if stable else None, echoes)


def discover(client: httpx.Client) -> Surface:
    root = client.get("/")
    found = links(root)
    routes = set(found)
    for path in sorted(p for p in found if p.endswith((".js", ".mjs"))):
        routes |= mine_routes(client.get(path).text)
    prefixes = sorted({"/"} | {prefix_of(r) for r in routes})
    return Surface(tuple(sorted(routes)), {p: _baseline(client, p) for p in prefixes})


def is_not_found(surface: Surface, response: httpx.Response, notes: list[str]) -> bool:
    """`notes` is the calling check's coverage notes: relying on an unstable baseline is
    recorded there, so the report states the reduced coverage."""
    if response.status_code in (404, 410):
        return True
    prefix = prefix_of(response.request.url.path)
    if prefix not in surface.not_found:
        prefix = "/"
    baseline = surface.not_found[prefix]
    if response.status_code != baseline.status:
        return False
    if baseline.digest is None:
        note = f"baseline for {prefix} unstable: same-status responses treated as not found"
        if note not in notes:
            notes.append(note)
        return True
    return baseline.digest == _digest(response, baseline.echoes)
