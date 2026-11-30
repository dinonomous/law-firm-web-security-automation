"""The only HTTP client sentinel uses. Every request, redirects included, passes the guards here."""

import time
from collections.abc import Collection
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import cast

import httpx

from sentinel import __version__
from sentinel.config import Asset
from sentinel.safety import evidence, scope

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
TIMEOUT = httpx.Timeout(10.0)
MAX_REDIRECTS = 5


class Refused(Exception):
    """The request breaks the method policy or the asset's request budget."""


def method_allowed(method: str, path: str, designated: Collection[str], writes: bool) -> bool:
    """Safe mode: read-only methods plus the asset's designated login/registration POSTs.

    `writes` is the two-key active switch: CLI --mode active AND the asset's allow_active.
    """
    if method == "DELETE":
        return False
    return method in SAFE_METHODS or (method == "POST" and path in designated) or writes


def client(
    asset: Asset,
    *,
    active: bool,
    run_id: str,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    allowed = {scope.origin(asset.url)}
    register = asset.register_path if asset.self_register else None
    designated = {p for p in (asset.login_path, register) if p}
    writes = active and asset.allow_active
    interval = 1.0 / asset.rate_limit_rps
    sent = 0
    last = 0.0

    def guard(request: httpx.Request) -> None:
        nonlocal sent, last
        scope.require(request.url, allowed)
        if not method_allowed(request.method, request.url.path, designated, writes):
            raise Refused(f"{request.method} {request.url.path} not allowed in this mode")
        if sent >= asset.request_budget:
            raise Refused(f"{asset.name}: request budget of {asset.request_budget} exhausted")
        sent += 1
        time.sleep(max(0.0, last + interval - time.monotonic()))
        last = time.monotonic()

    def record(response: httpx.Response) -> None:
        response.read()
        response.extensions["sentinel.evidence"] = evidence.capture(response)

    return httpx.Client(
        base_url=asset.url,
        headers={"User-Agent": f"sentinel/{__version__}", "X-Sentinel-Run": run_id},
        # A jar that accepts nothing: identities send their auth explicitly per request,
        # so an "anonymous" request never inherits a session cookie.
        cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
        timeout=TIMEOUT,
        follow_redirects=True,
        max_redirects=MAX_REDIRECTS,
        event_hooks={"request": [guard], "response": [record]},
        transport=transport,
    )


def evidence_of(response: httpx.Response) -> evidence.Exchange:
    return cast(evidence.Exchange, response.extensions["sentinel.evidence"])
