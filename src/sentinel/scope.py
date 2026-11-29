"""Allowlist guard: a URL is in scope only if scheme, host and port match an asset exactly."""

from collections.abc import Collection

import httpx

Origin = tuple[str, str, int]

DEFAULT_PORTS = {"http": 80, "https": 443}


class OutOfScope(Exception):
    """A request target is not an authorized origin. Always a hard refusal."""


def origin(url: httpx.URL | str) -> Origin:
    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL as e:
        raise OutOfScope(f"unparseable URL: {e}") from e
    # Userinfo is how "http://localhost:3000@evil.example" hides its real host.
    if parsed.userinfo:
        raise OutOfScope("URLs with userinfo are refused")
    if parsed.scheme not in DEFAULT_PORTS:
        raise OutOfScope(f"scheme {parsed.scheme!r} is not http(s)")
    # No DNS resolution and no IP normalisation: 127.0.0.1, 2130706433, 0x7f000001
    # and "localhost." are all different strings from "localhost", so all refused.
    return parsed.scheme, parsed.host, parsed.port or DEFAULT_PORTS[parsed.scheme]


def require(url: httpx.URL | str, allowed: Collection[Origin]) -> None:
    scheme, host, port = origin(url)
    if (scheme, host, port) not in allowed:
        raise OutOfScope(f"{scheme}://{host}:{port} is outside the authorized scope")
