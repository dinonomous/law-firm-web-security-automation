"""A04:2025 Cryptographic Failures.

Passive, read-only analysis of the token the scanner was issued (never forged or tampered;
active token-tampering is out of scope), plus a scan of API responses for secret-shaped
fields the server should never return.
"""

import base64
import json
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

import httpx

from sentinel.http import evidence_of
from sentinel.registry import Candidate, Context, Location, check
from sentinel.verify import Recipe, Request, attempt, execute, oracle

# Field-name fragments that denote a stored secret, aligned with evidence._SENSITIVE_NAME.
_SECRET_NAMES = (
    "pass",
    "pwd",
    "secret",
    "token",
    "totp",
    "apikey",
    "api_key",
    "credential",
    "hash",
)

# Each candidate carries the vector for the weakness it found.
CLAIMS = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"  # 7.1 High
ALG_NONE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"  # 9.3 Critical
SENSITIVE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"  # 8.7 High


def _is_secret_name(name: str) -> bool:
    lowered = name.lower()
    return any(part in lowered for part in _SECRET_NAMES)


def _exposed_secret(value: object) -> bool:
    """A non-empty string that is not merely a mask (e.g. "****")."""
    return isinstance(value, str) and bool(value.strip(" *"))


def secret_keys(node: object) -> list[str]:
    """Names of keys anywhere in a JSON structure whose value is an exposed secret."""
    found: set[str] = set()
    _walk(node, found)
    return sorted(found)


def _walk(node: object, found: set[str]) -> None:
    if isinstance(node, Mapping):
        for key, value in node.items():
            if isinstance(key, str) and _is_secret_name(key) and _exposed_secret(value):
                found.add(key)
            _walk(value, found)
    elif isinstance(node, list):
        for item in node:
            _walk(item, found)


def _b64url(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """A JWT's header and payload, decoded but not verified. None if it is not a JWT.

    The signature is never checked and never forged: this is passive analysis only.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except ValueError:  # covers binascii.Error, UnicodeDecodeError and JSONDecodeError
        return None
    if isinstance(header, dict) and isinstance(payload, dict):
        return header, payload
    return None


def bearer_token(response: httpx.Response) -> str | None:
    """The bearer token the request carried (resolved from the identity at send time)."""
    scheme, _, credential = response.request.headers.get("authorization", "").partition(" ")
    return credential if scheme.lower() == "bearer" and credential else None


@oracle("token-weak")
def token_weak(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    token = bearer_token(responses[-1])
    decoded = decode_jwt(token) if token else None
    if decoded is None:
        return None
    header, payload = decoded
    if args["aspect"] == "algorithm":
        unsigned = str(header.get("alg", "")).lower() == "none"
        return "token is unsigned (alg=none), so any client can forge one" if unsigned else None
    claims = secret_keys(payload)
    if claims:
        return "token payload carries secret-bearing claim(s): " + ", ".join(claims)
    return None


@check(
    id="A04-TOKEN",
    owasp="A04:2025 Cryptographic Failures",
    cwe="CWE-522",
    wstg="WSTG-SESS-10",
    cvss_vector=CLAIMS,  # default; the algorithm candidate overrides with ALG_NONE
    mode="safe",
    max_confidence="certain",
    requires=("customer_a",),
    title="Weak JSON Web Token configuration",
    impact=(
        "The session token is a JWT that anyone holding it, including any script on the page "
        "since it lives in the browser, can decode to read the user's stored password hash, "
        "exposing credentials to offline cracking and reuse."
    ),
    remediation=(
        "Keep secrets out of JWT claims: sign only an opaque user id and the minimum needed, "
        "store the token in an HttpOnly cookie, and pin the signing algorithm server-side so a "
        "token with 'alg: none' is rejected."
    ),
)
def token_analysis(ctx: Context) -> Iterator[Candidate]:
    # The token is issued at login and re-observed on any authenticated request; the oracle
    # reads it from the request's Authorization header, so nothing is sent to decode it.
    # Token expiry is a session-lifetime concern and is reported by A07-SESSION, not here.
    ctx.notes.append("token expiry reported by A07-SESSION")
    request = Request(path="/", role="customer_a")
    responses = execute(ctx.client, ctx.identities, Recipe(requests=[request], oracle="token-weak"))
    login = ctx.asset.login_path or "/"
    # Each aspect is its own finding with its own vector (alg=none is far worse than leaky claims).
    for aspect, vector in (("algorithm", ALG_NONE), ("claims", CLAIMS)):
        recipe = Recipe(requests=[request], oracle="token-weak", args={"aspect": aspect})
        signal = token_weak(responses, recipe.args)
        if signal:
            location = Location(method="POST", route=login, parameter=aspect)
            evidence = tuple(evidence_of(r) for r in responses)
            yield Candidate(location, recipe, signal, evidence, cvss_vector=vector)


@oracle("sensitive-field")
def sensitive_field(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    response = responses[-1]
    if not response.is_success or "json" not in response.headers.get("content-type", "").lower():
        return None
    try:
        body = response.json()
    except ValueError:
        return None
    keys = secret_keys(body)
    return "response carries non-empty secret-shaped field(s): " + ", ".join(keys) if keys else None


@check(
    id="A04-SENSITIVE-DATA",
    owasp="A04:2025 Cryptographic Failures",
    cwe="CWE-200",
    wstg="WSTG-CRYP-03",
    cvss_vector=SENSITIVE,
    mode="safe",
    max_confidence="firm",
    requires=("customer_a",),
    title="API response exposes secret-shaped data",
    impact=(
        "API responses return stored secrets such as other users' password hashes and TOTP "
        "secrets, which an attacker can harvest directly for offline cracking or account takeover."
    ),
    remediation=(
        "Strip secret fields (password hashes, tokens, TOTP secrets) from API serializers so they "
        "never leave the server, and review each endpoint's response against least-privilege."
    ),
)
def sensitive_data(ctx: Context) -> Iterator[Candidate]:
    # "Responses captured during the scan": GET every discovered, non-templated API route as a
    # scanner identity and inspect the JSON. Discovery mines /api and /rest routes from bundles.
    routes = [r for r in ctx.surface.routes if r.startswith(("/api/", "/rest/")) and "{" not in r]
    for route in routes:
        recipe = Recipe(requests=[Request(path=route, role="customer_a")], oracle="sensitive-field")
        signal, responses = attempt(ctx.client, ctx.identities, recipe)
        if signal:
            location = Location(method="GET", route=route)
            yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))
