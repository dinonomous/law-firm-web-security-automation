"""Replay recipes, oracles and confidence.

A recipe is request templates plus an oracle name. Templates name identities by role and
use placeholders resolved at replay time, so recipes never hold concrete ids or tokens.
"""

import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from typing import Literal

import httpx
from pydantic import BaseModel

from sentinel.engine.identities import Identity, auth_headers
from sentinel.safety import http, scope

Confidence = Literal["tentative", "firm", "certain"]
RANK: dict[Confidence, int] = {"tentative": 0, "firm": 1, "certain": 2}
Outcome = Literal["still-vulnerable", "fixed", "not-retested"]

# An oracle is pure: responses in, the reason it fired (or None) out.
Oracle = Callable[[Sequence[httpx.Response], Mapping[str, str]], str | None]
ORACLES: dict[str, Oracle] = {}

_PLACEHOLDER = re.compile(r"\{\{(\w+)(?:([.:])(\w+))?\}\}")


class Request(BaseModel):
    method: str = "GET"
    path: str
    role: str = "anonymous"
    body: str | None = None
    content_type: str | None = None


class Recipe(BaseModel):
    requests: list[Request]
    oracle: str
    args: dict[str, str] = {}
    # Why a stored replay cannot judge this finding on its own (e.g. it bakes in a one-time
    # value, or the oracle reads something outside the HTTP exchange). Such a finding is only
    # re-judged by its check running fresh, never by `retest`.
    replay_limit: str | None = None


def oracle(name: str) -> Callable[[Oracle], Oracle]:
    def register(func: Oracle) -> Oracle:
        if name in ORACLES:
            raise ValueError(f"duplicate oracle {name}")
        ORACLES[name] = func
        return func

    return register


def resolve(template: str, identities: Mapping[str, Identity]) -> str:
    """{{random}}: fresh nonce. {{pad:N}}: N filler chars. {{role.attr}}: that identity's value."""

    def substitute(match: re.Match[str]) -> str:
        name, sep, arg = match.groups()
        if name == "random" and sep is None:
            return secrets.token_hex(6)
        if name == "pad" and sep == ":":
            return "A" * int(arg)
        if sep == ".":
            return identities[name].attrs[arg]
        raise ValueError(f"unknown placeholder {match.group()}")

    return _PLACEHOLDER.sub(substitute, template)


def execute(
    client: httpx.Client, identities: Mapping[str, Identity], recipe: Recipe
) -> list[httpx.Response]:
    responses = []
    for request in recipe.requests:
        headers = auth_headers(identities[request.role])
        if request.content_type:
            headers["Content-Type"] = request.content_type
        body = None if request.body is None else resolve(request.body, identities).encode()
        path = resolve(request.path, identities)
        responses.append(client.request(request.method, path, content=body, headers=headers))
    return responses


def attempt(
    client: httpx.Client, identities: Mapping[str, Identity], recipe: Recipe
) -> tuple[str | None, list[httpx.Response]]:
    responses = execute(client, identities, recipe)
    return ORACLES[recipe.oracle](responses, recipe.args), responses


def _needs(recipe: Recipe) -> set[tuple[str, str | None]]:
    """(role, attr) pairs the recipe resolves; attr None means the role itself."""
    needs: set[tuple[str, str | None]] = set()
    for request in recipe.requests:
        needs.add((request.role, None))
        for text in (request.path, request.body or ""):
            for name, sep, arg in _PLACEHOLDER.findall(text):
                if sep == ".":
                    needs |= {(name, None), (name, arg)}
    return needs


def replay(
    client: httpx.Client, identities: Mapping[str, Identity], recipe: Recipe
) -> tuple[Outcome, str]:
    """Re-run a stored recipe. Anything that stops it running proves nothing: not-retested."""
    if recipe.replay_limit:
        return "not-retested", recipe.replay_limit
    if recipe.oracle not in ORACLES:
        return "not-retested", f"oracle {recipe.oracle!r} not in this build"
    for role, attr in sorted(_needs(recipe), key=str):
        if role not in identities or (attr and attr not in identities[role].attrs):
            return "not-retested", f"identity value unavailable: {role}{'.' + attr if attr else ''}"
    try:
        signal, _ = attempt(client, identities, recipe)
    except (httpx.HTTPError, http.Refused, scope.OutOfScope, ValueError) as e:
        # ValueError: a stored recipe with a placeholder this build no longer knows.
        return "not-retested", f"replay could not run: {type(e).__name__}"
    return ("still-vulnerable", signal) if signal else ("fixed", "replayed; oracle did not fire")


def confidence(reproduced: bool, cap: Confidence) -> Confidence:
    """Certain needs an independent reproduction; one observation is at most Firm."""
    level: Confidence = "certain" if reproduced else "firm"
    return min(level, cap, key=RANK.__getitem__)
