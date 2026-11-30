"""A07:2025 Authentication Failures.

Every probe runs against the scanner's own self-registered identity, or a throwaway account
the scanner registers itself; never a real user. Oracles compare response content only, since
timing-based enumeration is too flaky to be in scope.
"""

import json
import re
from collections.abc import Iterator, Mapping, Sequence

import httpx

from sentinel.checks.a04_crypto import bearer_token, decode_jwt
from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, attempt, execute, oracle
from sentinel.safety.http import evidence_of

JSON = "application/json"
# Throwaway literals, safe to persist in a replay recipe (never a scanner session credential).
WRONG_PASSWORD = "sentinel-wrong-password"  # noqa: S105
WEAK_PASSWORD = "123"  # noqa: S105
ATTEMPTS = 15  # 15 failed logins already exceed any sane lockout threshold

RATE_LIMIT = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"  # 6.9 Medium
USER_ENUM = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 6.9 Medium
SESSION = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"  # 5.3 Medium
WEAK_PW = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"  # 6.9 Medium

_LOCKOUT = re.compile(r"too many|rate.?limit|locked|try again later|blocked|throttl", re.I)


@oracle("no-lockout")
def no_lockout(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    # Positive control: login must actually have been exercised (every attempt an auth failure).
    # A 429 or any non-auth status makes the control fail, so a working rate limit is not flagged.
    if not responses or not all(r.status_code in (401, 403) for r in responses):
        return None
    if any(r.headers.get("retry-after") or _LOCKOUT.search(r.text) for r in responses):
        return None
    return f"{len(responses)} consecutive failed logins drew no 429, lockout or backoff"


@check(
    id="A07-RATE-LIMIT",
    owasp="A07:2025 Authentication Failures",
    cwe="CWE-307",
    wstg="WSTG-ATHN-03",
    cvss_vector=RATE_LIMIT,
    mode="safe",
    max_confidence="firm",
    requires=("customer_a",),
    title="No lockout or rate limit on failed logins",
    impact=(
        "The login endpoint accepts unlimited failed attempts with no lockout, rate limit or "
        "backoff, so an attacker can brute-force or credential-stuff accounts at full speed."
    ),
    remediation=(
        "Rate-limit authentication per account and per source address, add exponential backoff "
        "or a temporary lockout after repeated failures, and alert on bursts of failed logins."
    ),
)
def rate_limit(ctx: Context) -> Iterator[Candidate]:
    path = ctx.asset.login_path
    if not path:
        return
    body = json.dumps({"email": "{{customer_a.email}}", "password": WRONG_PASSWORD})
    requests = [
        Request(method="POST", path=path, body=body, content_type=JSON) for _ in range(ATTEMPTS)
    ]
    recipe = Recipe(requests=requests, oracle="no-lockout")
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        location = Location(method="POST", route=path)
        yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))


@oracle("register-enum")
def register_enum(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    known, unknown = responses[0], responses[1]
    # Existence leaks when a known account is rejected while an unknown one is accepted.
    if known.status_code >= 400 and unknown.is_success:
        return (
            f"registration reveals account existence: known email -> HTTP {known.status_code}, "
            f"unknown email -> HTTP {unknown.status_code}"
        )
    return None


def _login_control(ctx: Context, login: str) -> str:
    """Negative control: the login flow should answer identically for known and unknown emails."""

    def body(email: str) -> str:
        return json.dumps({"email": email, "password": WRONG_PASSWORD})

    known = Request(method="POST", path=login, body=body("{{customer_a.email}}"), content_type=JSON)
    unknown = Request(
        method="POST",
        path=login,
        body=body("sentinel-nouser-{{random}}@sentinel.test"),
        content_type=JSON,
    )
    responses = execute(
        ctx.client, ctx.identities, Recipe(requests=[known, unknown], oracle="register-enum")
    )
    identical = responses[0].status_code == responses[1].status_code and (
        responses[0].text == responses[1].text
    )
    return f"login negative control: flow {'does not leak' if identical else 'leaks'} existence"


@check(
    id="A07-USER-ENUM",
    owasp="A07:2025 Authentication Failures",
    cwe="CWE-204",
    wstg="WSTG-IDNT-04",
    cvss_vector=USER_ENUM,
    mode="safe",
    max_confidence="certain",
    requires=("customer_a",),
    title="User enumeration via registration",
    impact=(
        "Registration answers differently for a known and an unknown email, letting an attacker "
        "confirm which addresses have accounts and target them for phishing or password attacks."
    ),
    remediation=(
        "Return an identical generic response for known and unknown accounts across registration, "
        "login and password reset, and deliver any 'account exists' notice out of band by email."
    ),
)
def user_enum(ctx: Context) -> Iterator[Candidate]:
    register = ctx.asset.register_path
    if not register or not ctx.asset.self_register:
        return
    # The login flow is the verified-identical negative control (see PLAN A07-USER-ENUM).
    if ctx.asset.login_path:
        ctx.notes.append(_login_control(ctx, ctx.asset.login_path))

    def body(email: str) -> str:
        return json.dumps(
            {"email": email, "password": WEAK_PASSWORD, "passwordRepeat": WEAK_PASSWORD}
        )

    known = Request(
        method="POST", path=register, body=body("{{customer_a.email}}"), content_type=JSON
    )
    # Fresh unknown address each replay; registering it is the same self-registration envelope
    # the scanner already uses to provision identities (the lab database resets on restart).
    unknown = Request(
        method="POST",
        path=register,
        body=body("sentinel-enum-{{random}}@sentinel.test"),
        content_type=JSON,
    )
    recipe = Recipe(requests=[known, unknown], oracle="register-enum")
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        location = Location(method="POST", route=register, parameter="email")
        yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))


@oracle("no-expiry")
def no_expiry(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    token = bearer_token(responses[-1])
    decoded = decode_jwt(token) if token else None
    if decoded is None:
        return None
    _, payload = decoded
    if "exp" in payload:
        return None
    return "session token has no expiry claim (exp); the session never times out server-side"


@check(
    id="A07-SESSION",
    owasp="A07:2025 Authentication Failures",
    cwe="CWE-613",
    wstg="WSTG-SESS-07",
    cvss_vector=SESSION,
    mode="safe",
    max_confidence="firm",
    requires=("customer_a",),
    title="Session token never expires",
    impact=(
        "The session token carries no expiry, so a token that leaks once stays valid "
        "indefinitely and the session cannot be timed out server-side."
    ),
    remediation=(
        "Issue short-lived tokens with an exp claim, refresh them server-side, and keep a "
        "server-side session or revocation store so logout and compromise can invalidate a token."
    ),
)
def session_expiry(ctx: Context) -> Iterator[Candidate]:
    # Server-side logout invalidation is not tested: Juice Shop clears the token client-side only,
    # with no server logout endpoint, so the no-exp signal is the confirmable half.
    request = Request(path="/", role="customer_a")
    recipe = Recipe(requests=[request], oracle="no-expiry")
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        location = Location(method="POST", route=ctx.asset.login_path or "/")
        yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))


@oracle("weak-accepted")
def weak_accepted(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    return "registration accepted a trivially weak password" if responses[-1].is_success else None


@check(
    id="A07-WEAK-PASSWORD",
    owasp="A07:2025 Authentication Failures",
    cwe="CWE-521",
    wstg="WSTG-ATHN-07",
    cvss_vector=WEAK_PW,
    mode="active",  # registers a throwaway scanner-owned account
    max_confidence="certain",
    requires=("customer_a",),
    title="Registration accepts a weak password",
    impact=(
        "Registration accepts a trivially weak password such as '123', so accounts can be "
        "created or taken over with easily guessed credentials."
    ),
    remediation=(
        "Enforce a password policy (minimum length and complexity, or a breached-password check) "
        "on registration and password change, server-side."
    ),
)
def weak_password(ctx: Context) -> Iterator[Candidate]:
    register = ctx.asset.register_path
    if not register or not ctx.asset.self_register:
        return
    body = json.dumps(
        {
            "email": "sentinel-weakpw-{{random}}@sentinel.test",
            "password": WEAK_PASSWORD,
            "passwordRepeat": WEAK_PASSWORD,
        }
    )
    recipe = Recipe(
        requests=[Request(method="POST", path=register, body=body, content_type=JSON)],
        oracle="weak-accepted",
    )
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        location = Location(method="POST", route=register, parameter="password")
        yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))
