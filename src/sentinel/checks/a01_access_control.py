"""A01:2025 Broken Access Control.

Four oracles, each proven against the live container before the claim is made:

* ACCESS-MATRIX - a route the access_matrix.toml intent marks admin-only answers an
  under-privileged role with 2xx data that differs from the anonymous/denied baseline
  (vertical privilege escalation / forced browsing, BFLA).
* IDOR          - customer A reads customer B's object; the body matches B's own view
  and differs from A's own view and from anonymous (horizontal escalation).
* MASS-ASSIGN   - registration accepts an injected `role` field and the new
  scanner-owned account comes back elevated.
* CORS          - a cross-origin policy that allows any origin (`*`) or, worse, a
  reflected origin together with credentials.

The CORS oracle reads the Access-Control-Allow-Origin header from an ordinary response.
The replay framework carries no custom request headers, so a reflected-origin policy that
only appears when an Origin header is sent cannot be reproduced through a recipe; such a
policy is therefore out of scope for this check, which reports the always-present `*`.
"""

import tomllib
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

import httpx
from pydantic import BaseModel

from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, attempt, oracle
from sentinel.safety.http import evidence_of

# Broken function-level authorization: a low-privilege account reads an admin-only
# resource (password hashes, every user's record). VC:H, needs a customer account (PR:L).
BFLA = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"  # 7.1 High
# IDOR on a basket: one user reads another's object. Lower confidentiality impact (VC:L).
IDOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 5.3 Medium
# Mass assignment to admin at registration: unauthenticated full account takeover.
MASS_ASSIGN = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"  # 9.3 Critical
# CORS wildcard without credentials: a malicious site can read non-credentialed responses.
CORS_WILDCARD = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 2.3 Low
# CORS with credentials (or a reflected origin): a site reads the victim's authenticated data.
CORS_CREDENTIALED = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"  # 8.3 High

# Roles a mass-assignment probe tries to claim; "customer" is the legitimate default.
PRIVILEGED_ROLE = "admin"
# A registration body that injects role=admin. {{random}} keeps each account unique, so a
# reproduction run provisions its own account instead of colliding. {{pad:16}} is a weak
# but policy-passing password used identically for password and passwordRepeat.
MASS_ASSIGN_BODY = (
    '{"email":"sentinel-massassign-{{random}}@sentinel.test",'
    '"password":"{{pad:16}}","passwordRepeat":"{{pad:16}}",'
    '"securityQuestion":{"id":1},"securityAnswer":"sentinel-{{random}}",'
    '"role":"admin"}'
)
# Authenticated roles the matrix check can present. Anonymous cannot differ from its own
# baseline, so it is never the probe role here (anonymous exposure is an A02 concern).
PROBE_ROLES = ("customer_a", "customer_b")


class MatrixEntry(BaseModel):
    profile: str
    method: str
    path: str
    allow: list[str]
    note: str = ""


def load_matrix(config_dir: Path) -> list[MatrixEntry]:
    try:
        raw = tomllib.loads((config_dir / "access_matrix.toml").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    return [MatrixEntry.model_validate(e) for e in raw.get("endpoint", [])]


@oracle("access-bypass")
def access_bypass(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """responses = [under-privileged role, anonymous]. Fires when the role gets 2xx data
    that differs from the denied baseline, i.e. it really saw privileged content."""
    role_resp, denied = responses[0], responses[1]
    if not role_resp.is_success:
        return None
    if role_resp.status_code == denied.status_code and role_resp.content == denied.content:
        return None  # same as the denied baseline: no privileged data was returned
    role = args.get("role", "a non-admin role")
    return (
        f"{role} receives HTTP {role_resp.status_code} ({len(role_resp.content)} bytes); "
        f"the anonymous/denied baseline is HTTP {denied.status_code} ({len(denied.content)} bytes)"
    )


@oracle("idor-read")
def idor_read(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """responses = [A->B, B->B, A->A, anon->B]. Fires when A's view of B's object equals
    B's own view, differs from A's own object, and is not anonymously readable."""
    a_b, b_b, a_a, anon_b = responses
    if a_b.status_code != 200:
        return None
    if a_b.content != b_b.content:
        return None  # A did not get B's actual object
    if a_b.content == a_a.content:
        return None  # indistinguishable from A's own object
    if anon_b.status_code == 200 and anon_b.content == a_b.content:
        return None  # the object is public, not an access-control failure
    return (
        f"customer_a reads customer_b's object (HTTP 200, {len(a_b.content)} bytes); body matches "
        f"B's own view, differs from A's own object, and anonymous is HTTP {anon_b.status_code}"
    )


@oracle("mass-assignment")
def mass_assignment(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """The registration response carries the created account elevated to the injected role."""
    resp = responses[-1]
    if not resp.is_success:
        return None
    try:
        payload = resp.json()
    except ValueError:
        return None
    data = payload.get("data") if isinstance(payload, dict) else None
    role = data.get("role") if isinstance(data, dict) else None
    want = args.get("role", PRIVILEGED_ROLE)
    if role != want:
        return None
    return f"registration accepted field role={want!r}; the new account has role {role!r}"


@oracle("cors-open")
def cors_open(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """A permissive Access-Control-Allow-Origin on an ordinary response."""
    resp = responses[-1]
    acao = resp.headers.get("access-control-allow-origin", "").strip()
    if not acao:
        return None
    creds = resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    where = "* (any origin)" if acao == "*" else f"{acao!r} (fixed cross-origin value)"
    detail = f"Access-Control-Allow-Origin: {where}"
    if creds:
        detail += "; Access-Control-Allow-Credentials: true (credentialed cross-origin reads)"
    return detail


@check(
    id="A01-ACCESS-MATRIX",
    owasp="A01:2025 Broken Access Control",
    cwe="CWE-862",
    wstg="WSTG-ATHZ-02",
    cvss_vector=BFLA,
    mode="safe",
    max_confidence="certain",
    title="Missing function-level authorization (BFLA)",
    impact=(
        "A low-privilege account reaches administrative data it should never see, such as "
        "the full user directory and stored password hashes, enabling account takeover."
    ),
    remediation=(
        "Enforce the role check on the server for every administrative route, denying by "
        "default, and cover it with authorization tests rather than relying on the UI to hide it."
    ),
)
def access_matrix(ctx: Context) -> Iterator[Candidate]:
    for entry in load_matrix(ctx.config_dir):
        if entry.profile != ctx.asset.profile:
            continue
        for role in PROBE_ROLES:
            if role in ctx.identities and role not in entry.allow:
                recipe = Recipe(
                    requests=[
                        Request(method=entry.method, path=entry.path, role=role),
                        Request(method=entry.method, path=entry.path, role="anonymous"),
                    ],
                    oracle="access-bypass",
                    args={"role": role},
                )
                signal, responses = attempt(ctx.client, ctx.identities, recipe)
                if signal:
                    yield Candidate(
                        Location(method=entry.method, route=entry.path),
                        recipe,
                        signal,
                        tuple(evidence_of(r) for r in responses),
                    )
                    break  # one finding per endpoint, from the first role that bypasses


@check(
    id="A01-IDOR",
    owasp="A01:2025 Broken Access Control",
    cwe="CWE-639",
    wstg="WSTG-ATHZ-04",
    cvss_vector=IDOR,
    mode="safe",
    max_confidence="certain",
    title="Insecure direct object reference (IDOR)",
    impact=(
        "One authenticated customer can read another customer's object by its id, so any "
        "user can enumerate and read other users' data."
    ),
    remediation=(
        "Scope every object lookup to the authenticated owner and return 403/404 for objects "
        "the caller does not own, instead of trusting the id in the request."
    ),
    profile="juice-shop",
    requires=("customer_a", "customer_b"),
)
def idor(ctx: Context) -> Iterator[Candidate]:
    # Juice Shop keys baskets by a guessable id and checks only that the caller is logged in.
    recipe = Recipe(
        requests=[
            Request(path="/rest/basket/{{customer_b.basket_id}}", role="customer_a"),
            Request(path="/rest/basket/{{customer_b.basket_id}}", role="customer_b"),
            Request(path="/rest/basket/{{customer_a.basket_id}}", role="customer_a"),
            Request(path="/rest/basket/{{customer_b.basket_id}}", role="anonymous"),
        ],
        oracle="idor-read",
    )
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        yield Candidate(
            Location(method="GET", route="/rest/basket/{id}"),
            recipe,
            signal,
            tuple(evidence_of(r) for r in responses),
        )


@check(
    id="A01-MASS-ASSIGN",
    owasp="A01:2025 Broken Access Control",
    cwe="CWE-915",
    wstg="WSTG-ATHZ-03",
    cvss_vector=MASS_ASSIGN,
    mode="active",
    max_confidence="certain",
    title="Mass assignment grants privileged role at registration",
    impact=(
        "The registration endpoint trusts a client-supplied role field, so anyone can create "
        "an administrator account without authentication and fully compromise the application."
    ),
    remediation=(
        "Bind only the intended fields on registration and set the role server-side; reject or "
        "ignore privileged attributes in the request body."
    ),
    profile="juice-shop",
)
def mass_assign(ctx: Context) -> Iterator[Candidate]:
    if not ctx.asset.register_path:
        return
    recipe = Recipe(
        requests=[
            Request(
                method="POST",
                path=ctx.asset.register_path,
                body=MASS_ASSIGN_BODY,
                content_type="application/json",
            )
        ],
        oracle="mass-assignment",
        args={"role": PRIVILEGED_ROLE},
    )
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        yield Candidate(
            Location(method="POST", route=ctx.asset.register_path, parameter="role"),
            recipe,
            signal,
            (evidence_of(responses[-1]),),
        )


@check(
    id="A01-CORS",
    owasp="A01:2025 Broken Access Control",
    cwe="CWE-942",
    wstg="WSTG-CLNT-07",
    cvss_vector=CORS_WILDCARD,
    mode="safe",
    max_confidence="certain",
    title="Permissive CORS policy",
    impact=(
        "The site lets any web origin read its responses, so a page the victim visits can read "
        "data from this site in the victim's browser; with credentials allowed it reads their "
        "authenticated data."
    ),
    remediation=(
        "Return Access-Control-Allow-Origin only for an explicit allowlist of trusted origins, "
        "never `*` on authenticated endpoints, and send Access-Control-Allow-Credentials: true "
        "only alongside a single, specific origin."
    ),
)
def cors(ctx: Context) -> Iterator[Candidate]:
    recipe = Recipe(requests=[Request(path="/")], oracle="cors-open")
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if not signal:
        return
    resp = responses[-1]
    acao = resp.headers.get("access-control-allow-origin", "").strip()
    creds = resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    # Wildcard without credentials is low impact; a specific/reflected origin or credentials
    # means a foreign site can read authenticated data.
    worse = creds or acao != "*"
    yield Candidate(
        Location(method="GET", route="/"),
        recipe,
        signal,
        (evidence_of(resp),),
        cvss_vector=CORS_CREDENTIALED if worse else CORS_WILDCARD,
    )
