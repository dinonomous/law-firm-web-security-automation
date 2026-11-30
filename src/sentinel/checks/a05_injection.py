"""A05:2025 Injection.

Three oracles, each proof not banner:

* SQLI-BOOL (safe): a boolean differential on a query parameter. A true payload returns
  more rows than the benign baseline while a false payload returns exactly the baseline.
  Verified live on Juice Shop product search: baseline 0, ``OR 1=1`` 56, ``AND 1=2`` 0.
* XSS-REFLECT (safe): a unique ``<marker>`` reflected with its angle brackets intact in a
  ``text/html`` response. JSON reflections do not count. On this lab no genuine reflected
  HTML sink is reachable over plain HTTP (the SPA shell ignores query params, the API error
  page URL-encodes the path, and the authenticated profile field is HTML-escaped), so this
  check is expected to stay silent here. It is a stated limitation, not a false negative.
* SSTI (active): an arithmetic marker set in the scanner's own profile username and read
  back rendered. It fires only if the product is evaluated server-side. Juice Shop disables
  its SSTI sink on container environments (``disableOnContainerEnv``), verified live with
  ``#{a*b}``/``${a*b}``/``{{a*b}}`` all rendering un-evaluated, so this check is expected to
  stay silent on the lab too. The oracle and its reproduction logic are exercised by unit
  tests against a mock sink that does evaluate.
"""

from collections.abc import Iterator, Mapping, Sequence
from urllib.parse import quote, urlencode

import httpx

from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, attempt, execute, oracle
from sentinel.safety.http import evidence_of

# Query parameter names worth fuzzing. "q" is the near-universal search term and the only
# one the row-count oracle needs; keeping the list to one keeps the probe polite.
PARAMS = ("q",)
# Discovery also returns static assets and templated paths; neither takes an injectable query.
_STATIC = (
    ".js",
    ".mjs",
    ".css",
    ".map",
    ".ico",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".woff",
    ".woff2",
    ".ttf",
)

# A benign term that matches nothing, and the two payloads that close the product-search
# sub-select. The true one unions every row in, the false one none.
BENIGN = "xyzzy"
TRUE_PAYLOAD = "xyzzy')) OR 1=1--"
FALSE_PAYLOAD = "xyzzy')) AND 1=2--"

# A distinctive HTML marker. Angle brackets reflected intact prove the response was not
# escaped, which is the whole point of the oracle.
XSS_MARKER = "<sentinelXSS>"

# Two primes; their product is distinctive enough not to collide with anything already on
# the page, and the wrapper makes the match unambiguous.
_M1, _M2 = 6857, 7919
SSTI_WRAP = "sstiprobe"
SSTI_PROBE = f"{SSTI_WRAP}#{{{_M1}*{_M2}}}{SSTI_WRAP}"
SSTI_EXPECTED = f"{SSTI_WRAP}{_M1 * _M2}{SSTI_WRAP}"

SQLI_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"  # 8.7 High
XSS_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N"  # 5.1 Medium
SSTI_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"  # 9.4 Critical


def _rows(response: httpx.Response) -> int | None:
    """Number of result rows, or None when the body is not a countable JSON list."""
    try:
        data = response.json()
    except ValueError:
        return None
    if isinstance(data, dict):
        rows = data.get("data")
        return len(rows) if isinstance(rows, list) else None
    return len(data) if isinstance(data, list) else None


def _query_points(ctx: Context) -> Iterator[tuple[str, str]]:
    """Discovered routes that can carry an injectable query parameter, one param each."""
    for route in ctx.surface.routes:
        if "{param}" in route or route.endswith(_STATIC):
            continue
        for param in PARAMS:
            yield route, param


@oracle("sqli-boolean")
def sqli_boolean(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """Rows: [baseline, true-payload, false-payload]. Differential proof of boolean SQLi."""
    if len(responses) != 3:
        return None
    base, yes, no = (_rows(r) for r in responses)
    if base is None or yes is None or no is None:
        return None
    if yes > base and no == base:
        return (
            f"true payload returned {yes} rows vs baseline {base}; "
            f"false payload returned {no} rows (= baseline)"
        )
    return None


@check(
    id="A05-SQLI-BOOL",
    owasp="A05:2025 Injection",
    cwe="CWE-89",
    wstg="WSTG-INPV-05",
    cvss_vector=SQLI_VECTOR,
    mode="safe",
    max_confidence="certain",
    title="Boolean-based SQL injection in a query parameter",
    impact=(
        "An attacker can rewrite the database query through a search parameter and read data "
        "one true/false answer at a time, so the whole product and user tables are reachable "
        "without any account."
    ),
    remediation=(
        "Use parameterised queries or an ORM binding for every user-supplied value, validate "
        "and reject unexpected input, and never build SQL by string concatenation."
    ),
)
def sqli_bool(ctx: Context) -> Iterator[Candidate]:
    for route, param in _query_points(ctx):
        baseline = Request(path=f"{route}?{param}={quote(BENIGN)}")
        filter_recipe = Recipe(requests=[baseline], oracle="sqli-boolean")
        probe = execute(ctx.client, ctx.identities, filter_recipe)
        # Only endpoints that answer with a countable list get the payloads, so SQL strings
        # never reach routes that cannot react to them.
        if _rows(probe[0]) is None:
            continue
        recipe = Recipe(
            requests=[
                baseline,
                Request(path=f"{route}?{param}={quote(TRUE_PAYLOAD)}"),
                Request(path=f"{route}?{param}={quote(FALSE_PAYLOAD)}"),
            ],
            oracle="sqli-boolean",
        )
        signal, responses = attempt(ctx.client, ctx.identities, recipe)
        if signal:
            yield Candidate(
                Location(method="GET", route=route, parameter=param),
                recipe,
                signal,
                tuple(evidence_of(r) for r in responses),
            )


@oracle("xss-reflect")
def xss_reflect(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """The marker reflected with its angle brackets intact in a text/html response."""
    response = responses[-1]
    if "html" not in response.headers.get("content-type", "").lower():
        return None  # a JSON reflection is not rendered as markup
    marker = args["marker"]
    if marker in response.text:
        return f"marker {marker!r} reflected unescaped in an HTML response"
    return None


@check(
    id="A05-XSS-REFLECT",
    owasp="A05:2025 Injection",
    cwe="CWE-79",
    wstg="WSTG-INPV-01",
    cvss_vector=XSS_VECTOR,
    mode="safe",
    max_confidence="certain",
    title="Reflected cross-site scripting in a query parameter",
    impact=(
        "A crafted link reflects attacker markup into the page unescaped, so a victim who "
        "opens it runs the attacker's script in their own session."
    ),
    remediation=(
        "Context-aware output encoding on every reflected value, a strict Content-Security-"
        "Policy, and framework templating that escapes by default."
    ),
)
def xss_reflect_check(ctx: Context) -> Iterator[Candidate]:
    for route, param in _query_points(ctx):
        recipe = Recipe(
            requests=[Request(path=f"{route}?{param}={quote(XSS_MARKER)}")],
            oracle="xss-reflect",
            args={"marker": XSS_MARKER},
        )
        signal, responses = attempt(ctx.client, ctx.identities, recipe)
        if signal:
            yield Candidate(
                Location(method="GET", route=route, parameter=param),
                recipe,
                signal,
                (evidence_of(responses[-1]),),
            )


@oracle("ssti-arith")
def ssti_arith(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """The arithmetic marker rendered as its product, with the raw expression gone."""
    response = responses[-1]
    if "html" not in response.headers.get("content-type", "").lower():
        return None
    body = response.text
    if args["expected"] in body and args["raw"] not in body:
        return f"template expression evaluated to {args['expected']!r} in the rendered profile"
    return None


@check(
    id="A05-SSTI",
    owasp="A05:2025 Injection",
    cwe="CWE-1336",
    wstg="WSTG-INPV-18",
    cvss_vector=SSTI_VECTOR,
    mode="active",
    max_confidence="certain",
    title="Server-side template injection in the profile username",
    impact=(
        "A template expression stored in a profile field is evaluated by the server when the "
        "page renders, which typically escalates to running arbitrary code on the host."
    ),
    remediation=(
        "Never build a template from user input. Render user data as data through the "
        "template engine's escaping, and keep the template source static."
    ),
    profile="juice-shop",
    requires=("customer_a",),
)
def ssti_check(ctx: Context) -> Iterator[Candidate]:
    # Active and scoped to the scanner's own account: set our username, read it back rendered.
    recipe = Recipe(
        requests=[
            Request(
                method="POST",
                path="/profile",
                role="customer_a",
                body=urlencode({"username": SSTI_PROBE}),
                content_type="application/x-www-form-urlencoded",
            ),
            Request(method="GET", path="/profile", role="customer_a"),
        ],
        oracle="ssti-arith",
        args={"expected": SSTI_EXPECTED, "raw": SSTI_PROBE},
    )
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        yield Candidate(
            Location(method="POST", route="/profile", parameter="username"),
            recipe,
            signal,
            tuple(evidence_of(r) for r in responses),
        )
