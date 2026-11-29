"""A02:2025 Security Misconfiguration."""

import re
from collections.abc import Iterator, Mapping, Sequence

import httpx

from sentinel.http import evidence_of
from sentinel.registry import Candidate, Context, Location, check
from sentinel.verify import Recipe, Request, execute, oracle

HEADERS = (
    "content-security-policy",
    "permissions-policy",
    "referrer-policy",
    "x-content-type-options",
    "x-frame-options",
)
HSTS = "strict-transport-security"
UNSAFE_REFERRER = frozenset({"unsafe-url", "no-referrer-when-downgrade"})


@oracle("header-weak")
def header_weak(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    headers = responses[-1].headers
    name = args["header"]
    value = headers.get(name, "").strip()
    match name:
        case "x-content-type-options":
            ok = value.lower() == "nosniff"
        case "x-frame-options":
            # CSP frame-ancestors supersedes X-Frame-Options: either one stops framing.
            csp = headers.get("content-security-policy", "").lower()
            ok = value.upper() in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp
        case "referrer-policy":
            # Browsers apply the last policy they understand.
            ok = bool(value) and value.split(",")[-1].strip().lower() not in UNSAFE_REFERRER
        case "strict-transport-security":
            max_age = re.search(r"max-age=(\d+)", value, re.I)
            ok = max_age is not None and int(max_age.group(1)) > 0
        case _:
            ok = bool(value)
    if ok:
        return None
    if name == "x-frame-options" and not value:
        return "x-frame-options absent and content-security-policy has no frame-ancestors"
    return f"{name} has weak value {value!r}" if value else f"{name} absent"


@check(
    id="A02-HEADERS",
    owasp="A02:2025 Security Misconfiguration",
    cwe="CWE-693",
    wstg="WSTG-CONF-14",
    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
    mode="safe",
    max_confidence="certain",
    title="Missing or weak security header",
    impact=(
        "Browsers are not told to block framing, content sniffing, injected scripts or "
        "referrer leaks, so other flaws on the site are easier to turn against its users."
    ),
    remediation=(
        "Send Content-Security-Policy (including frame-ancestors), X-Content-Type-Options: "
        "nosniff, Referrer-Policy: strict-origin-when-cross-origin and a Permissions-Policy on "
        "every response, and Strict-Transport-Security once the site is served over HTTPS."
    ),
)
def security_headers(ctx: Context) -> Iterator[Candidate]:
    names: tuple[str, ...] = HEADERS
    if ctx.asset.url.startswith("https://"):
        names += (HSTS,)
    else:
        ctx.notes.append(f"{HSTS}: not applicable over http")
    request = Request(path="/")
    responses = execute(
        ctx.client, ctx.identities, Recipe(requests=[request], oracle="header-weak")
    )
    for name in names:
        # Each header is its own finding, so fixing one header closes exactly one finding.
        recipe = Recipe(requests=[request], oracle="header-weak", args={"header": name})
        signal = header_weak(responses, recipe.args)
        if signal:
            location = Location(method="GET", route="/", parameter=name)
            yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))
