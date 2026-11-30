"""A10:2025 Mishandling of Exceptional Conditions."""

import re
from collections.abc import Iterator, Mapping, Sequence

import httpx

from sentinel.engine.discovery import prefix_of
from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, attempt, oracle
from sentinel.safety.http import evidence_of

JSON = "application/json"
# Malformed JSON, wrong types, and a value bigger than common body-size limits.
BODIES = (
    '{"email":',
    '{"email":123,"password":["x"]}',
    '{"email":"{{pad:200000}}","password":"x"}',
)

_STACK = re.compile(
    r"[\w/\\.-]{1,200}\.(?:[cm]?js|ts):\d+:\d+"  # Node / V8
    r"|File (?:\"|&quot;)[^\"&]+(?:\"|&quot;), line \d+"  # Python
    r"|\bat [\w$.]+\([\w$]+\.(?:java|kt):\d+\)"  # JVM
    r"|\bin \S{1,200}:line \d+"  # .NET
    r"|\S{1,200}\.php(?:\(\d+\)|:\d+| on line \d+)"  # PHP
)
_FRAMEWORK = re.compile(
    r"\b(?:Express|Django|Werkzeug|Flask|Rails|Laravel|Spring|ASP\.NET|Tomcat|Jetty|Kestrel|PHP)"
    r"[ /]v?[\^~]?\d+(?:\.\d+)+"
)


@oracle("error-leak")
def error_leak(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """Stack frames on any error status, or a framework version on a 5xx.

    A version banner on a 4xx (nginx's own 404 page) is a banner, not an unhandled error.
    """
    leaks = []
    for response in responses:
        if response.status_code < 400:
            continue
        stack = _STACK.search(response.text)
        version = _FRAMEWORK.search(response.text) if response.is_server_error else None
        found = [f"stack frame {m.group()!r}" for m in (stack,) if m]
        found += [f"framework version {m.group()!r}" for m in (version,) if m]
        if found:
            request = response.request
            leaks.append(
                f"HTTP {response.status_code} to {request.method} {request.url.path}: "
                + ", ".join(found)
            )
    return "; ".join(leaks) or None


@check(
    id="A10-ERROR-HANDLING",
    owasp="A10:2025 Mishandling of Exceptional Conditions",
    cwe="CWE-209",
    wstg="WSTG-ERRH-01",
    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    mode="safe",
    max_confidence="certain",
    title="Unhandled error leaks stack trace or framework version",
    impact=(
        "Unexpected input makes the server reveal internal file paths, code structure and "
        "framework versions, which shortens an attacker's path to a targeted exploit."
    ),
    remediation=(
        "Handle errors in one global handler that returns a generic message and a "
        "correlation id, log details server-side only, disable framework debug error pages, "
        "and answer malformed or oversized input with a 4xx instead of an exception."
    ),
)
def error_handling(ctx: Context) -> Iterator[Candidate]:
    probes = [
        Request(path=prefix + "sentinel-{{random}}") for prefix in sorted(ctx.surface.not_found)
    ]
    if ctx.asset.login_path:
        # The designated login POST is the only body safe mode may send.
        path = ctx.asset.login_path
        probes += [Request(method="POST", path=path, body=b, content_type=JSON) for b in BODIES]
    hits: dict[str, list[tuple[Request, httpx.Response]]] = {}
    for probe in probes:
        signal, responses = attempt(
            ctx.client, ctx.identities, Recipe(requests=[probe], oracle="error-leak")
        )
        if signal:
            hits.setdefault(prefix_of(probe.path), []).append((probe, responses[0]))
    # One finding per asset and prefix: every probe under /rest/ is the same root cause.
    for prefix, pairs in sorted(hits.items()):
        recipe = Recipe(requests=[p for p, _ in pairs], oracle="error-leak")
        responses = [r for _, r in pairs]
        yield Candidate(
            Location(method="*", route=f"{prefix}*"),
            recipe,
            error_leak(responses, {}) or "",
            tuple(evidence_of(r) for r in responses),
        )
