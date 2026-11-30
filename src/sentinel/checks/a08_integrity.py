"""A08:2025 Software or Data Integrity Failures.

SRI is a passive parse of the page's own HTML (the CDN URL is never fetched; the scope guard
would block it anyway). The upload probe sends only harmless content from a scanner identity.
"""

import re
from collections.abc import Iterator, Mapping, Sequence

import httpx

from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, attempt, oracle
from sentinel.safety.http import evidence_of

SRI = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"  # 2.3 Low
UPLOAD = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"  # 5.3 Medium

_TAG = re.compile(r"<(script|link)\b([^>]*)>", re.I)
_ATTR = re.compile(r"""([a-zA-Z-]+)\s*=\s*("|')(.*?)\2""")


def _attrs(raw: str) -> dict[str, str]:
    return {m.group(1).lower(): m.group(3) for m in _ATTR.finditer(raw)}


def third_party_gaps(page: httpx.Response) -> list[str]:
    """Cross-origin <script src>/<link rel=stylesheet> on the page that carry no integrity."""
    base = page.url
    gaps = set()
    for match in _TAG.finditer(page.text):
        kind = match.group(1).lower()
        attrs = _attrs(match.group(2))
        if kind == "script":
            url = attrs.get("src", "")
        elif attrs.get("rel", "").lower() == "stylesheet":  # preconnect/preload load nothing
            url = attrs.get("href", "")
        else:
            continue
        if not url:
            continue
        try:
            resolved = base.join(url)
        except httpx.InvalidURL:
            continue
        if (resolved.scheme, resolved.host, resolved.port) == (base.scheme, base.host, base.port):
            continue  # same-origin: SRI is for third-party subresources
        if not attrs.get("integrity", "").strip():  # empty integrity counts as missing
            gaps.add(f"{kind} {resolved.host}{resolved.path}")
    return sorted(gaps)


@oracle("sri-missing")
def sri_missing(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    gaps = third_party_gaps(responses[-1])
    if gaps:
        return "third-party resource(s) loaded without Subresource Integrity: " + ", ".join(gaps)
    return None


@check(
    id="A08-SRI",
    owasp="A08:2025 Software or Data Integrity Failures",
    cwe="CWE-494",
    wstg="WSTG-CONF-12",
    cvss_vector=SRI,
    mode="safe",
    max_confidence="certain",
    title="Third-party resource without Subresource Integrity",
    impact=(
        "The page loads script or styles from a third-party CDN with no integrity hash, so if "
        "that CDN or its DNS is compromised, attacker-controlled code runs in every visitor's "
        "session."
    ),
    remediation=(
        "Add an integrity (SRI) hash and crossorigin attribute to every third-party <script> and "
        "stylesheet <link>, or self-host the resource so its contents are under your control."
    ),
)
def sri(ctx: Context) -> Iterator[Candidate]:
    recipe = Recipe(requests=[Request(path="/")], oracle="sri-missing")
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        location = Location(method="GET", route="/")
        yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))


UPLOAD_PATH = "/file-upload"  # Juice Shop complaint upload; discovery mines only /api and /rest
BOUNDARY = "sentinelUploadBoundary"


def _multipart(filename: str, content_type: str, content: str) -> str:
    return (
        f"--{BOUNDARY}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n"
        f"\r\n"
        f"{content}\r\n"
        f"--{BOUNDARY}--\r\n"
    )


@oracle("upload-unvalidated")
def upload_unvalidated(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    disallowed, oversized = responses[0], responses[1]
    # Type accepted while an oversized file is rejected => the endpoint validates size, not type.
    if disallowed.is_success and oversized.status_code >= 400:
        return (
            f"upload accepted a disallowed type (text/html, HTTP {disallowed.status_code}) while "
            f"rejecting an oversized file (HTTP {oversized.status_code}): type is not validated"
        )
    return None


@check(
    id="A08-UPLOAD",
    owasp="A08:2025 Software or Data Integrity Failures",
    cwe="CWE-434",
    wstg="WSTG-BUSL-09",
    cvss_vector=UPLOAD,
    mode="active",  # posts files; needs --mode active and allow_active on the asset
    max_confidence="certain",
    profile="juice-shop",
    requires=("customer_a",),
    title="File upload does not validate file type",
    impact=(
        "The upload endpoint accepts a file type its own declared policy disallows (the form "
        "offers only PDF and ZIP), so server-side type validation is not enforced and cannot be "
        "relied on to keep unexpected content out."
    ),
    remediation=(
        "Validate uploads server-side against an allowlist of expected types (by content, not "
        "just extension) and enforce the declared size limit, rejecting anything else with a 4xx."
    ),
)
def upload(ctx: Context) -> Iterator[Candidate]:
    content_type = f"multipart/form-data; boundary={BOUNDARY}"
    disallowed = Request(
        method="POST",
        path=UPLOAD_PATH,
        role="customer_a",
        body=_multipart(
            "sentinel-{{random}}.html", "text/html", "<html>sentinel upload probe</html>"
        ),
        content_type=content_type,
    )
    # {{pad:N}} fills N chars at send time, so the 500 KB body is never stored in the recipe.
    oversized = Request(
        method="POST",
        path=UPLOAD_PATH,
        role="customer_a",
        body=_multipart("sentinel-{{random}}.pdf", "application/pdf", "{{pad:500000}}"),
        content_type=content_type,
    )
    recipe = Recipe(requests=[disallowed, oversized], oracle="upload-unvalidated")
    signal, responses = attempt(ctx.client, ctx.identities, recipe)
    if signal:
        location = Location(method="POST", route=UPLOAD_PATH, parameter="type")
        yield Candidate(location, recipe, signal, tuple(evidence_of(r) for r in responses))
