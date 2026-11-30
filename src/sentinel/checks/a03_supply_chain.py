"""A03:2025 Software Supply Chain Failures.

Front-end libraries and versions are read from the same-origin page and from third-party
script/link URLs by PARSING the URL text (the third-party URL is never fetched: the scope
guard would block it, and a scan must make no third-party request). Versions are matched
against the committed OSV snapshot in data/advisories.json with a small semver compare.
Version inference can be wrong (a URL can lie), so the check is capped at Firm.
"""

import json
import re
from collections.abc import Iterator, Mapping, Sequence
from importlib.resources import files
from typing import TypedDict

import httpx

from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, execute, oracle
from sentinel.safety.http import evidence_of

LOW = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"  # 2.1


class Advisory(TypedDict):
    """One advisory as stored in data/advisories.json (built by scripts/refresh_advisories.py)."""

    id: str
    aliases: list[str]
    summary: str
    severity: str | None
    ranges: list[dict[str, str | None]]


# href/src attribute values, third-party ones included. Parsed as strings, never requested.
_TAG_URL = re.compile(r"""(?:src|href)\s*=\s*["']([^"'>]+)""", re.I)
# A library name + version from a URL: cdnjs/jsdelivr "/(ajax/)libs/<name>/<ver>/", npm-style
# "<name>@<ver>", or a versioned filename "<name>-<ver>(.min).js|css".
_FROM_URL = (
    re.compile(r"/(?:ajax/)?libs/([a-z0-9._-]+)/(\d+\.\d+(?:\.\d+)?)/", re.I),
    re.compile(r"/([a-z0-9._-]+)@(\d+\.\d+(?:\.\d+)?)[/)]", re.I),
    re.compile(r"/([a-z][a-z0-9._-]*?)-(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)\b", re.I),
)


def _vtuple(version: str) -> tuple[int, ...]:
    """Leading integers of each dotted component; pre-release suffixes are ignored (cap Firm)."""
    out = []
    for part in version.split("."):
        digits = re.match(r"\d+", part)
        out.append(int(digits.group()) if digits else 0)
    return tuple(out)


def _le(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) <= b + (0,) * (width - len(b))


def affected(version: str, rng: Mapping[str, str | None]) -> bool:
    """version in [introduced, fixed) and <= last_affected, with missing bounds open."""
    v = _vtuple(version)
    if not _le(_vtuple(rng["introduced"] or "0"), v):
        return False
    if rng.get("fixed") and _le(_vtuple(rng["fixed"] or ""), v):
        return False  # fixed is exclusive: version >= fixed is safe
    return not (rng.get("last_affected") and not _le(v, _vtuple(rng["last_affected"] or "")))


def components(html: str) -> set[tuple[str, str, str]]:
    """(library, version, source-url) for every versioned library URL on the page."""
    out: set[tuple[str, str, str]] = set()
    for url in _TAG_URL.findall(html):
        for pattern in _FROM_URL:
            match = pattern.search(url)
            if match:
                out.add((match.group(1).lower(), match.group(2), url))
                break
    return out


def _advisories() -> dict[str, list[Advisory]]:
    data = json.loads(files("sentinel").joinpath("data/advisories.json").read_text("utf-8"))
    return {p["name"].lower(): p["advisories"] for p in data["packages"]}


def _named(advisory: Advisory) -> str:
    cves = sorted(a for a in advisory["aliases"] if a.startswith("CVE-"))
    return cves[0] if cves else advisory["id"]


@oracle("vulnerable-component")
def vulnerable_component(
    responses: Sequence[httpx.Response], args: Mapping[str, str]
) -> str | None:
    """Reproduction: the same library URL is still referenced by the page."""
    needle = args.get("needle", "")
    return f"page still references {needle}" if needle and needle in responses[-1].text else None


@check(
    id="A03-COMPONENTS",
    owasp="A03:2025 Software Supply Chain Failures",
    cwe="CWE-1395",
    wstg="WSTG-CONF-01",
    cvss_vector=LOW,
    mode="safe",
    max_confidence="firm",  # inferred from a URL, never a probe of the running library
    title="Front-end library with known vulnerabilities",
    impact=(
        "The site loads a JavaScript library version with publicly documented "
        "vulnerabilities, so a known exploit may work against its users without any new "
        "research by the attacker."
    ),
    remediation=(
        "Upgrade the library to a patched release, pin the version, and track front-end "
        "dependencies against an advisory feed so new CVEs are noticed."
    ),
)
def supply_chain(ctx: Context) -> Iterator[Candidate]:
    page = execute(
        ctx.client,
        ctx.identities,
        Recipe(requests=[Request(path="/")], oracle="vulnerable-component"),
    )[-1]
    advisories = _advisories()
    evidence = (evidence_of(page),)
    for name, version, url in sorted(components(page.text)):
        hits = [
            adv
            for adv in advisories.get(name, [])
            if any(affected(version, r) for r in adv["ranges"])
        ]
        if not hits:
            continue
        ids = ", ".join(sorted({_named(adv) for adv in hits}))
        signal = f"{name} {version} is affected by {len(hits)} known advisory(ies): {ids}"
        recipe = Recipe(
            requests=[Request(path="/")], oracle="vulnerable-component", args={"needle": url}
        )
        yield Candidate(
            Location(method="GET", route="/", parameter=f"{name}@{version}"),
            recipe,
            signal,
            evidence,
        )
