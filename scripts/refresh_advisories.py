#!/usr/bin/env python3
"""Rebuild src/sentinel/data/advisories.json from OSV.

This is the ONLY code in the project that talks to osv.dev, and it runs offline
(by hand or in a maintenance job) so a scan never makes a third-party request:
the scanner reads the committed snapshot only. Querying OSV by package name (no
version) returns every advisory for the package; we keep the SEMVER ranges so the
A03 check can decide membership itself.

    uv run python scripts/refresh_advisories.py

If osv.dev is unreachable, keep the committed snapshot (or hand-write a minimal one)
rather than overwriting it with nothing.
"""

from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path
from typing import Any

import httpx

OSV = "https://api.osv.dev"
OUT = Path(__file__).resolve().parents[1] / "src" / "sentinel" / "data" / "advisories.json"

# Pinned front-end libraries the firm's assets are known to serve. Names + ecosystem
# only; the versions in use are discovered at scan time, not pinned here.
PACKAGES: tuple[tuple[str, str], ...] = (
    ("jquery", "npm"),
    ("bootstrap", "npm"),
    ("lodash", "npm"),
)


def _ranges(events: list[dict[str, str]]) -> list[dict[str, str | None]]:
    """OSV lists range events in order; pair each `introduced` with its terminator."""
    out: list[dict[str, str | None]] = []
    intro: str | None = None
    opened = False
    for event in events:
        if "introduced" in event:
            intro, opened = event["introduced"], True
        elif "fixed" in event:
            out.append({"introduced": intro or "0", "fixed": event["fixed"], "last_affected": None})
            intro, opened = None, False
        elif "last_affected" in event:
            out.append(
                {"introduced": intro or "0", "fixed": None, "last_affected": event["last_affected"]}
            )
            intro, opened = None, False
    if opened:  # introduced with no terminator: vulnerable from `intro` onward
        out.append({"introduced": intro or "0", "fixed": None, "last_affected": None})
    return out


def _advisory(vuln: dict[str, Any], name: str, ecosystem: str) -> dict[str, Any] | None:
    ranges: list[dict[str, str | None]] = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("name") != name or pkg.get("ecosystem") != ecosystem:
            continue
        for rng in affected.get("ranges", []):
            if rng.get("type") == "SEMVER":
                ranges.extend(_ranges(rng.get("events", [])))
    if not ranges:
        return None  # only ECOSYSTEM/GIT ranges: no comparable semver, so skip
    severity = next((s["score"] for s in vuln.get("severity", []) if s.get("score")), None)
    return {
        "id": vuln["id"],
        "aliases": sorted(vuln.get("aliases", [])),
        "summary": vuln.get("summary", ""),
        "severity": severity,
        "ranges": ranges,
    }


def fetch(client: httpx.Client) -> list[dict[str, Any]]:
    queries = [{"package": {"name": n, "ecosystem": e}} for n, e in PACKAGES]
    batch = client.post(f"{OSV}/v1/querybatch", json={"queries": queries}).raise_for_status()
    results = batch.json()["results"]
    packages: list[dict[str, Any]] = []
    for (name, ecosystem), result in zip(PACKAGES, results, strict=True):
        advisories = []
        for ref in result.get("vulns", []):
            vuln = client.get(f"{OSV}/v1/vulns/{ref['id']}").raise_for_status().json()
            advisory = _advisory(vuln, name, ecosystem)
            if advisory:
                advisories.append(advisory)
        advisories.sort(key=lambda a: a["id"])
        packages.append({"name": name, "ecosystem": ecosystem, "advisories": advisories})
    packages.sort(key=lambda p: (p["ecosystem"], p["name"]))
    return packages


def main() -> int:
    try:
        with httpx.Client(timeout=30.0, headers={"User-Agent": "sentinel-advisory-refresh"}) as c:
            packages = fetch(c)
    except httpx.HTTPError as e:
        print(
            f"osv.dev unreachable ({type(e).__name__}): keeping existing snapshot", file=sys.stderr
        )
        return 1
    snapshot = {
        "generated": datetime.date.today().isoformat(),
        "source": "osv.dev",
        "packages": packages,
    }
    OUT.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    total = sum(len(p["advisories"]) for p in packages)
    print(f"wrote {OUT} ({len(packages)} packages, {total} advisories)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
