"""Cross-run dedup and lifecycle. The state file holds findings without evidence or bodies."""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from sentinel.engine.registry import Location
from sentinel.engine.verify import RANK
from sentinel.findings.model import Finding, Retest

OPEN = frozenset({"new", "recurring", "reopened"})


class State(BaseModel):
    # Forbid unknown keys: the pre-routes flat {fingerprint: finding} file would otherwise load
    # as an empty state, and every finding would come back "new" and trip the gate.
    model_config = ConfigDict(extra="forbid")

    findings: dict[str, Finding] = {}
    # Routes discovered per asset on its last successful discovery: the attack-surface diff.
    routes: dict[str, list[str]] = {}


class StateError(Exception):
    """The state file exists but cannot be trusted."""


@dataclass(frozen=True)
class Diff:
    observed: list[Finding]  # seen this run (by its check or by replay), still open
    fixed: list[Finding]  # open before, replayed this run and the oracle stayed silent
    untested: list[Finding]  # open before, could not be retested: status left untouched
    tracked: dict[str, Finding]  # everything to persist


def fingerprint(check_id: str, asset: str, location: Location) -> str:
    # Route templates only: never concrete ids, tokens, payload markers or timestamps.
    key = "|".join((check_id, asset, location.method, location.route, location.parameter))
    return hashlib.sha256(key.encode()).hexdigest()


def load(path: Path) -> State | None:
    """None means no prior state: this run is the baseline."""
    try:
        return State.model_validate_json(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValidationError) as e:
        raise StateError(f"{path}: {e}") from e


def save(path: Path, state: State) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    stripped = State(
        findings={
            fp: state.findings[fp].model_copy(update={"evidence": []})
            for fp in sorted(state.findings)
        },
        routes={asset: sorted(state.routes[asset]) for asset in sorted(state.routes)},
    )
    path.write_text(stripped.model_dump_json(indent=2) + "\n")


def _escalated(old: Finding, new: Finding) -> bool:
    band_up = new.priority.band != old.priority.band and new.priority.score > old.priority.score
    firm_now = RANK[old.confidence] < RANK["firm"] <= RANK[new.confidence]
    return band_up or firm_now


def diff(
    prior: dict[str, Finding] | None,
    current: list[Finding],
    retests: Mapping[str, Retest],
    now: str,
) -> Diff:
    """`retests` holds the replay outcome of prior open findings this run did not observe.

    Not being observed is never enough to call a finding fixed (discovery can miss a route):
    only a replay whose oracle stays silent is. A replay that fires keeps it open.
    """
    prior = prior or {}
    tracked = dict(prior)
    observed: dict[str, Finding] = {}
    for finding in current:
        old = prior.get(finding.id)
        if old is None:
            update = {"lifecycle_status": "new", "first_seen": now, "escalated": False}
        else:
            status = "reopened" if old.lifecycle_status == "fixed" else "recurring"
            update = {
                "lifecycle_status": status,
                "first_seen": old.first_seen,
                "escalated": _escalated(old, finding),
            }
        observed[finding.id] = tracked[finding.id] = finding.model_copy(
            update=update | {"last_seen": now}
        )
    fixed, untested = [], []
    for fp, old in sorted(prior.items()):
        if fp in observed or old.lifecycle_status not in OPEN:
            continue
        retest = retests.get(fp)
        if retest is None:
            untested.append(old)
            continue
        if retest.outcome == "fixed":
            changes = {"retest": retest, "escalated": False, "lifecycle_status": "fixed"}
            tracked[fp] = old.model_copy(update=changes)
            fixed.append(tracked[fp])
        elif retest.outcome == "still-vulnerable":
            # The scan missed it (e.g. discovery lost the route) but the replay still fires.
            changes = {
                "retest": retest,
                "lifecycle_status": "recurring",
                "last_seen": now,
                "escalated": False,
            }
            observed[fp] = tracked[fp] = old.model_copy(update=changes)
        else:
            tracked[fp] = old.model_copy(update={"retest": retest})
            untested.append(tracked[fp])
    return Diff(list(observed.values()), fixed, untested, tracked)


def gate(diff: Diff, baseline: bool) -> list[Finding]:
    """Findings that fail the build: new, reopened or escalated High/Critical at >= Firm."""
    if baseline:
        return []
    return [
        f
        for f in diff.observed
        if (f.lifecycle_status in ("new", "reopened") or f.escalated)
        and f.severity in ("High", "Critical")
        and RANK[f.confidence] >= RANK["firm"]
    ]
