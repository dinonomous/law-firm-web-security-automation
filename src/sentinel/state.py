"""Cross-run dedup and lifecycle. The state file holds findings without evidence or bodies."""

import hashlib
from dataclasses import dataclass
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from sentinel.registry import Coverage, Location
from sentinel.report import Finding
from sentinel.verify import RANK

OPEN = frozenset({"new", "recurring", "reopened"})
_STATE = TypeAdapter(dict[str, Finding])


class StateError(Exception):
    """The state file exists but cannot be trusted."""


@dataclass(frozen=True)
class Diff:
    observed: list[Finding]  # seen this run, lifecycle new/recurring/reopened
    fixed: list[Finding]  # open before, check ran cleanly this run, not seen
    untested: list[Finding]  # open before, check skipped or errored: status left untouched
    tracked: dict[str, Finding]  # everything to persist


def fingerprint(check_id: str, asset: str, location: Location) -> str:
    # Route templates only: never concrete ids, tokens, payload markers or timestamps.
    key = "|".join((check_id, asset, location.method, location.route, location.parameter))
    return hashlib.sha256(key.encode()).hexdigest()


def load(path: Path) -> dict[str, Finding] | None:
    """None means no prior state: this run is the baseline."""
    try:
        return _STATE.validate_json(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValidationError) as e:
        raise StateError(f"{path}: {e}") from e


def save(path: Path, tracked: dict[str, Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    stripped = {fp: tracked[fp].model_copy(update={"evidence": []}) for fp in sorted(tracked)}
    path.write_bytes(_STATE.dump_json(stripped, indent=2) + b"\n")


def _escalated(old: Finding, new: Finding) -> bool:
    band_up = new.priority.band != old.priority.band and new.priority.score > old.priority.score
    firm_now = RANK[old.confidence] < RANK["firm"] <= RANK[new.confidence]
    return band_up or firm_now


def diff(
    prior: dict[str, Finding] | None, current: list[Finding], coverage: list[Coverage], now: str
) -> Diff:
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
    ran = {(c.check_id, c.asset) for c in coverage if c.status == "ran"}
    fixed, untested = [], []
    for fp, old in sorted(prior.items()):
        if fp in observed or old.lifecycle_status not in OPEN:
            continue
        if (old.check_id, old.asset) in ran:
            tracked[fp] = old.model_copy(update={"lifecycle_status": "fixed", "escalated": False})
            fixed.append(tracked[fp])
        else:
            untested.append(old)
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
