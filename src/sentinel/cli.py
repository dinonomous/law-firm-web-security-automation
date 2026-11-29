"""sentinel scan: discover, run checks, verify, score, track lifecycle, report, gate."""

import argparse
import logging
import secrets
from collections.abc import Collection
from datetime import UTC, date, datetime
from pathlib import Path

import httpx

from sentinel import (
    __version__,
    config,
    discovery,
    evidence,
    http,
    identities,
    registry,
    report,
    scope,
    score,
    state,
)

EXIT_OK, EXIT_GATE, EXIT_REFUSED = 0, 1, 2

log = logging.getLogger("sentinel")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan every asset in the scope file")
    scan.add_argument("--config", type=Path, default=Path("config/scope.toml"))
    scan.add_argument("--mode", choices=("safe", "active"), default="safe")
    scan.add_argument("--state", type=Path, default=Path(".sentinel/state.json"))
    scan.add_argument("--out", type=Path, default=Path("reports"))
    scan.add_argument("--checks", help="comma-separated check ids (default: all)")
    return parser


def _finding(
    observation: registry.Observation, asset: config.Asset, scoring: config.Scoring, now: str
) -> report.Finding:
    spec, candidate = observation.spec, observation.candidate
    base, severity = score.cvss(observation.cvss_vector)
    location = candidate.location
    return report.Finding(
        id=state.fingerprint(spec.id, asset.name, location),
        check_id=spec.id,
        title=f"{spec.title}: {location.parameter}" if location.parameter else spec.title,
        owasp_category=spec.owasp,
        cwe=spec.cwe,
        wstg=spec.wstg,
        asset=asset.name,
        location=location,
        severity=severity,
        cvss=report.Cvss(vector=observation.cvss_vector, score=base),
        priority=score.priority(base, asset, scoring),
        confidence=observation.confidence,
        verification_status="reproduced" if observation.reproduced else "not-reproduced",
        signal=evidence.redact(candidate.signal),
        evidence=list(candidate.evidence),
        impact=spec.impact,
        remediation=spec.remediation,
        replay=candidate.recipe,
        lifecycle_status="new",
        first_seen=now,
        last_seen=now,
        escalated=False,
    )


def _scan_asset(
    asset: config.Asset,
    active_mode: bool,
    run_id: str,
    selected: Collection[str] | None,
    config_dir: Path,
) -> tuple[list[registry.Observation], list[registry.Coverage]]:
    with http.client(asset, active=active_mode, run_id=run_id) as client:
        try:
            surface = discovery.discover(client)
            ids, unavailable = identities.provision(client, asset, run_id)
        except (httpx.HTTPError, http.Refused, scope.OutOfScope) as e:
            # Unreachable means "not tested", never "fixed": every check is recorded skipped.
            log.warning("%s: target unavailable: %s", asset.name, e)
            return [], registry.skip_all(asset.name, f"target unavailable: {type(e).__name__}")
        for role, reason in sorted(unavailable.items()):
            log.info("%s: %s unavailable: %s", asset.name, role, reason)
        active = active_mode and asset.allow_active
        ctx = registry.Context(asset, client, ids, surface, active, config_dir)
        return registry.run(ctx, unavailable, selected)


def scan(args: argparse.Namespace) -> int:
    try:
        cfg = config.load(args.config, date.today())
        prior = state.load(args.state)
    except (config.ConfigError, state.StateError) as e:
        log.error("refusing to scan: %s", e)
        return EXIT_REFUSED
    checks = registry.load_checks()
    selected = set(args.checks.split(",")) if args.checks else None
    if selected and (unknown := selected - checks.keys()):
        log.error("refusing to scan: unknown check ids %s", ", ".join(sorted(unknown)))
        return EXIT_REFUSED

    started = datetime.now(UTC).replace(microsecond=0)
    run_id = f"{started:%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    now = started.isoformat()
    findings: list[report.Finding] = []
    coverage: list[registry.Coverage] = []
    for asset in cfg.assets:
        log.info("%s: scanning %s", asset.name, asset.url)
        observations, rows = _scan_asset(
            asset, args.mode == "active", run_id, selected, args.config.parent
        )
        findings += [_finding(o, asset, cfg.scoring, now) for o in observations]
        coverage += rows

    result = state.diff(prior, findings, coverage, now)
    state.save(args.state, result.tracked)
    tripped = state.gate(result, baseline=prior is None)
    run = report.Run(
        id=run_id,
        started_at=now,
        mode=args.mode,
        sentinel_version=__version__,
        baseline=prior is None,
        gate_tripped_by=sorted(f.id for f in tripped),
    )
    report.write(
        args.out,
        report.Report(
            run=run,
            scoring=cfg.scoring,
            assets=cfg.assets,
            findings=report.ordered(result.observed),
            fixed=report.ordered(result.fixed),
            untested=report.ordered(result.untested),
            coverage=coverage,
            checks={i: checks[i].title for i in sorted(checks)},
        ),
    )
    for f in report.ordered(result.observed):
        print(
            f"{f.priority.band} {f.priority.score:>4} {f.severity:<8} {f.confidence:<9} "
            f"{f.lifecycle_status:<9} {f.asset:<15} {f.check_id} "
            f"{f.location.method} {f.location.route} {f.location.parameter}".rstrip()
        )
    print(
        f"run {run_id}: {len(result.observed)} findings, {len(result.fixed)} fixed, "
        f"{'baseline run, ' if prior is None else ''}"
        f"gate {'TRIPPED' if tripped else 'passed'}; report in {args.out}/"
    )
    return EXIT_GATE if tripped else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    for handler in logging.getLogger().handlers:
        # On the handler, not a logger: records propagated from httpx skip logger filters.
        handler.addFilter(evidence.log_filter)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return scan(args)
