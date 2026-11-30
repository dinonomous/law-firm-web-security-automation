"""sentinel scan: discover, run checks, verify, replay what was not seen, score, track
lifecycle, report, alert, gate. sentinel retest: replay open findings only."""

import argparse
import logging
import os
import secrets
from collections.abc import Collection, Mapping
from datetime import UTC, date, datetime
from pathlib import Path

import httpx

from sentinel import __version__, config
from sentinel.engine import discovery, identities, registry, verify
from sentinel.findings import score, state
from sentinel.output import alert, report, sarif
from sentinel.safety import evidence, http, scope

EXIT_OK, EXIT_GATE, EXIT_REFUSED = 0, 1, 2

log = logging.getLogger("sentinel")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan every asset in the scope file")
    retest = commands.add_parser("retest", help="replay open findings only (no discovery)")
    for sub in (scan, retest):
        sub.add_argument("--config", type=Path, default=Path("config/scope.toml"))
        sub.add_argument("--mode", choices=("safe", "active"), default="safe")
        sub.add_argument("--state", type=Path, default=Path(".sentinel/state.json"))
        sub.add_argument("--out", type=Path, default=Path("reports"))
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
        compliance=report.compliance(spec.owasp),
        lifecycle_status="new",
        first_seen=now,
        last_seen=now,
        escalated=False,
    )


def _retest(
    client: httpx.Client,
    ids: Mapping[str, identities.Identity],
    finding: report.Finding,
    now: str,
) -> report.Retest:
    outcome, reason = verify.replay(client, ids, finding.replay)
    return report.Retest(outcome=outcome, at=now, reason=evidence.redact(reason))


def _replay_unseen(
    client: httpx.Client,
    ids: Mapping[str, identities.Identity],
    unseen: list[report.Finding],
    coverage: list[registry.Coverage],
    now: str,
) -> dict[str, report.Retest]:
    """Retest prior open findings this scan did not observe, before any is called fixed."""
    rows = {c.check_id: c for c in coverage}
    retests = {}
    for f in unseen:
        row = rows.get(f.check_id)
        if row is None or row.status != "ran":
            # Coverage rule: a check that did not run proves nothing, so nothing is replayed
            # either (this covers --checks subsets and an unreachable target).
            detail = f"check {row.status}: {row.detail}" if row else "check not in this build"
            retests[f.id] = report.Retest(outcome="not-retested", at=now, reason=detail)
        elif f.replay.replay_limit:
            # The recipe cannot judge itself; the check just ran fresh (new CAPTCHA, fresh
            # log read) and did not see it, which is the only re-test this finding has.
            reason = f"check re-ran fresh and did not observe it ({f.replay.replay_limit})"
            retests[f.id] = report.Retest(outcome="fixed", at=now, reason=reason)
        else:
            retests[f.id] = _retest(client, ids, f, now)
    return retests


AssetResult = tuple[
    list[report.Finding], list[registry.Coverage], list[str] | None, dict[str, report.Retest]
]


def _scan_asset(
    asset: config.Asset,
    args: argparse.Namespace,
    run_id: str,
    selected: Collection[str] | None,
    prior_open: list[report.Finding],
    scoring: config.Scoring,
    now: str,
) -> AssetResult:
    """Findings, coverage, discovered routes (None if discovery failed) and replay outcomes."""
    with http.client(asset, active=args.mode == "active", run_id=run_id) as client:
        try:
            surface = discovery.discover(client)
            ids, unavailable = identities.provision(client, asset, run_id)
        except (httpx.HTTPError, http.Refused, scope.OutOfScope) as e:
            # Unreachable means "not tested", never "fixed": every check is recorded skipped.
            log.warning("%s: target unavailable: %s", asset.name, e)
            coverage = registry.skip_all(asset.name, f"target unavailable: {type(e).__name__}")
            return [], coverage, None, _replay_unseen(client, {}, prior_open, coverage, now)
        for role, reason in sorted(unavailable.items()):
            log.info("%s: %s unavailable: %s", asset.name, role, reason)
        active = args.mode == "active" and asset.allow_active
        ctx = registry.Context(asset, client, ids, surface, active, args.config.parent)
        observations, coverage = registry.run(ctx, unavailable, selected)
        findings = [_finding(o, asset, scoring, now) for o in observations]
        seen = {f.id for f in findings}
        unseen = [f for f in prior_open if f.id not in seen]
        return (
            findings,
            coverage,
            list(surface.routes),
            _replay_unseen(client, ids, unseen, coverage, now),
        )


def _start() -> tuple[str, str]:
    started = datetime.now(UTC).replace(microsecond=0)
    return f"{started:%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}", started.isoformat()


def _open_on(prior: state.State | None, asset: str) -> list[report.Finding]:
    findings = prior.findings.values() if prior else []
    return sorted(
        (f for f in findings if f.asset == asset and f.lifecycle_status in state.OPEN),
        key=lambda f: f.id,
    )


def _publish(
    out: Path,
    cfg: config.Config,
    run: report.Run,
    result: state.Diff,
    coverage: list[registry.Coverage],
    routes: dict[str, list[str]],
    new_routes: dict[str, list[str]],
) -> None:
    checks = registry.CHECKS
    rep = report.Report(
        run=run,
        scoring=cfg.scoring,
        assets=cfg.assets,
        findings=report.ordered(result.observed),
        fixed=report.ordered(result.fixed),
        untested=report.ordered(result.untested),
        coverage=coverage,
        checks={i: checks[i].title for i in sorted(checks)},
        routes=routes,
        new_routes=new_routes,
    )
    report.write(out, rep)
    sarif.write(out, rep)
    for f in rep.findings:
        retest = f" retest:{f.retest.outcome}" if f.retest else ""
        print(
            f"{f.priority.band} {f.priority.score:>4} {f.severity:<8} {f.confidence:<9} "
            f"{f.lifecycle_status:<9} {f.asset:<15} {f.check_id} "
            f"{f.location.method} {f.location.route} {f.location.parameter}".rstrip()
            + retest
        )


def _load(args: argparse.Namespace, command: str) -> tuple[config.Config, state.State | None]:
    try:
        return config.load(args.config, date.today()), state.load(args.state)
    except (config.ConfigError, state.StateError) as e:
        raise Refusal(f"refusing to {command}: {e}") from e


class Refusal(Exception):
    """Config, scope, authorization or state problem: exit 2 before any request."""


def scan(args: argparse.Namespace) -> int:
    cfg, prior = _load(args, "scan")
    checks = registry.load_checks()
    selected = set(args.checks.split(",")) if args.checks else None
    if selected and (unknown := selected - checks.keys()):
        raise Refusal(f"refusing to scan: unknown check ids {', '.join(sorted(unknown))}")

    run_id, now = _start()
    findings: list[report.Finding] = []
    coverage: list[registry.Coverage] = []
    retests: dict[str, report.Retest] = {}
    old_routes = prior.routes if prior else {}
    routes = dict(old_routes)
    new_routes: dict[str, list[str]] = {}
    for asset in cfg.assets:
        log.info("%s: scanning %s", asset.name, asset.url)
        found, rows, discovered, replayed = _scan_asset(
            asset, args, run_id, selected, _open_on(prior, asset.name), cfg.scoring, now
        )
        findings += found
        coverage += rows
        retests |= replayed
        # A failed discovery keeps the last route list, so the next diff is not all "new".
        if discovered is not None:
            new_routes[asset.name] = sorted(set(discovered) - set(old_routes.get(asset.name, [])))
            routes[asset.name] = discovered

    baseline = prior is None
    result = state.diff(prior.findings if prior else None, findings, retests, now)
    state.save(args.state, state.State(findings=result.tracked, routes=routes))
    tripped = state.gate(result, baseline=baseline)
    run = report.Run(
        id=run_id,
        started_at=now,
        mode=args.mode,
        sentinel_version=__version__,
        baseline=baseline,
        gate_tripped_by=sorted(f.id for f in tripped),
    )
    _publish(args.out, cfg, run, result, coverage, routes, {} if baseline else new_routes)
    alerts = alert.select(result.observed, baseline)
    link = alert.run_link(os.environ, args.out)
    alert.send(args.out, alert.payload(run, cfg.assets, alerts, link))
    print(
        f"run {run_id}: {len(result.observed)} findings, {len(result.fixed)} fixed, "
        f"{len(result.untested)} not retested, {len(alerts)} alerted, "
        f"{'baseline run, ' if baseline else ''}"
        f"gate {'TRIPPED' if tripped else 'passed'}; report in {args.out}/"
    )
    return EXIT_GATE if tripped else EXIT_OK


def retest(args: argparse.Namespace) -> int:
    cfg, prior = _load(args, "retest")
    if prior is None:
        raise Refusal(f"refusing to retest: no state at {args.state} (run a scan first)")
    registry.load_checks()  # registers the oracles the stored recipes name
    run_id, now = _start()
    retests: dict[str, report.Retest] = {}
    for asset in cfg.assets:
        if not (open_findings := _open_on(prior, asset.name)):
            continue
        log.info("%s: retesting %d open findings", asset.name, len(open_findings))
        with http.client(asset, active=args.mode == "active", run_id=run_id) as client:
            # Fresh identities: recipes name roles, never the ids or tokens of the scan run.
            ids, unavailable = identities.provision(client, asset, run_id)
            for role, reason in sorted(unavailable.items()):
                log.info("%s: %s unavailable: %s", asset.name, role, reason)
            for f in open_findings:
                retests[f.id] = _retest(client, ids, f, now)
    result = state.diff(prior.findings, [], retests, now)
    state.save(args.state, state.State(findings=result.tracked, routes=prior.routes))
    run = report.Run(
        id=run_id,
        command="retest",
        started_at=now,
        mode=args.mode,
        sentinel_version=__version__,
        baseline=False,
        gate_tripped_by=[],
    )
    _publish(args.out, cfg, run, result, [], prior.routes, {})
    print(
        f"retest {run_id}: {len(result.observed)} still vulnerable, {len(result.fixed)} fixed, "
        f"{len(result.untested)} not retested; report in {args.out}/"
    )
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    for handler in logging.getLogger().handlers:
        # On the handler, not a logger: records propagated from httpx skip logger filters.
        handler.addFilter(evidence.log_filter)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        return scan(args) if args.command == "scan" else retest(args)
    except Refusal as e:
        log.error("%s", e)
        return EXIT_REFUSED
