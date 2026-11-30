"""A09:2025 Security Logging & Alerting Failures.

The scanner sends a few harmless, correlated probes (a failed login, a forced-browse denial,
an injection attempt), each carrying a unique per-run marker, then reads the asset's own
container logs and checks whether each probe left a correlatable trace. Event classes whose
marker never appears are reported: the event happened but produced no observable log signal.

Logs are read with `docker` via subprocess and LIST arguments (never a shell). The asset's
`log_source` is its compose service name; the container is resolved by its compose-service
label so this works regardless of the working directory (a plain `docker compose logs` depends
on the compose project of the current directory). No docker or no matching container means the
logging posture could not be observed, so the check raises and the run records it as errored
(coverage untouched) rather than inventing a finding.
"""

import json
import secrets
import subprocess
import time
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta

import httpx

from sentinel.http import evidence_of
from sentinel.registry import Candidate, Context, Location, SkipCheck, check
from sentinel.verify import Recipe, Request, execute, oracle

MEDIUM = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N"  # 6.9
SETTLE_SECONDS = 2.0  # let the container flush its logs before we read them
# The marker suffix that identifies each event class in the request URL / body.
SUFFIX = {"injection": "inj", "access-denial": "den", "auth-failure": "auth"}


class LogAccessError(SkipCheck):
    """No way to read the asset's logs: a skip, not a finding and not a scan error."""

    """The asset's logs could not be read, so its logging posture was not observed."""


def _run(args: list[str], timeout: float) -> str:
    try:
        # List args, no shell: `args` holds constants and the config-provided service name,
        # never a string interpolated into a command line.
        result = subprocess.run(  # noqa: S603
            args, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise LogAccessError(f"{args[0]} unavailable: {type(e).__name__}") from e
    return result.stdout + result.stderr


def _containers(service: str) -> list[str]:
    out = _run(
        [
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.service={service}",
            "--filter",
            "status=running",
            "--format",
            "{{.ID}}",
        ],
        timeout=10,
    )
    return out.split()


def _logs(service: str, since: str) -> str:
    containers = _containers(service)
    if not containers:
        raise LogAccessError(f"no running container for compose service {service!r}")
    return "\n".join(_run(["docker", "logs", "--since", since, c], timeout=20) for c in containers)


def probes(ctx: Context, token: str) -> list[tuple[str, Request]]:
    """One probe per security-event class, each carrying `token`+class-suffix in the URL (and,
    for the login, in the email). Call with a concrete marker to send, or with "{{random}}" to
    build a stored replay recipe that holds no concrete marker."""
    protected = next(
        (
            route
            for route in ctx.surface.routes
            if route.startswith(("/api/", "/rest/"))
            and route not in (ctx.asset.login_path, ctx.asset.register_path)
        ),
        "/admin",
    )
    out: list[tuple[str, Request]] = [
        ("injection", Request(path=f"/?q={token}inj%27%20OR%201%3D1--")),
        ("access-denial", Request(path=f"{protected}?probe={token}den")),
    ]
    if ctx.asset.login_path:
        out.append(
            (
                "auth-failure",
                Request(
                    method="POST",
                    path=f"{ctx.asset.login_path}?probe={token}auth",
                    body=json.dumps(
                        {"email": f"sentinel-{token}auth@sentinel.test", "password": "sentinel-x"}
                    ),
                    content_type="application/json",
                ),
            )
        )
    return out


@oracle("log-silence")
def log_silence(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    """Reproduction re-sends the probes; the log gap itself is observed in the check body,
    since the generic replay engine cannot read docker logs."""
    return "probes re-delivered" if responses else None


@check(
    id="A09-LOG-SIGNAL",
    owasp="A09:2025 Security Logging & Alerting Failures",
    cwe="CWE-778",
    wstg="WSTG-CONF-02",
    cvss_vector=MEDIUM,
    mode="safe",
    max_confidence="firm",  # one point-in-time read of the logs, not re-verified by the engine
    title="Security events leave no log signal",
    impact=(
        "Failed logins, access-control denials and injection attempts produce no correlatable "
        "log entry, so an attack in progress cannot be detected, investigated or alerted on."
    ),
    remediation=(
        "Log authentication failures, authorization denials and input-validation rejections "
        "with a request/correlation id, ship them to a monitored store, and alert on spikes."
    ),
)
def log_signal(ctx: Context) -> Iterator[Candidate]:
    if not ctx.asset.log_source:
        raise LogAccessError("asset has no log_source configured")
    marker = secrets.token_hex(6)
    sent = probes(ctx, marker)
    since = (datetime.now(UTC) - timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    responses = execute(
        ctx.client, ctx.identities, Recipe(requests=[r for _, r in sent], oracle="log-silence")
    )
    time.sleep(SETTLE_SECONDS)
    logs = _logs(ctx.asset.log_source, since)
    untraced = [cls for cls, _ in sent if f"{marker}{SUFFIX[cls]}" not in logs]
    if not untraced:
        ctx.notes.append(f"all {len(sent)} probe classes left a trace in {ctx.asset.log_source}")
        return
    signal = (
        f"no log entry in {ctx.asset.log_source} for {len(untraced)} of {len(sent)} event "
        f"class(es): {', '.join(untraced)}"
    )
    # The stored replay recipe uses {{random}}, so it holds no concrete marker (fingerprint rule).
    replay = Recipe(
        requests=[r for _, r in probes(ctx, "{{random}}")],
        oracle="log-silence",
        replay_limit="the log gap is read from docker logs, outside the replay; re-judged "
        "only by a fresh scan",
    )
    yield Candidate(
        Location(method="*", route="(log-signal)"),
        replay,
        signal,
        tuple(evidence_of(r) for r in responses),
    )
