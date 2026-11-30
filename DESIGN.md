# DESIGN

Design notes for `sentinel`: what comes next, where automation stops, and how to roll it out
inside a law firm without disrupting attorneys.

## Dependencies (why each one)

Four runtime libraries plus three dev tools, each earning its place; everything else is stdlib
(`tomllib`, `hashlib`, `subprocess`, `argparse`, `secrets`):

- **httpx** — one sync client with request/response event hooks, which is how the scope guard and
  rate limiter sit on *every* request. Sync keeps the oracles readable; throughput is not a goal.
- **pydantic v2** — validates `scope.toml` and the finding schema at the trust boundary, and
  exports the JSON Schema we commit.
- **cvss** — CVSS 4.0 math; hand-rolling it would be error-prone and non-comparable.
- **jinja2** (autoescape on) — the HTML report, where evidence is attacker-controlled and escaping
  is mandatory.
- **ruff**, **mypy**, **pytest** (dev only) — lint, strict types, tests.

The detection logic is entirely our own; no off-the-shelf scanner does the core work.

## What I'd build with two more weeks

1. **More targets, less Juice-Shop-specific profile.** Add the matter-management app to the
   inventory and move the remaining `profile = "juice-shop"` bindings (IDOR basket ids, mass
   assignment, negative-quantity basket, SSTI username) behind a small per-app capability
   descriptor, so onboarding a new asset is config, not code.
2. **Authenticated DOM/stored XSS and active token tampering.** A headless-browser oracle for
   DOM/stored XSS (which the plain-HTTP reflected check can't reach), and a token-tampering check
   for A04 (alg confusion, claim edits) to complement today's passive analysis.
3. **Richer regression.** Chain values from one response into a later request in recipes (today
   they can't), so multi-step business-logic findings become replayable by `retest` rather than
   only by a fresh scan. Add a signed-off "accepted risk" state so known findings can be muted
   without losing lifecycle tracking.
4. **A real ticket/alert integration** (Jira or ServiceNow) alongside the Slack stub, with
   per-owner routing from the asset inventory, and SLA timers on P1/P2.
5. **Dashboard.** A small static trend dashboard (findings by asset over time, mean time to fix)
   built from the committed `state.json` history — the bonus item, deferred to keep the core solid.
6. **Advisory freshness for A03.** Automate `scripts/refresh_advisories.py` on its own schedule
   (never mid-scan) with provenance, so component-vulnerability data stays current without
   third-party egress during a scan.

## The limits of automation (what still needs a human)

sentinel is good at the repeatable, evidence-backed, high-signal checks. It cannot replace a human
for:

- **Business-logic and authorization *intent*.** The tool knows the access matrix we wrote down; it
  cannot know the matrix we *should* have written. "Should a paralegal see this matter?" is a
  policy question. The `access_matrix.toml` is human-authored intent, and it needs a human to keep
  it true.
- **Chained and multi-step exploits.** Each oracle proves one thing. Stringing weaknesses into a
  real attack path, and judging true business impact, is a pentester's job.
- **Severity in context.** CVSS + asset factors give a defensible starting rank, but a "Low" that
  exposes one privileged document can matter more than a "High" on the marketing site. A human
  tunes the final priority and the `scope.toml` weights.
- **False-negative coverage.** Automation finds what it has a check for. An annual human pentest
  still has a place: to find the classes of issue we didn't think to automate, which then *become*
  new checks.
- **Anything touching real client data.** By design the tool redacts and never exfiltrates; a human
  decides what evidence may even be collected on a privileged system.

## Rolling it out without disrupting attorneys

The firm's web assets serve working attorneys and clients; a security tool must not be the thing
that takes the client portal down. Phased, lowest-risk-first:

1. **Marketing site first.** Public, no privileged data, `allow_active = true`. Prove the pipeline,
   the reports and the alert routing here where a mistake costs nothing.
2. **Portal in read-only / safe mode, off-hours.** Point sentinel at the client portal in `safe`
   mode only (no writes, no test-account creation beyond what's explicitly provisioned), scheduled
   for off-hours against a low rate limit and request budget. Attorneys never notice.
3. **Tune alerts before anyone is paged.** Run in "observe" for a cycle or two: let the baseline
   settle, confirm the gate and the anti-fatigue filter fire only on genuinely new/escalated
   High/Critical findings, and route alerts to the security team, not to application owners, until
   the noise floor is trusted.
4. **Active mode only in a staging copy.** The write checks (negative quantity, mass assignment,
   file upload, weak-password registration) run only against a **staging replica** of the portal
   with scanner-owned test accounts — never production, and never without the signed rules of
   engagement in [`docs/rules-of-engagement.md`](docs/rules-of-engagement.md) naming the window,
   the test accounts and the approver.
5. **Then continuous.** Daily scheduled safe-mode scans on production, active scans on staging tied
   to deploys, SARIF into code scanning, and a monthly review of accepted risks with the
   application owners. The annual human pentest continues, now feeding new checks back into the
   tool.

Throughout: scope is enforced (an asset is refused without current written authorization), evidence
is redacted, and nothing destructive ever runs. The point is continuous assurance for the client
questionnaire, delivered so quietly that the attorneys only ever see it in a report.
