# sentinel

A custom, scope-guarded web security scanner that runs OWASP-aligned checks against the
firm's authorized web assets, **verifies** every finding by reproduction, scores it with CVSS
4.0 plus asset context, and **tracks it across runs** (new / recurring / fixed / reopened). It
is built to run continuously in CI, not as a once-a-year consultant pentest.

Every detection oracle is our own code. No ZAP, Nuclei or sqlmap does the core work; libraries
cover only HTTP, parsing, scoring and reporting.

## Quick start

```bash
uv sync                                   # install (Python >= 3.12, uv)
docker compose up -d --wait               # start the lab targets (:3000 and :8080)
uv run sentinel scan                      # safe mode, both assets, writes to reports/
```

Open `reports/report.html` (or `report.md` / `report.json` / `report.sarif`). A committed
example of a full run is in [`docs/sample-report/`](docs/sample-report/).

---

## The scenario

We are the IT security team at a mid-sized law firm. The firm runs a **client portal** (document
sharing, secure messaging — privileged, attorney-client material), an internal matter-management
app, and a **public marketing site**. A client questionnaire asks how we *continuously* test these
assets; today a consultant pentests once a year. sentinel is the automated, repeatable answer.

The brief forbids testing real or third-party systems, so the lab maps the inventory onto a local
docker-compose:

| Asset in scope | Maps to | URL | Criticality | Privileged data |
|---|---|---|---|---|
| `client-portal` | OWASP Juice Shop | http://localhost:3000 | **High** | **Yes** |
| `marketing-site` | nginx + a mock firm site | http://localhost:8080 | Low | No |

The marketing site ships a few deliberate, low-severity weaknesses
([`targets/marketing-site/PLANTED_WEAKNESSES.md`](targets/marketing-site/PLANTED_WEAKNESSES.md)),
several of which also exist on the portal, so the same finding type appears on both assets and the
risk model can show the portal ranking above the marketing site.

---

## Setup

Requirements: **Python >= 3.12**, **[uv](https://docs.astral.sh/uv/)**, and **Docker** (for the
lab targets and for the A09 log-signal check, which reads container logs).

```bash
uv sync                          # creates .venv from the committed uv.lock
docker compose up -d --wait      # Juice Shop takes ~30-60s to become healthy
docker compose ps                # both services should read (healthy)
```

### Identities and credentials

Credentials never live in the repo. They come from environment variables (or CI secrets); `.env`
is git-ignored. Copy the template and fill in what you need:

```bash
cp .env.example .env
```

- **Customers (`customer_a`, `customer_b`):** on the lab portal, `scope.toml` sets
  `self_register = true`, so sentinel registers two fresh throwaway accounts on every run (the
  Juice Shop DB resets on restart). No env vars needed for the lab. For a real asset without
  self-registration, provide `<PREFIX>_CUSTOMER_A_EMAIL` / `_PASSWORD` (and `_CUSTOMER_B_`), where
  `<PREFIX>` is the asset's `credentials_env` (e.g. `JS`).
- **Admin (optional):** `JS_ADMIN_EMAIL` / `JS_ADMIN_PASSWORD` give a vertical-privilege baseline.
  No check *requires* admin, so the scan runs fully without it; the admin identity is reported
  `unavailable`. The access-matrix check still finds vertical escalation without it (it fires when
  a *customer* reaches an admin-only endpoint); admin only adds a logged-in baseline for the
  negative-control routes. Use a dedicated test account, never a personal one.
- The portal's **vendor-default admin** (`admin@juice-sh.op`) is listed by name in `scope.toml`
  for the A02-DEFAULT-CREDS check. Its password is a public Juice Shop default built into the
  check, not stored in config.

`.env` is **not auto-loaded** (no dotenv dependency). Pass it to uv:

```bash
uv run --env-file .env sentinel scan --mode active
```

---

## How to run

```bash
uv run sentinel scan                        # safe mode, all checks, both assets
uv run sentinel scan --mode active          # also the write checks (lab assets opt in)
uv run sentinel scan --checks A02-HEADERS,A05-SQLI-BOOL   # a subset
uv run sentinel retest                      # replay only the open findings' recipes
```

| Flag | Default | Meaning |
|---|---|---|
| `--mode {safe,active}` | `safe` | `safe` = read-only probes + the asset's login/registration POSTs. `active` also runs the write checks, and only on assets with `allow_active = true`. |
| `--checks <ids>` | all | Comma-separated check ids (`scan` only). An unknown id is refused (exit 2). |
| `--config <path>` | `config/scope.toml` | The scope / asset inventory file. |
| `--state <path>` | `.sentinel/state.json` | Cross-run state for dedup and lifecycle. |
| `--out <dir>` | `reports` | Where `report.{json,md,html,sarif}` and `alerts.json` are written. |

**`retest`** provisions fresh identities and replays only the stored recipes of currently-open
findings — no discovery, no new checks. It has no `--checks` flag and no CI gate, so it never exits
1 (it still exits 2 on a config/scope/authorization error, like `scan`).
Run it with the **same `--mode`** as the scan that found the issues: a finding from an active-mode
write check cannot be replayed in safe mode (the write is refused), so it comes back
`not-retested`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed; the gate passed. |
| `1` | The gate tripped: a **new, reopened or escalated** High/Critical finding at **Firm** confidence or above. Pre-existing findings never fail the build. |
| `2` | Config, scope or authorization error (bad scope file, expired authorization, unknown `--checks` id). Nothing is requested. |

A **baseline run** (no prior state) records state, sends no alerts and always passes the gate.

---

## Terms used

| Term | Meaning here |
|---|---|
| **OWASP Top 10** | The Open Worldwide Application Security Project's list of the ten most critical web-app risk categories. We use the 2025 edition (A01–A10) as the checklist of what to test. |
| **WSTG** | OWASP's Web Security Testing Guide: the procedure each check follows. |
| **CVSS** | Common Vulnerability Scoring System. Turns a bug's technical traits into a 0–10 severity. We use v4.0 only. |
| **CWE** | Common Weakness Enumeration: a numbered catalog of bug *types* (CWE-89 = SQL injection). |
| **CVE** | An ID for one known bug in one specific product version (used by the A03 component check). |
| **ASVS, SOC 2, ISO 27001** | Security and compliance control frameworks that findings are mapped to. |
| **SARIF** | A JSON results format that GitHub code scanning displays natively. |
| **DAST** | Dynamic testing: probing the *running* app over HTTP, as this tool does (vs SAST, reading source). |
| **IDOR, SQLi, XSS** | Reading another user's object by changing its ID; smuggling SQL into an input; injecting script that runs in a victim's browser. |
| **Oracle** | The logic in a check that decides whether a response proves the issue. |
| **Candidate / recipe** | A suspected finding, plus the replayable requests that triggered it. |
| **Confidence** | `certain` (reproduced on an independent replay), `firm` (seen once, or capped), `tentative` (heuristic). |
| **Fingerprint** | A stable hash identifying the same finding across runs. |

## Architecture

One pipeline, run per asset, with a single HTTP client that every request (redirects included)
passes through. `config/scope.toml` drives both the safety gate and the scoring.

```mermaid
flowchart TB
    cfg[("config/scope.toml<br/>assets · authorization · scoring factors")]

    subgraph engine["1 · Scan engine · engine/ + checks/"]
        direction LR
        disc["discovery.py<br/>routes + not-found baseline"] --> ids["identities.py<br/>log in test roles"] --> reg["registry.py + checks/<br/>26 checks, A01–A10"] --> ver["verify.py<br/>replay · confidence"]
    end

    subgraph gate["2 · Safety gate · safety/"]
        direction LR
        http["http.py<br/>only HTTP client · rate limit"] --> scope["scope.py<br/>allowlist or refuse"]
        http --> ev["evidence.py<br/>redact · truncate · hash"]
    end

    target[("Authorized targets<br/>client-portal :3000 · marketing-site :8080")]

    subgraph track["3 · Scoring and tracking · findings/"]
        direction LR
        model["model.py<br/>the finding schema"] --> score["score.py<br/>CVSS × criticality × sensitivity"] --> state["state.py<br/>fingerprint · lifecycle"]
    end

    subgraph out["4 · Outputs · output/"]
        direction LR
        rep["report.py + templates/ · sarif.py<br/>JSON · MD · HTML · SARIF"]
        alert["alert.py<br/>new / reopened / escalated"]
    end

    cfg --> engine
    engine -- requests --> gate
    gate -- in scope only --> target
    engine -- observations --> track
    track --> out
```

What one scan does, per asset (`cli._scan_asset`):

```mermaid
flowchart TD
    start(["sentinel scan"]) --> authz{"Asset in scope.toml with<br/>valid, unexpired authorization?"}
    authz -- no --> refuse["Refuse: exit 2,<br/>no request sent"]
    authz -- yes --> disc["Discover routes and<br/>the not-found baseline"]
    disc --> ids["Log in test identities by role"]
    ids --> run["Run each check"]
    run -- "skipped / errored" --> cov["Coverage row only;<br/>prior findings untouched"]
    run -- "candidate + recipe" --> replay{"Replay the recipe from scratch:<br/>does the oracle fire again?"}
    replay -- yes --> certain["certain<br/>(up to the check's cap)"]
    replay -- no --> firm["firm<br/>(single observation)"]
    certain --> score["Score: CVSS × criticality × sensitivity<br/>→ priority band P1–P4"]
    firm --> score
    score --> diff["Fingerprint + diff against state.json"]
    diff --> retest["Replay prior open findings<br/>this run did not observe"]
    retest --> report["Write JSON · Markdown · HTML · SARIF"]
    report --> gatecheck{"New, reopened or escalated<br/>High/Critical at ≥ firm?"}
    gatecheck -- yes --> fail["One alert + CI fails"]
    gatecheck -- no --> pass["No alert, CI passes"]
```

Source layout (`src/sentinel/`). Each folder is one layer of the diagram above, and imports
only point downward: `output/` reads `findings/`, `findings/` reads `engine/`, and nothing
below `output/` imports it.

```
src/sentinel/
├── cli.py              scan / retest orchestration, exit codes
├── config.py           load + validate scope.toml; refuse unauthorized or expired assets
├── safety/             the safety gate: every request passes through here
│   ├── scope.py        allowlist: exact scheme + host + port; userinfo refused
│   ├── http.py         the only HTTP client: scope hook, rate limit, budget, method policy
│   └── evidence.py     redact / truncate / hash at capture; also filters logs
├── engine/             the scan engine
│   ├── discovery.py    mine /api and /rest routes; per-prefix not-found baseline
│   ├── identities.py   log in test identities by role; opt-in self-registration
│   ├── registry.py     the @check decorator (all check metadata), runner, coverage
│   └── verify.py       replay recipes, oracles, confidence
├── checks/             a01_*.py … a10_*.py: one module per OWASP 2025 category, auto-discovered
├── findings/           what a finding is, and how it is ranked and tracked
│   ├── model.py        the normalized finding schema and the run report
│   ├── score.py        CVSS 4.0 -> severity; asset factors -> priority band
│   └── state.py        fingerprint, lifecycle diff, replay bookkeeping, state.json
├── output/             everything a human or a tool reads
│   ├── report.py       canonical JSON, Markdown, single-file no-JS HTML, exec summary
│   ├── sarif.py        SARIF 2.1.0 for GitHub code scanning
│   └── alert.py        anti-fatigue filter + webhook (stub by default)
├── data/               OSV advisory snapshot, OWASP -> ASVS / SOC 2 / ISO 27001 map
└── templates/          the HTML report template and stylesheet
```

Design anchors:

- **One source of truth for check metadata.** Every check's id, OWASP/CWE/WSTG mapping, default
  CVSS vector, mode, confidence cap, impact and remediation live on its `@check` decorator — not
  scattered across the report, the scorer and the alerter. Adding a category never edits a shared
  file; the runner auto-discovers `checks/`.
- **The per-prefix not-found baseline.** The Juice Shop SPA answers `200` with the same HTML shell
  for every unknown path, while `/api/*` and `/rest/*` answer `500` and `/ftp/*` answers `403`. A
  naive exposed-path check would flag `/.git` and `/.env` as critical. Discovery therefore learns
  what "not found" looks like *per path prefix* (and strips the echoed path the error page repeats)
  so exposed-path findings compare against the right baseline.
- **Fingerprints hold no concrete values.** `sha256(check_id | asset | method | route_template |
  parameter)` — never IDs, tokens, payload markers or timestamps — so dedup and lifecycle survive
  the DB resetting IDs between runs.

### The supported checks

26 checks across **all ten** OWASP Top 10 (2025) categories (the brief requires >= 7). Mode `safe`
runs by default; `active` needs `--mode active` **and** `allow_active` on the asset. The confidence
cap is the highest confidence a check may ever claim — version/banner inferences are capped at
`firm` and can never reach `certain`. `profile` binds a check to an app type; `requires` lists the
identities a check needs (missing ones make it `skipped`, never a false finding).

<!-- Generated from registry.load_checks(); keep in sync if checks change. -->

| Check ID | OWASP 2025 category | Mode | Confidence cap | Profile | Requires |
|---|---|---|---|---|---|
| A01-ACCESS-MATRIX | A01:2025 Broken Access Control | safe | certain | - | - |
| A01-CORS | A01:2025 Broken Access Control | safe | certain | - | - |
| A01-IDOR | A01:2025 Broken Access Control | safe | certain | juice-shop | customer_a, customer_b |
| A01-MASS-ASSIGN | A01:2025 Broken Access Control | active | certain | juice-shop | - |
| A02-COOKIES | A02:2025 Security Misconfiguration | safe | certain | - | - |
| A02-DEFAULT-CREDS | A02:2025 Security Misconfiguration | safe | certain | - | - |
| A02-DIR-LISTING | A02:2025 Security Misconfiguration | safe | certain | - | - |
| A02-EXPOSED-PATHS | A02:2025 Security Misconfiguration | safe | certain | - | - |
| A02-HEADERS | A02:2025 Security Misconfiguration | safe | certain | - | - |
| A02-VERSION-LEAK | A02:2025 Security Misconfiguration | safe | firm | - | - |
| A03-COMPONENTS | A03:2025 Software Supply Chain Failures | safe | firm | - | - |
| A04-SENSITIVE-DATA | A04:2025 Cryptographic Failures | safe | firm | - | customer_a |
| A04-TOKEN | A04:2025 Cryptographic Failures | safe | certain | - | customer_a |
| A05-SQLI-BOOL | A05:2025 Injection | safe | certain | - | - |
| A05-SSTI | A05:2025 Injection | active | certain | juice-shop | customer_a |
| A05-XSS-REFLECT | A05:2025 Injection | safe | certain | - | - |
| A06-CAPTCHA-REPLAY | A06:2025 Insecure Design | active | certain | juice-shop | - |
| A06-NEGATIVE-QTY | A06:2025 Insecure Design | active | certain | juice-shop | customer_a |
| A07-RATE-LIMIT | A07:2025 Authentication Failures | safe | firm | - | customer_a |
| A07-SESSION | A07:2025 Authentication Failures | safe | firm | - | customer_a |
| A07-USER-ENUM | A07:2025 Authentication Failures | safe | certain | - | customer_a |
| A07-WEAK-PASSWORD | A07:2025 Authentication Failures | active | certain | - | customer_a |
| A08-SRI | A08:2025 Software or Data Integrity Failures | safe | certain | - | - |
| A08-UPLOAD | A08:2025 Software or Data Integrity Failures | active | certain | juice-shop | customer_a |
| A09-LOG-SIGNAL | A09:2025 Security Logging & Alerting Failures | safe | firm | - | - |
| A10-ERROR-HANDLING | A10:2025 Mishandling of Exceptional Conditions | safe | certain | - | - |

Each oracle is proof-based, never a banner or status code alone — e.g. A05-SQLI-BOOL requires a
true-payload row count above the baseline *and* a false-payload count equal to it, reproduced;
A01-IDOR requires that A's view of B's object matches B's own view and differs from A's and from
anonymous.

### Verification, confidence, scoring

- **Confidence** (`certain` / `firm` / `tentative`) is a **gate, not a score input**. `certain`
  means the oracle fired *and fired again* on an independent replay with fresh placeholders; `firm`
  means it fired once or the check caps there; `tentative` is heuristic only (reported, but never
  alerts or fails CI). Each check's `max_confidence` caps the claim.
- **Severity** is the CVSS 4.0 qualitative rating of the check's vector.
- **Priority** = `CVSS 4.0 base score x criticality factor x data-sensitivity factor`, all from
  `scope.toml` (criticality high 1.0 / med 0.85 / low 0.7; sensitivity privileged 1.0 / internal
  0.9 / public 0.8). Bands: P1 >= 8.0, P2 >= 6.0, P3 >= 3.5, P4 below. The same missing-CSP finding
  (CVSS 5.3) is P3 (5.3 = 5.3 x 1.0 x 1.0) on the portal but P4 (3.0 = 5.3 x 0.7 x 0.8) on the
  marketing site. The report prints every factor, and
  the CI gate uses **severity**, not priority, so a Critical on the marketing site still fails the
  build even though it ranks low. This is the "business context, not CVSS alone" requirement.

### Lifecycle and regression

Each run's fingerprints are diffed against `state.json`: `new` / `recurring` / `fixed` /
`reopened`, plus an `escalated` flag when the priority band rises or confidence crosses to Firm. A
finding is marked **fixed only when its stored replay recipe runs with fresh identities and the
oracle stays silent** — never merely because a scan didn't observe it (discovery can miss a route).
A skipped or errored check leaves prior findings untouched. `sentinel retest` is the on-demand
regression pass over open findings.

```mermaid
stateDiagram-v2
    [*] --> new: first observed
    new --> recurring: observed again
    recurring --> recurring: observed again
    new --> fixed: not observed and<br/>replay stays silent
    recurring --> fixed: not observed and<br/>replay stays silent
    reopened --> fixed: not observed and<br/>replay stays silent
    fixed --> reopened: observed again
    reopened --> recurring: observed again
    note right of recurring
        Not observed but the replay still fires: stays recurring.
        No replay possible (check skipped or errored): status unchanged.
    end note
```

### Reporting

`report.json` is canonical; the Markdown, HTML and SARIF are renderings of it. All four share one
data-driven **executive summary** for a non-technical managing partner (posture in a sentence, top
3 risks in plain English, whether privileged data is exposed, trend vs the last run, and
recommended P1/P2 priorities with owners). The HTML is a single file with **no JavaScript**, a CSP
`<meta>` with a hashed inline stylesheet, light/dark tokens, and `<details>` for evidence — safe to
open even though evidence can contain attacker-controlled payloads. Compliance mappings (OWASP
ASVS 5.0, SOC 2, ISO 27001:2022) are attached per category.

---

## Safety model

Safety is built in, not bolted on:

- **Authorized scope, enforced.** Every asset needs an `authorization` block (reference, approver,
  expiry) in `scope.toml`; an asset without one, or past expiry, is refused (exit 2). The scope
  guard runs on **every** request including redirects: scheme, host and port must match an asset
  exactly, with no DNS resolution or IP normalization (`localhost:3000` != `localhost:5432`,
  `127.0.0.1` != `localhost`), and URLs with userinfo are refused. The rules of engagement template
  is [`docs/rules-of-engagement.md`](docs/rules-of-engagement.md).
- **Safe by default, two-key active.** The default mode is read-only (plus the asset's designated
  login/registration POST). Write checks run only with `--mode active` **and** `allow_active = true`
  on the asset. `DELETE` is always blocked. Active checks touch only objects owned by scanner
  identities.
- **Politeness.** A per-asset rate limit and request budget, enforced with no exceptions. Every
  request carries `User-Agent: sentinel/<ver>` and `X-Sentinel-Run: <id>` for ops to filter on and
  for A09 to correlate.
- **Evidence redaction.** Auth headers, cookies, JWTs, emails, password/secret fields and PEM keys
  are redacted at capture; bodies are truncated (a sha256 of the full body is kept). The same
  sanitizer filters all logs. `state.json` holds no response bodies.
- **No third-party egress.** A03 matches versions against an in-repo advisory snapshot; the jQuery
  CDN URL is parsed, never fetched (the scope guard would block it anyway). The only outbound call
  is the optional alert webhook, which receives an allowlisted payload (ids, titles, priority,
  link) and never evidence.
- **Test accounts only.** No destructive actions and no data changes outside scanner-owned test
  accounts.

---

## Continuous testing (CI)

- **`.github/workflows/ci.yml`** (push / PR): ruff, ruff format check, mypy (strict), unit tests,
  gitleaks, plus a ground-truth job that brings the lab up with `docker compose up -d --wait` and
  runs the live tests.
- **`.github/workflows/scan.yml`** (daily schedule + on-demand `workflow_dispatch` with `mode` /
  `checks` inputs): starts the targets, fetches `state.json` from an orphan `scan-state` branch,
  runs `sentinel scan`, uploads `reports/` as an artifact, and — in a separate least-privilege job —
  commits the new state back. The gate flags only new/reopened/escalated High/Critical findings.
  SARIF upload to GitHub code scanning is gated behind the `CODE_SCANNING` repo variable (it needs
  GitHub Code Security on a private repo); the SARIF file is always kept as an artifact regardless.

## Alerting

`reports/alerts.json` is always written; a Slack-compatible POST is sent only if
`ALERT_WEBHOOK_URL` (https) is set. **Anti-fatigue:** one message per run, addressed to the asset
`owner`, sent only for **new, reopened or escalated** findings that are High/Critical or P1/P2 at
**Firm** confidence or above — never on a baseline run, never for unchanged findings, and never
with evidence (ids, titles, priority and a run link only).

---

## Sample report

[`docs/sample-report/`](docs/sample-report/) holds a real run produced by
[`scripts/lifecycle_demo.sh`](scripts/lifecycle_demo.sh) against the live lab. The script runs three
active scans and drives the lifecycle honestly with one marketing-site security header:

1. **Run 1** — baseline (header absent): the `A02-HEADERS [x-content-type-options]` finding is `new`.
2. Add `X-Content-Type-Options: nosniff` to the marketing site's nginx.conf, reload that container.
3. **Run 2** — the finding's replay recipe runs, the oracle stays silent: `fixed`.
4. Revert the header, reload.
5. **Run 3** — the check observes it again: `reopened`.

`report.{md,html,json,sarif}` are from run 3 (the reopened header finding + 38 recurring). No
single report can show all three states at once: `new` is only in run 1 and `fixed` only in run 2,
so `run2-report.md` is kept for the `fixed` transition (the console prints only the fixed *count*,
not which finding) and `lifecycle-demo.txt` is the full three-run console transcript — the honest
proof that new, fixed and reopened all happened.

Run it yourself (lab must be up). It restores `nginx.conf` on exit and regenerates
`docs/sample-report/` with fresh run ids, so expect a diff there afterwards:

```bash
bash scripts/lifecycle_demo.sh
```

---

## Limitations

Honest about what this build does and does not do (the report also prints a per-run Limitations
section):

- **Not every weakness exists on this target.** A05-XSS-REFLECT and A05-SSTI **run** on the portal
  but find nothing on this target: no query-parameter marker comes back unescaped in an HTML
  response, and no template expression in the profile username is evaluated. These are "ran,
  nothing present here", not "untested".
- **A04 is passive-only.** The token check analyzes the issued JWT (algorithm, expiry,
  secret-bearing claims); it does not tamper with or forge tokens.
- **A03 reads only URL-parsable component versions.** It parses library name + version out of
  `<script>`/`<link>` URL *text* (CDN `/libs/<name>/<ver>/` paths, npm-style `<name>@<ver>`, or a
  versioned filename), matched against an in-repo advisory snapshot. The URL is never fetched;
  runtime-only or back-end library versions are not probed.
- **A06-CAPTCHA-REPLAY and A09-LOG-SIGNAL are re-judged only by a fresh scan**, never by `retest`:
  the CAPTCHA recipe bakes in a one-time answer, and the log-signal oracle reads outside the HTTP
  exchange. `sentinel retest` reports them `not-retested`.
- **A02-DEFAULT-CREDS stores a public vendor-default password** (Juice Shop's `admin123` et al.) in
  the replay recipe body, which is **not** redacted (it is a published default, not a firm secret).
  It therefore appears in `state.json`, `report.json` and `report.html`. For a real engagement, drop
  `default_accounts` from the asset or treat those reports as sensitive. This is the one place a
  credential value reaches a report by design, and it is called out here deliberately.
- **A09 needs Docker.** It reads the target's container logs via `docker` (list-arg subprocess, no
  shell). With no Docker or no matching container it reports `skipped` and the finding's lifecycle
  is left untouched (nothing is invented).
- **The HTML report is not browser-tested in CI** (no headless browser in the pipeline); it is
  static, JS-free and rendered from the same data as the JSON.
- **Discovery is one hop.** It mines `/api` and `/rest` routes from same-origin bundles and links
  off the root page; routes built at runtime or only reachable after login can be missed.
- **TLS/HSTS findings do not apply** to the plain-HTTP lab and are not scored.
- **Automation does not replace human review** of business-logic intent, authorization design, and
  anything requiring judgement about real client data.
