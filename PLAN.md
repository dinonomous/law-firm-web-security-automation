# Build Plan: Continuous Web Security Testing Tool

How we build the tool described in [CLAUDE.md](CLAUDE.md), which holds the full brief. This file fixes the
stack, structure, contracts, checks, and build order. The tool is a custom scanner called **`sentinel`**:
every detection oracle is our own code, with no ZAP/Nuclei/sqlmap doing the core work.

---

## 1. Ground truth (probed on `juice-shop:v20.4.0`, not assumed)

| Fact | Evidence | Design consequence |
|---|---|---|
| Boolean SQLi in product search | `q=xyzzy'))%20OR%201=1--` returns 56 rows, `...AND%201=2--` returns 0, baseline 0. `q='` returns `success`/`[]` | A05 oracle is **boolean-differential**. An error-based oracle would miss it. |
| Unknown paths return the SPA shell | `/no-such`, `/.git/HEAD`, `/.env` all return **200 text/html, 9,984 B** (same as `/`) | Exposed-path checks need a **"not found" baseline**, or `.git`/`.env` show up as critical false positives. |
| The "not found" response differs by prefix | `/` → 200 shell. `/api/*` and `/rest/*` → **500** error page (2,432 / 2,424 B). `/ftp/*` → 403 | The baseline is learned **per path prefix**. The error page echoes the path twice, so the baseline **strips the echoed path** before comparing. |
| The 500 page leaks a stack trace and framework name | `Express ^4.22.1`, `/juice-shop/build/routes/*.js:line:col` frames | A10 finding: **one per asset and prefix**, not one per random path. |
| The echoed path is URL-encoded | `<b>` in the path comes back as `%3Cb%3E` | No reflected XSS through that path. Plain-HTTP XSS is a stated limitation. |
| Malformed JSON body → 500 + stack | `POST /rest/user/login` with `{"email":` | A10 oracle (input handling). |
| IDOR on baskets | one identity reads `/rest/basket/{other}` and gets 200 | A01 differential oracle has a real positive. |
| Issued JWT is RS256 and carries the user row, including the password hash | decoded payload: `data.password`, `role`, `totpSecret` | A04 passive token analysis. |
| Auth works via `Authorization: Bearer` and the `token=` cookie | `whoami` reads the cookie | Sessions set both. |
| DB resets on restart. IDs are per run (basket ids 6, then 7/8) | re-registration each run | **Fingerprints and replay recipes never hold concrete IDs.** |
| `ACAO: *`. `X-Content-Type-Options` and `X-Frame-Options` set. No CSP | `curl -I /` | Header check evaluates each header separately. |
| API surface is minable | about 40 `/api/*` and `/rest/*` routes from `main.js` | Route discovery is deterministic. |
| Marketing-site weaknesses W1–W6 | `targets/marketing-site/PLANTED_WEAKNESSES.md` | The same finding types on both assets demonstrate the scoring model. |

---

## 2. Stack

| Concern | Choice | Why |
|---|---|---|
| Language | **Python ≥ 3.12** | Strong stdlib (`tomllib`, `hashlib`, `subprocess`, `argparse`). |
| Env / packaging | **uv**, `pyproject.toml`, src layout, `uv.lock` committed | Reproducible. The src layout prevents accidental local imports. |
| HTTP | **httpx** (sync) | One client, timeouts, event hooks for the scope guard. Sync keeps checks readable, and throughput is not a requirement. |
| Data / validation | **pydantic v2** | Validates `scope.toml` and the finding schema at the trust boundary. Also exports the JSON Schema. |
| Config | **TOML** via stdlib `tomllib` | No YAML dependency. |
| Severity | **cvss** lib, **CVSS 4.0 only** | Avoids hand-written CVSS math. One version only, so scores stay comparable. |
| HTML report | **Jinja2**, autoescape on | Evidence contains attacker payloads, so escaping is mandatory. |
| Quality | **pytest**, **ruff**, **mypy --strict** (src) | |

Six runtime and dev dependencies cover the plumbing. Anything beyond them needs a written reason in DESIGN.md. Storage is a JSON
state file (§7), with no database.

---

## 3. Layout

```
config/
  scope.toml            assets, authorization, weights, rate limits, modes, owners, log source
  access_matrix.toml    role × endpoint expectations (A01), human-written intent
src/sentinel/
  cli.py                scan | retest  (argparse)
  config.py             load + validate scope.toml (pydantic)
  safety/               the safety gate
    scope.py            allowlist guard (scheme+host+port exact; authorization present and unexpired)
    http.py             the only HTTP client: scope hook, rate limit, method policy, budget, run headers
    evidence.py         redact / truncate / hash. Also the logging filter
  engine/               the scan engine
    identities.py       log in identities from env. Opt-in self-registration per asset
    discovery.py        bundle route mining, same-origin links, per-prefix not-found baseline
    registry.py         @check decorator (all check metadata lives here) + runner + coverage
    verify.py           reproduction → confidence (capped per check)
  checks/a01_access_control.py … a10_exceptions.py   one module per OWASP 2025 category
  findings/             the finding and how it is ranked and tracked
    model.py            the normalized finding schema + the run report model
    score.py            CVSS 4.0 → severity. Asset factors → priority band
    state.py            fingerprint, lifecycle diff, replay recipes, state.json
  output/               renderings and notification
    report.py           JSON (canonical) + Markdown + single-file HTML + exec summary
    sarif.py            SARIF 2.1.0
    alert.py            anti-fatigue filter + webhook (stub by default)
  data/advisories.json  pinned vuln snapshot for A03 (refreshed by script, never fetched mid-scan)
  data/compliance.toml  OWASP category → ASVS 5.0 / SOC 2 / ISO 27001:2022
  templates/            report.html.j2, report.css
scripts/refresh_advisories.py, scripts/lifecycle_demo.sh
tests/unit/             pure tests, no network (httpx.MockTransport)
tests/ground_truth/     live tests against docker-compose. Per-category files, must-find and must-not-find
.github/workflows/ci.yml, scan.yml, dependabot.yml
docs/rules-of-engagement.md, docs/sample-report/
```

Checks are auto-discovered from `checks/`, so adding a category never edits a shared file. **Where
app-specific knowledge lives:** generic checks get routes from discovery or config. Access-control
expectations live in `access_matrix.toml`. Business-logic checks (A06) bind to an asset `profile =
"juice-shop"` and are documented as human-written intent. Nothing else is hardcoded to Juice Shop.

---

## 4. Contracts

**A check** is a plain function registered by `@check(...)`. The decorator holds all of its metadata in one
place: `id`, `owasp`, `cwe`, `wstg`, `cvss_vector`, `mode` (safe/active), `max_confidence`, `profile`
(optional), `title`, `impact` (one plain-English sentence for the exec summary), `remediation`. The function
receives a context (client, identities, baseline, discovered routes) and yields **candidates**: location
(method, **route template**, parameter), sanitized evidence, signals, and a **replay recipe**. A candidate
may override the decorator's CVSS vector when one check covers issues of different severity (A02 rates
each header separately). The decorator's vector stays the documented default.

**Coverage.** The runner records `ran | skipped(reason) | errored(reason)` for every check and asset. A
crashing check becomes `errored`. It never crashes the scan.

**Finding schema** (pydantic, exported to `schemas/finding.schema.json`): `id` (fingerprint), `check_id`,
`title`, `owasp`, `cwe`, `wstg`, `asset`, `location`, `severity`, `cvss{vector,score}`,
`priority{score,band,factors}`, `confidence`, `verification_status`, `evidence[]`, `impact`, `remediation`,
`lifecycle{status, first_seen, last_seen, escalated}`, `retest{outcome, at}`, `compliance[]`.

**Fingerprint** = `sha256(check_id | asset | method | route_template | parameter)`. It never includes concrete
IDs, tokens, payload markers or timestamps.

**Replay recipe** = request template plus oracle name. Identities are referenced **by role** ("B's basket as
seen by A") and resolved at replay time from freshly provisioned identities.

---

## 5. Checks (all 10 categories attempted. The brief requires ≥ 7)

Mode: **S** = safe, **A** = active (two-key, §8). Cap = highest confidence the check may claim.
"verify" = the oracle is confirmed against the container while the check is built, before the claim is made.

| Check | Mode | Cap | Oracle (proof, not a banner) |
|---|---|---|---|
| A01-ACCESS-MATRIX | S | Certain | Role × endpoint table: a route expected to be denied returns 2xx with data that differs from the denied/anonymous baseline (BFLA, forced browsing). |
| A01-IDOR | S | Certain | A fetches B-owned object. The body matches B's own view and differs from A's own view and from anonymous. |
| A01-MASS-ASSIGN | A | Certain | Registration accepts a privileged field and the new scanner-owned account comes back elevated. *verify* |
| A01-CORS | S | Certain | A foreign `Origin` gets `*` or a reflected value. Worse if credentials are allowed. |
| A02-HEADERS | S | Certain | Per header: CSP/frame-ancestors, XCTO, XFO, Referrer-Policy, Permissions-Policy. HSTS only on HTTPS. |
| A02-COOKIES | S | Certain | `Set-Cookie` without HttpOnly/SameSite (Secure on HTTPS). |
| A02-EXPOSED-PATHS | S | Certain | Wordlist path that differs from the prefix baseline **and** matches a content oracle (listing, `# HELP`, PEM, OpenAPI). |
| A02-DIR-LISTING | S | Certain | Listing structure with child links. |
| A02-VERSION-LEAK | S | Firm | `Server` header and error-page framework versions. |
| A02-DEFAULT-CREDS | S | Certain | Vendor-default accounts listed for that asset in `scope.toml` (opt-in) log in. |
| A03-COMPONENTS | S | Firm | Versions from script URLs, bundle constants and banners matched against `data/advisories.json`. No third-party fetch. |
| A04-TOKEN | S | Certain | Passive analysis of the issued token: algorithm, expiry, secret-bearing claims (e.g. password hash). |
| A04-SENSITIVE-DATA | S | Firm | Responses captured during the scan contain non-empty secret-shaped fields. |
| A05-SQLI-BOOL | S | Certain | True-payload rows > baseline **and** false-payload rows = baseline, reproduced. |
| A05-XSS-REFLECT | S | Certain | Unique marker reflected **unescaped** in a `text/html` response. JSON reflections don't count. |
| A05-SSTI | A | Certain | An arithmetic marker in a server-rendered field of the scanner's own profile renders evaluated. *verify* |
| A06-NEGATIVE-QTY | A | Certain | Scanner-owned basket accepts a negative quantity. |
| A06-CAPTCHA-REPLAY | A | Certain | The same captcha answer is accepted twice (missing anti-automation). *verify* |
| A07-RATE-LIMIT | S | Firm | 15 failed logins against a scanner-owned account get no 429, lockout or backoff. At the normal 10 rps limit that already exceeds any sane lockout threshold, so no rate-limit exception is needed. |
| A07-USER-ENUM | S | Certain | Response differential between an existing scanner-owned account and a non-existent address. The login flow is verified identical (negative control). *verify other flows* |
| A07-SESSION | S | Firm | Token without expiry. Token still accepted after logout. *verify* |
| A07-WEAK-PASSWORD | A | Certain | Registration accepts a trivially weak password. |
| A08-SRI | S | Certain | Third-party `<script>`/`<link>` without `integrity`. |
| A08-UPLOAD | A | Certain | Upload endpoint accepts a disallowed type or size from a scanner-owned account (harmless content). *verify* |
| A09-LOG-SIGNAL | S | Firm | After the scan, read the asset's `log_source` (`docker logs`, list args) for this run's correlation id on failed logins, denials and injection probes. No log access → `skipped`. |
| A10-ERROR-HANDLING | S | Certain | Malformed JSON, wrong types, oversized values and unknown API routes produce 5xx with stack frames or framework version. One finding per asset × prefix. |

Not in this build, and stated in the report as limitations: active token-tampering tests (A04 is passive only);
DOM XSS, which needs a headless browser (stretch); command injection (no safe probe target); timing-based
enumeration (too flaky). Missing TLS/HSTS on `localhost` is noted as N/A locally, not scored.

---

## 6. Verification, scoring, lifecycle, regression

**Confidence.** `Certain` = the oracle fired and fired again on an independent reproduction. `Firm` = fired
once, or capped. `Tentative` = heuristic only. Each check's `max_confidence` caps it, so banner- and
version-inferred findings can never claim Certain. Confidence is a **gate, not a score input**: Tentative
findings are reported but never alert or fail CI.

**Severity** = CVSS 4.0 qualitative rating of the check's vector (Low < 4.0 ≤ Medium < 7.0 ≤ High < 9.0 ≤
Critical).

**Priority** = `cvss_score × criticality_factor × sensitivity_factor`, all from `scope.toml`
(criticality high 1.0 / medium 0.85 / low 0.7; sensitivity privileged 1.0 / internal 0.9 / public 0.8). Bands:
**P1 ≥ 8.0, P2 ≥ 6.0, P3 ≥ 3.5, P4 below**. Example: the same 6.9 header finding is **P2 on client-portal
(6.9)** and **P3 on marketing-site (3.9)**. A 9.3 Critical on marketing scores 5.2 and can rank below a
portal Medium. That's intentional, since marketing holds no privileged data, and the CI gate still fires on
it because the gate uses **severity**. The report prints each factor. A unit test asserts portal > marketing
for the same check.

**Lifecycle.** This run's fingerprints are compared with `state.json`: `new | recurring | fixed | reopened`,
plus an `escalated` flag (priority band up, or confidence crossing to ≥ Firm). A finding becomes **fixed only
if its check ran** on that asset with its prerequisites met (target healthy, identities logged in, no error).
Skipped or errored coverage leaves the status untouched. **No prior state = baseline run:** state is
recorded, no alerts are sent, and the gate passes.

**Regression.** `sentinel retest` provisions identities, replays only the open findings' recipes (no
discovery), follows the same coverage rule, and writes `retest.outcome` (`still-vulnerable | fixed |
not-retested`).

---

## 7. Reporting

- `report.json` is canonical. `report.md` is written to `$GITHUB_STEP_SUMMARY` in CI. `report.html`. `report.sarif`.
- **Executive summary** for the managing partner, generated from data (no LLM): posture in one sentence, top 3
  risks in plain English (from each check's `impact`), whether privileged client data is exposed, trend vs the
  last run (new/fixed/reopened), and recommended priorities (P1/P2 with owner). The scoring model is explained
  under it.
- Also: findings table by priority, coverage table (ran/skipped/errored with reasons), attack-surface diff
  (routes new since the last run), limitations.
- **HTML:** single file, **no JavaScript**, CSP `<meta>` (`default-src 'none'`, hashed inline style),
  `<meta name="color-scheme" content="light dark">` + `light-dark()` tokens with a `prefers-color-scheme`
  fallback, semantic `<table>` with `<caption>` and scoped headers inside a `role="region" tabindex="0"`
  wrapper, container-query stacking on narrow widths, `<details>` for evidence.
- **SARIF 2.1.0:** `ruleId` = check id, `partialFingerprints` = our fingerprint, `security-severity` = CVSS
  score, location = `config/scope.toml` (DAST results have no source line).
- **Sample report** comes from `scripts/lifecycle_demo.sh`: baseline run → add one header in the marketing
  `nginx.conf` → run (finding **fixed**) → revert → run (finding **reopened**). This shows the tracking
  requirement working instead of only claiming it.

---

## 8. Safety (built before the first check exists)

- **Authorization is enforced, not just documented.** Each asset in `scope.toml` needs an `authorization`
  block (reference, approver, expiry). The scanner refuses assets without one or past expiry (exit 2).
  `docs/rules-of-engagement.md` is the template a real engagement signs.
- **Scope guard on every request, redirects included.** Scheme, host and port must match exactly
  (`localhost:3000` ≠ `localhost:5432`). The guard is unit-tested against userinfo tricks, alternate IP
  encodings, trailing dots and open redirects.
- **Two-key active mode.** Writes happen only with `--mode active` **and** `allow_active = true` on the asset.
  The default is safe: GET/HEAD/OPTIONS plus login. DELETE is always blocked. Active checks touch only objects
  owned by scanner identities. Self-registration is per-asset opt-in (fine for a lab, never assumed on firm
  systems).
- **Politeness.** Per-asset rate limit and request budget, with no exceptions.
  Every request carries `User-Agent: sentinel/<ver>` and `X-Sentinel-Run: <id>`, which ops can filter on and
  A09 correlates.
- **No third-party egress.** A03 uses the in-repo snapshot. The jQuery CDN URL is parsed, never fetched (the
  guard would block it anyway).
- **Evidence and secrets.** Sanitized at capture (auth headers, cookies, JWTs, emails, password fields, PEM
  keys; bodies truncated; full-body sha256 kept). The same sanitizer filters logs. State holds no response
  bodies. Credentials come only from env or CI secrets. Generated passwords are masked in CI. gitleaks runs
  in CI.

**Threat model of the scanner itself (STRIDE):**

| Threat | Control |
|---|---|
| Out-of-scope request via redirect, discovered link or config typo | Guard on every request; exact scheme/host/port; authorization expiry |
| Tokens or PII leaking into logs, reports, state or alerts | Sanitizer at capture + logging filter; state without bodies; alerts carry ids and titles only |
| Target-controlled evidence executing in our report | Autoescape, no JS, CSP meta |
| Compromised action or dependency in CI | SHA-pinned actions, `uv.lock`, least-privilege job permissions, write access only in the state job |
| Scanner harming the target | Safe default, two-key active mode, scanner-owned objects only, rate limit + budget |

---

## 9. CI/CD and alerting

- **`ci.yml`** (push/PR): ruff, ruff format check, mypy, unit tests, gitleaks. A ground-truth job runs
  `docker compose up -d --wait` and then `pytest tests/ground_truth`.
- **`scan.yml`** (daily `schedule` + `workflow_dispatch` with `mode`/`checks` inputs):
  1. **scan job** (`contents: read`): bring up the targets, fetch `state.json` from the `scan-state` branch,
     run `sentinel scan --mode active` (the lab assets allow it), upload `reports/` with `if: always()`.
  2. **persist job** (`contents: write`, needs scan): commit `state.json` to the orphan `scan-state` branch,
     under a `concurrency` group.
  - Actions pinned to SHAs, with Dependabot keeping the pins current.
  - **State lives on a branch, not in the Actions cache:** cache entries are evicted and scoped per branch,
    and losing state would make every finding "new".
- **Gate / exit codes:** `0` passed. `1` = a **new, reopened or escalated** High/Critical finding at ≥ Firm
  confidence. `2` = config, scope or authorization error. Pre-existing findings never fail the build.
- **SARIF upload** to GitHub code scanning needs GitHub Code Security on a **private** repo. The SARIF file is
  always kept as an artifact, and the upload step runs only when repo variable `CODE_SCANNING=true`.
- **Alerting (stub):** `reports/alerts.json` + stdout. If `ALERT_WEBHOOK_URL` is set, a Slack-compatible POST.
  - One message per run, addressed to the asset `owner`.
  - Sent only for new, reopened or escalated findings at High/Critical or P1/P2, with confidence ≥ Firm.
  - Never sent on a baseline run, and never includes evidence (ids, titles, priority and a link to the run
    only).

---

## 10. Code standards (no bloat)

- Functions over classes. Pydantic and dataclasses only for data. No interface with one implementation, no
  factories or managers, no `utils.py`.
- One source of truth: check metadata on its decorator. Asset facts and weights in `scope.toml`. Compliance
  per category in `data/compliance.toml`.
- All HTTP goes through `safety/http.py` and all stored evidence through `safety/evidence.py`. No check builds its own client
  or writes files.
- Narrow exceptions only. The single broad `except` is the runner's per-check boundary, which records
  `errored`.
- `mypy --strict` on src. Ruff with `S` (bandit), `B`, `UP`, `SIM`, `PTH`, `RUF`. No `eval`, `exec`, `pickle`
  or `shell=True`. `subprocess` with list args only.
- Comments say *why*. Docstrings only where name and types don't say it. No dead code and no TODOs on main.
- Deterministic output (sorted, stable ids, no timestamps in fingerprints), so reports diff cleanly and golden
  tests stay stable.
- Every oracle gets one positive and one negative test. Small, meaningful commits. No AI attribution in commits.

---

## 11. Build waves (agents build, the main session evaluates)

| Wave | Agents | Delivers | Done when |
|---|---|---|---|
| **1** | 1 | Everything in §3 except the checks, the HTML report, `sarif.py`, `alert.py` and retest. First checks: **A02-HEADERS** and **A10-ERROR-HANDLING**. JSON + Markdown report. Unit tests. `ci.yml`. | A scan of both assets shows the header finding on both, with the portal ranked higher. A second run shows it as `recurring`. An out-of-scope target exits 2. Tests and lint are green. |
| **2** | 4 in parallel, each in its own worktree | (a) A01 + A06 + access matrix. (b) A02 rest + A03 + A09 + advisories snapshot. (c) A04 + A07 + A08. (d) A05. Each with unit tests and a ground-truth file. | All checks hit their must-find positives, and the negative controls stay silent. |
| **3** | 2 in parallel | (e) HTML report, SARIF, exec summary, compliance. (f) retest, alerting, `scan.yml`, state branch, gate, Dependabot. | Gate exit codes are tested. Retest resolves identities fresh. |
| **4** | 1 | README, DESIGN.md, rules of engagement, lifecycle demo, committed sample report. | Fresh clone → `docker compose up` → scan works from the README alone. |

After each wave the main session reviews the diff, runs the tests and a live scan, and does a security and
over-engineering review before merging.

## 12. Decisions (locked)

1. All 10 categories attempted (§5). A09 depends on log access.
2. Target environment committed.
3. Alerting is a stub. A real webhook is optional via env.
