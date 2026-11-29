# Build Plan — Continuous Web Security Testing Tool

This is the implementation plan for the tool described in [CLAUDE.md](CLAUDE.md). Read that first for
the brief. This document decides the stack, structure, architecture, the exact checks, and the build
order. Nothing here is built yet — this is for review.

The tool is codenamed **`sentinel`** (a custom scanner, not a wrapper around ZAP/Nuclei/sqlmap).

---

## 1. Ground truth (probed from the live target, not assumed)

Everything below was verified against `bkimminich/juice-shop:v20.4.0` running locally. The checks and
oracles are designed around these facts, not around a generic idea of Juice Shop.

| Fact | Evidence | Why it matters for the design |
|---|---|---|
| Boolean SQLi in product search | `q=xyzzy'))%20OR%201=1--` → 56 rows; `...AND 1=2--` → 0 rows; baseline → 0 | A05 oracle is **differential boolean**, not error-based. `q='` returns `success/[]`, so an error-based oracle would miss it. |
| JWT is RS256, carries full user row incl. password MD5 | decoded token payload has `data.password`, `role`, `email`, `totpSecret` | A04 (sensitive data in token), A08 (tampering surface). |
| Auth accepted via `Authorization: Bearer` **and** `token=` cookie | `whoami` returns the user on both | Session/identity handling must set both. |
| IDOR on baskets | `/rest/basket/{1,2,3}` all return 200 with one identity | A01 differential oracle has a real positive to find. |
| Malformed JSON → HTML stack trace, leaks `/juice-shop/node_modules/...` paths | `POST /rest/user/login` body `{"email":` → 500 + stack | A10 oracle + A02 verbose-error signal. |
| DB resets on container restart; user/basket IDs are run-specific (saw id 26, bid 6) | re-registration each run | **Fingerprints must exclude concrete IDs.** Accounts must be **provisioned each run**. |
| Juice Shop sets some headers (`X-Content-Type-Options`, `X-Frame-Options: SAMEORIGIN`) but **`Access-Control-Allow-Origin: *`** and no CSP/HSTS | `curl -I /` | A02 header check needs per-header logic, not "all or nothing". |
| API surface is enumerable from `main.js` | ~40 `/api/*` and `/rest/*` routes extracted from the bundle | Route discovery is deterministic (bundle mining), no LLM. |
| Marketing site weaknesses | documented in `targets/marketing-site/PLANTED_WEAKNESSES.md` | Same finding types on both assets → demonstrates the asset-aware scoring model. |

---

## 2. Stack

Lazy defaults, current versions, no framework where the stdlib does it.

| Concern | Choice | Why |
|---|---|---|
| Language | **Python 3.11+** (dev on 3.14) | stdlib covers most of this; fast to read. |
| Packaging / env | **uv** + `pyproject.toml`, **src layout** | 2026 default; src layout stops accidental local imports. |
| HTTP | **httpx** (sync client) | one connection pool, timeouts, no per-call boilerplate. Sync keeps checks trivial to read; concurrency is not a requirement at this scale. |
| Models / config | **pydantic v2** | validates the scope config and the finding schema at the boundary — this is the trust boundary, so no shortcuts here. |
| Risk score | **cvss** (Red Hat lib, CVSS 4.0 + 3.1) | don't hand-roll CVSS maths. We supply the vector per check; the lib computes the base score. |
| Report templating | **Jinja2**, autoescape ON | evidence contains attacker payloads reflected from the target — autoescape + no-JS + strict CSP `<meta>` keeps the report itself from executing them. |
| Tests | **pytest** | ground-truth tests run against the live container. |
| Lint / types | **ruff** + **mypy** | one config in pyproject. |

No database. State is a **JSON file** (`state.json`), committed to a dedicated branch by CI (see §7).
A DB would be over-engineering for a single-writer, append-mostly scan history.

Dependencies are for plumbing (HTTP, parsing, templating, CVSS maths). **Every detection oracle is
our own code** — that is the graded "original work".

---

## 3. Folder structure

```
assignment/
├─ pyproject.toml            # uv, ruff, mypy, pytest config
├─ docker-compose.yml        # targets (done)
├─ .github/workflows/scan.yml
├─ config/
│  ├─ scope.yml              # asset inventory + allowlist (the authorization boundary)
│  └─ advisories.json        # pinned A03 vuln data (offline snapshot, refreshed by a script)
├─ src/sentinel/
│  ├─ __main__.py            # CLI: scan | retest | report (argparse, no framework)
│  ├─ config.py              # load+validate scope.yml (pydantic)
│  ├─ scope.py               # allowlist guard — the ONE gate every request passes through
│  ├─ http.py                # httpx wrapper: scope-checked, rate-limited, evidence-sanitising
│  ├─ identities.py          # provision + log in test identities each run
│  ├─ evidence.py            # redact/truncate/hash before anything is stored
│  ├─ models.py              # Finding, Evidence, Coverage, ScanResult (pydantic)
│  ├─ fingerprint.py         # stable finding id (no run-specific values)
│  ├─ discovery.py           # route mining from JS bundles + crawl + robots
│  ├─ checks/
│  │  ├─ base.py             # Check protocol: discover→probe→verify→Finding; declares coverage
│  │  ├─ a01_access_control.py
│  │  ├─ a02_misconfig.py
│  │  ├─ a03_supply_chain.py
│  │  ├─ a04_crypto.py
│  │  ├─ a05_injection.py
│  │  ├─ a06_insecure_design.py
│  │  ├─ a07_auth.py
│  │  ├─ a08_integrity.py
│  │  └─ a10_exceptions.py   # A09 logging: best-effort via docker logs, documented limitation
│  ├─ verify.py              # reproduce N times → confidence (Tentative/Firm/Certain)
│  ├─ score.py              # CVSS base × asset context → priority
│  ├─ lifecycle.py           # dedup + new/recurring/fixed/reopened against state.json
│  ├─ alert.py               # stub webhook, anti-fatigue gate
│  └─ report/
│     ├─ renderer.py
│     ├─ sarif.py            # bonus
│     └─ templates/report.html.j2
├─ tests/
│  ├─ test_scope.py          # out-of-scope refusal (unit, no network)
│  ├─ test_fingerprint.py    # stable across run-specific IDs
│  ├─ test_lifecycle.py      # new/recurring/fixed/reopened transitions
│  ├─ test_evidence.py       # redaction actually redacts
│  └─ ground_truth/          # live checks vs the container (marked, skipped if down)
└─ reports/                  # git-ignored run output; one sample committed under docs/
```

Partitioning rule: **one concern per module**, checks never talk to each other, everything
side-effectful (HTTP, file writes) is funnelled through `http.py` / `evidence.py` so the safety and
sanitisation rules live in exactly one place each. No check gets its own HTTP client.

---

## 4. Architecture / data flow

```
scope.yml ─► config ─► scope guard ──────────────┐ (refuses out-of-scope, hard stop)
                                                  ▼
 identities (provision A,B,admin each run) ─► http client (rate-limited, sanitising)
                                                  │
 discovery (bundle mining → route list) ─────────┤
                                                  ▼
          checks[A01..A10]  ──►  raw signals  ──► verify (reproduce ×N → confidence)
                                                  ▼
                                    score (CVSS × asset) ─► lifecycle (dedup vs state.json)
                                                  ▼
                         report (HTML/MD/JSON + SARIF)  +  alert (new/escalated only)
                                                  ▼
                              state.json  ──► committed to `scan-state` branch by CI
```

Each **Check** returns, besides findings, a **coverage record**: `ran | skipped | errored` + reason.
This is the fix for the "false fixed" trap — see §6.

---

## 5. OWASP coverage (9 of 10; target is ≥7)

Each check: a **custom oracle** (not a banner), a WSTG reference, a CWE, and a CVSS vector. A03 is
counted for coverage; A09 is partial (environment-dependent) and declared as a limitation.

| ID | Check | Oracle (how we *prove* it, not guess) |
|---|---|---|
| A01 | IDOR on `/rest/basket/{id}`, BFLA on `/api/Users` as customer, `ACAO:*` CORS | **Differential**: resource fetched as owner vs. other identity vs. unauth; finding only if other-identity response ≈ owner's and ≠ unauth. |
| A02 | Security headers, verbose errors, `/ftp` listing, cookie flags, exposed `/metrics` `/snippets` | Per-header presence/value; error body matched against stack-trace signatures; directory-listing structure parsed. |
| A03 | Library+version from bundle/headers → match `config/advisories.json` | Version parsed (strip `-SNAPSHOT`), compared to **pinned offline** advisory ranges. No live OSV call, no fetching the CDN script. |
| A04 | JWT alg/claims, password hash in responses, cleartext transport | Decode token, flag `data.password`/secrets in payload; flag `alg:none` acceptance (own forged token only). |
| A05 | **Boolean SQLi** on `search?q=`, reflected XSS marker | SQLi: true-payload rows > baseline AND false-payload == baseline, repeated. XSS: unique marker returned unescaped in an HTML context. |
| A06 | Negative quantity in basket, repeated coupon, workflow skip | Business-logic: perform the action **as a scanner-owned identity**, assert the server accepted the invalid state. |
| A07 | User enumeration, login rate-limit, session-after-logout | Enumeration: compare responses/timing for known vs unknown user; rate-limit: bounded burst (documented exception to global limit), expect 429/lockout. |
| A08 | JWT tampering accepted, missing SRI on third-party scripts | Forge **own** identity token, test against read-only `whoami`; parse `<script src>` for missing `integrity`. |
| A10 | Malformed/oversized/wrong-type input | Send controlled bad input; flag 500 + stack trace / info leak vs. clean 4xx. |
| A09 | Do probes leave log/alert traces? | Best-effort read of `docker logs`; **documented limitation** where not accessible. Counts as partial. |

Ground-truth tests in `tests/ground_truth/` assert each oracle fires on the real container, so a
refactor that silently breaks a check fails CI.

---

## 6. The four requirements that are easy to get wrong (designed-in fixes)

**Verification & confidence** (req 2). A finding is reproduced **N times** before it's reported.
Confidence maps to reproduction + signal count, using Burp's vocabulary:
`Tentative` (one signal, not reliably reproduced) · `Firm` (reproduced, single oracle) · `Certain`
(reproduced, multiple independent signals). **Confidence is a separate gate, not a score multiplier** —
a Tentative finding never alerts, which keeps the scoring model explainable.

**Risk score** (req 4). `priority = cvss_base (from the `cvss` lib) × asset_weight × data_sensitivity`.
`client-portal` = High/privileged → weight 1.5; `marketing-site` = Low/none → weight 0.7. So the *same*
CVE on the portal outranks it on the marketing site. The report prints the formula and the inputs per
finding — the model is auditable, not a black box.

**Dedup & lifecycle** (reqs 3, 5). Fingerprint = `sha256(check_id | asset | route_template |
parameter)`, where route_template is `/rest/basket/{id}` — **never** the concrete id, token, or random
marker (those change every run; including them would flip everything fixed→new each scan). Lifecycle
diffs this run's fingerprints against `state.json`: `new | recurring | fixed | reopened`.

**The "false fixed" trap.** A finding flips to `fixed` **only if its check actually ran** — target
healthy, identities logged in, check completed without error. If login fails, A01 returns nothing;
without this guard every IDOR finding would wrongly read as fixed. Checks that `skipped`/`errored`
leave their findings' status untouched. First-ever run = **baseline**: record state, send **no alerts**.

**Regression** (req 3) is distinct from verification. Each confirmed finding stores a **replay recipe**
(request template + oracle). `sentinel retest` replays only the open findings — no re-discovery — and
writes `retest_outcome`. That's the brief's "retest outcome" report field.

---

## 7. Safety model (req 5 — non-negotiable, built in from commit 1)

- **Scope guard is the only way out.** Every request goes through `scope.py`; a host not in `scope.yml`
  raises and aborts. Unit-tested first.
- **Safe mode (default):** only `GET/HEAD/OPTIONS`, plus login/registration **for the scanner's own
  test accounts**.
- **Active mode (opt-in flag):** writes allowed **only to objects owned by scanner-provisioned
  identities** (customers A and B are both ours, so IDOR write-tests stay "test accounts only").
- **JWT tampering:** forge only the scanner's **own** identity; test the forged token against a
  **read-only** endpoint. Never escalate to a real admin.
- **Rate limits:** global per-asset throttle in `http.py`. The A07 rate-limit check gets a **bounded,
  documented burst exception** against a scanner-owned account (otherwise the throttle hides the very
  thing it tests).
- **No third-party egress:** A03 reads versions from local responses and matches an **in-repo advisory
  snapshot**; it does not call OSV.dev or fetch the CDN script (that would leak the firm's library
  inventory and break the allowlist). A separate `scripts/refresh_advisories.py` updates the snapshot
  deliberately, offline from scans.
- **Evidence** passes through `evidence.py` before storage: redact tokens/passwords/emails/PII,
  truncate bodies, hash where identity-but-not-value matters.
- **Secrets:** `.env` git-ignored (done); admin password from a CI secret; `.env.example` ships
  placeholders only. README documents RoE + written-authorization requirement for real systems.

---

## 8. CI/CD (req 3-part-3) & Alerting (req 4-part)

**`.github/workflows/scan.yml`** — `schedule:` (cron) + `workflow_dispatch:`. Steps: checkout →
`docker compose up -d` + wait healthy → `sentinel scan` → upload `reports/` as artifacts → **restore
`state.json` from the `scan-state` branch, diff, commit it back**. Hardening per 2026 practice: actions
**pinned to commit SHA**, per-job least-privilege `permissions:` (the state commit job gets
`contents: write`, nothing else gets it).

> **State lives on a git branch, not the Actions cache.** Cache entries evict after 7 days, are
> branch-scoped, and can't be overwritten — if state vanished, every finding would read "new" and page
> everyone. A committed `scan-state` branch is durable, diffable (covers "track fixes over time" + the
> run-diff bonus), and shared across branches.

**Build fails only on *new* High/Critical** findings (not pre-existing, not the whole backlog).

**Alerting** (`alert.py`): a stub Slack-style webhook (URL from env; logs the payload if unset).
Anti-fatigue gate — notify **only** on `new`, `reopened`, or **materially escalated** (severity went
up) High/Critical findings, and **never on a baseline run**. Tentative-confidence findings never alert.

---

## 9. Build order (phased; each phase ends green and reviewable)

1. **Skeleton + safety.** pyproject, scope.yml, `scope.py` + guard, `http.py`, `models.py`,
   `evidence.py`. Tests: scope refusal, redaction. *No checks yet* — the guardrails exist before any
   probe does.
2. **Identities + discovery.** Provision A/B/admin each run; bundle mining. Ground-truth test: routes
   found, logins succeed.
3. **Checks A01, A02, A05.** The three with confirmed live positives. Verify engine + confidence.
   Ground-truth tests per oracle.
4. **Checks A03, A04, A07, A08, A10** (+ A09 best-effort). Advisory snapshot.
5. **Score + lifecycle + state.** CVSS integration, fingerprint, dedup, new/fixed/reopened, `retest`.
6. **Report (HTML/MD/JSON) + exec summary + SARIF.** Commit a sample report.
7. **CI workflow + alert stub.** 
8. **README.md + DESIGN.md.** Docs last, when there's something true to document.

`/security-review` and `/ponytail-review` run at the **end of each phase** (phases 1, 3, 5, 7) — once
code exists for them to read; there is no diff to review before phase 1. `skill-security-auditor` is
for auditing third-party skills, so it's **not used** on this codebase — noted so it's a deliberate
omission, not a miss.

## 10. Bonus (if time; brief lists these as optional)

Run-diff (free, falls out of §6), **SARIF** (phase 6), compliance mapping (SOC 2 / ISO 27001 / ASVS
5.0 tags on each check), a static HTML dashboard over the JSON. ASVS 5.0 released 2025-05-30; chapter
IDs changed from 4.0, so tags will cite 5.0 IDs.

---

## Decisions (locked)

1. **Scope of effort** — **Full 9 categories** (A01–A08 + A10, A09 best-effort). Plan as written.
2. **Target environment** — **committed now** (this commit), ahead of the scanner.
3. **Alerting** — **stub webhook** (logs payload, zero config); real Slack wiring left as an env-var
   option documented in the README.
