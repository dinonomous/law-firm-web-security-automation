# Project Memory: Web Security Testing & Automation for a Law Firm

Source: *Take-Home Assignment: Web Security Testing & Automation for a Law Firm (Revised)*.
This file holds the full brief and the working rules for the project. Read it before doing any work in this repo.

---

## 1. Scenario

- I'm on the IT security team at a mid-sized law firm.
- The firm's web-facing assets are a **client portal** (document sharing, secure messaging), an **internal matter-management web app**, and a **public marketing site**.
- The data is highly sensitive: attorney-client privileged material, M&A documents, and personal data covered by **GDPR and state privacy laws**.
- The problem: a client questionnaire asks how the firm *continuously* tests its web assets. Right now a consultant runs a pentest **once a year**.
- **Goal:** build a **custom automated security testing tool and pipeline** that runs repeatable checks against authorized web assets, verifies findings, and tracks fixes over time.

## 2. Target Environment

- Test only a **local, intentionally vulnerable app** (OWASP Juice Shop or DVWA in Docker).
- A `docker-compose.yml` that runs it next to a **simple mock marketing site** is acceptable.
- **Never test real or third-party systems.**

### Asset Inventory (the firm's inventory)

| Asset | URL | Criticality | Privileged data |
|---|---|---|---|
| `client-portal` | `http://localhost:3000` | **High** | **Yes** |
| `marketing-site` | `http://localhost:8080` | Low | No |

(Port 3000 is Juice Shop's default, so the client portal maps to Juice Shop.)

---

## 3. Part 1: Automated OWASP Checks & Custom Detection Logic (Core)

Build **my own** automated tool with OWASP-aligned checks against the client portal and the other authorized assets.

- Cover **at least 7 of the 10** OWASP Top 10 (**2025**) categories.
- Use the **OWASP Web Security Testing Guide (WSTG)** as the guide.
- The tool **runs the checks and validates the results automatically**. No manual pentest steps.

### OWASP Top 10 (2025) categories and example checks

| ID | Category | Automated check examples |
|---|---|---|
| **A01** | Broken Access Control | Authenticated multi-role checks for IDOR, horizontal and vertical privilege escalation, forced browsing, missing API/function-level authorization, CORS issues |
| **A02** | Security Misconfiguration | Security headers, verbose errors/stack traces, exposed paths or backups, directory listing, default-account indicators, cookie flags |
| **A03** | Software Supply Chain Failures | Find front-end/back-end libraries and versions from reachable responses or bundles, then map versions to known vulnerabilities with **custom logic** |
| **A04** | Cryptographic Failures | Weak or unsafe password/token indicators, sensitive data exposure, JWT configuration weaknesses, transport security issues where they apply |
| **A05** | Injection | **Safe, non-destructive** probes for SQL/NoSQL injection, reflected/stored/DOM XSS indicators, command/template injection indicators |
| **A06** | Insecure Design | Business-logic weaknesses: negative quantities, price/coupon manipulation, workflow bypass, missing anti-automation on sensitive actions |
| **A07** | Authentication Failures | Rate-limit signals, user enumeration, password-reset/session weaknesses, session timeout behavior, MFA signals where they apply |
| **A08** | Software or Data Integrity Failures | Token/data tampering signals, file-upload validation, third-party scripts without integrity protection (SRI) |
| **A09** | Security Logging & Alerting Failures | Whether failed logins, access-control violations, and injection probes produce observable log/alert signals, where the test environment allows it |
| **A10** | Mishandling of Exceptional Conditions | Controlled malformed input, oversized values, unexpected types, to judge safe error handling, information leakage, and resilience |

### Automated Tool Requirements

1. **Multi-role authenticated testing.** Support several test identities and roles (e.g. customer and admin). Automatically test authorization boundaries, IDOR, horizontal/vertical privilege escalation, and access-control violations.
2. **Finding verification.** A verification engine that tries to **reproduce** each detected issue, validates it with **request/response evidence**, and assigns **confidence levels** to cut false positives. **Never report a finding from a single banner or status code.**
3. **Regression testing.** Turn confirmed findings into repeatable checks. Re-run them after fixes and in later scans to confirm remediation and catch regressions.
4. **Risk-based prioritization.** Start from **CVSS**, then factor in **asset criticality** and **data sensitivity**. When the issue and technical severity are comparable, the **client portal ranks above the marketing site**.
5. **Evidence and reporting.** Collect **sanitized** evidence automatically, normalize findings, **deduplicate across runs**, and include confidence, verification status, remediation guidance, and retest outcome.

---

## 4. Part 2: Risk-Aware Reporting

Generate a report (**HTML, Markdown, or JSON plus a summary**) that:

- **Normalizes findings into one schema** with these fields:
  `id`, `owasp_category`, `cwe`, `severity`, `asset`, `evidence`, `confidence`, `impact`, `remediation`, `verification_status`, `lifecycle_status`
- **Prioritizes findings using asset context.** The same vulnerability on `client-portal` ranks above the same one on `marketing-site` when business context warrants it. **The report must explain the scoring model.**
- **Deduplicates across runs** and tracks lifecycle: **new, recurring, fixed, reopened**.
- Includes a short **executive summary for a non-technical managing partner**: top risks, business exposure, recommended priorities.

## 5. Part 3: CI/CD and Scheduling

A pipeline definition (GitHub Actions, GitLab CI, or similar) that:

- runs **on a schedule** and **on demand**
- **starts the local target environment**
- runs the custom automated checks
- **flags only new High/Critical findings**, not every pre-existing issue
- **stores reports as artifacts**

## 6. Part 4: Alerting

- Build a **stub or real** integration (Slack webhook, email, or ticket creation) that notifies the right people.
- **Explain how alert fatigue is avoided**, e.g. notify only on **new, reopened, or materially escalated** findings.

## 7. Part 5: Safety and Legal Guardrails (non-negotiable)

- **Enforce authorized scope** with an allowlist and inventory validation. **Refuse any target outside the configured scope.**
- Use **rate limits**, **safe/non-destructive probes**, **test accounts**, and **safe mode on by default**.
- No destructive actions, no data changes outside test accounts, no data exfiltration.
- **Redact, truncate, or hash** sensitive evidence so client or privileged data never shows up in logs or reports.
- **Keep credentials out of the repository.** Document how test-account secrets and tokens are handled securely (env vars / CI secrets, `.env` in `.gitignore`).
- Document that **written authorization and rules of engagement** are required before any active testing against real firm systems.

---

## 8. Deliverables

1. Source code in a **Git repository** (or zip) with **meaningful commit history**.
2. **README.md**: setup, how to run, architecture, design decisions, assumptions, supported checks.
3. A **sample report** generated by an automated run against the local target.
4. A **CI configuration file**.
5. A short **DESIGN.md** (about one page):
   - what I'd build next with **two more weeks**
   - the **limits of automation** and what still needs human review
   - how I'd **roll out the tool without disrupting attorneys**

## 9. Evaluation Criteria

- **Automated check coverage and quality:** meaningful OWASP coverage with working, repeatable checks.
- **Original work:** custom detection logic. **No off-the-shelf scanner (ZAP, Nuclei, sqlmap, etc.) doing the core work.** Clear reasoning behind each check.
- **Technical quality:** readable, tested code, sensible structure, error handling, reliability.
- **Verification quality:** evidence-based validation, confidence scoring, few false positives.
- **Risk prioritization:** business and asset context drive priority, not CVSS alone.
- **Safety and ethics:** scope controls, non-destructive design, careful evidence handling.
- **Communication:** clear reports for technical and non-technical readers. Honest about limitations.
- **Pragmatism:** sound scope decisions, focus on useful automated coverage.

## 10. Bonus (Optional)

- Diff against previous runs
- **SARIF** output for GitHub code scanning
- Map findings to compliance controls (**SOC 2, ISO 27001**) and **OWASP ASVS**
- A simple dashboard

---

## 11. Working Rules for This Repo

- **Scope first:** every HTTP request goes through the scope/allowlist guard. Out-of-scope means a hard refusal, not a warning.
- **Safe mode is the default.** Anything that changes state runs only against test accounts and only with explicit opt-in.
- **No secrets in git.** Credentials come from env vars or CI secrets.
- **Evidence is sanitized** before it is written anywhere: tokens, passwords, emails, and PII get redacted or hashed, and bodies get truncated.
- **A finding needs reproduction plus evidence** before it's reported as confirmed. A single status code or banner is at most "unverified / low confidence".
- **Stable finding fingerprint** (e.g. hash of check ID + asset + normalized endpoint/parameter) so dedup and lifecycle tracking work across runs.
- **Write the detection logic ourselves.** Libraries are fine for HTTP, parsing, and reporting, but not for the scanning itself.
- Small, meaningful commits. The commit history is graded.

## 12. Deliverable Checklist

- [ ] `docker-compose.yml` (Juice Shop on :3000 + mock marketing site on :8080)
- [ ] Scope config / asset inventory file + allowlist guard
- [ ] Checks covering ≥ 7 OWASP Top 10 (2025) categories
- [ ] Multi-role auth (customer + admin test identities)
- [ ] Verification engine + confidence scoring
- [ ] Regression checks for confirmed findings
- [ ] Risk scoring model (CVSS × asset criticality × data sensitivity), documented
- [ ] Normalized finding schema + cross-run dedup + lifecycle (new/recurring/fixed/reopened)
- [ ] Report (HTML/MD/JSON) + executive summary
- [ ] Sample report committed
- [ ] CI pipeline (schedule + on demand, starts target, flags only new High/Critical, uploads artifacts)
- [ ] Alerting stub with anti-fatigue rules
- [ ] Evidence redaction
- [ ] Tests
- [ ] README.md
- [ ] DESIGN.md
- [ ] Bonus: SARIF, run diff, SOC 2 / ISO 27001 / ASVS mapping, dashboard
