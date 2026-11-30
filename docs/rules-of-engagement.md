# Rules of Engagement / Written Authorization (template)

This template is the written authorization that **must be signed before any active testing against
real firm systems**. It mirrors what `config/scope.toml`'s `[assets.authorization]` block
references: `reference`, `approver`, and `expires`. The scanner refuses any asset without a current
(unexpired) authorization block, so the value of `reference` below should match the one in
`scope.toml`.

For the local docker-compose lab, the committed `scope.toml` carries a placeholder authorization
(`LOCAL-LAB-001`) covering only `localhost:3000` and `localhost:8080`. Real assets need a real,
signed copy of this document.

---

## 1. Parties

| Role | Name | Title / Organization | Contact |
|---|---|---|---|
| Authorizing owner (signs off) | _______________ | _______________ | _______________ |
| Testing lead (runs sentinel) | _______________ | IT Security | _______________ |
| Technical point of contact (during window) | _______________ | _______________ | _______________ (phone + email) |
| Emergency / "stop testing" contact | _______________ | _______________ | _______________ (24h phone) |

Authorization reference (matches `scope.toml`): **_______________**

## 2. Authorized scope

Only the exact origins listed here are in scope. The scanner matches scheme, host and port
**exactly** — it does not resolve DNS or normalize IPs — so each origin must be listed as it will be
reached.

| Asset name | Authorized origin (scheme://host:port) | Environment (prod / staging) | Criticality | Privileged data |
|---|---|---|---|---|
| _______________ | _______________ | _______________ | _______________ | yes / no |
| _______________ | _______________ | _______________ | _______________ | yes / no |

**Anything not listed above is out of scope and will be refused.** No pivoting to other hosts,
subdomains, APIs or third-party services (including CDNs and identity providers), even if reachable
from an in-scope asset.

## 3. Testing window

- Permitted window(s): _______________ (e.g. weekdays 20:00–04:00 local, off business hours).
- Start date: ____________  Expiry date: ____________ (after this date the scanner refuses the asset).
- Rate limit: ______ requests/sec per asset.  Request budget: ______ requests per asset per run.
- Mode: ☐ safe (read-only) only  ☐ active (write checks) permitted on: _______________ (staging only unless explicitly stated).

## 4. Authorized test accounts

Active-mode checks and authenticated testing use **only** these dedicated test accounts. No real
user, attorney or client accounts are used. Credentials are supplied out-of-band (never in the
repo) via environment variables or CI secrets.

| Role | Account identifier | Provisioned by | Notes |
|---|---|---|---|
| customer_a | _______________ | firm / self-register | test account only |
| customer_b | _______________ | firm / self-register | test account only |
| admin (optional) | _______________ | firm | dedicated test admin, not a personal account |

## 5. Prohibited actions

The following are never permitted, regardless of mode:

- Destructive actions: deleting data, dropping tables, `DELETE` requests (always blocked by the tool).
- Modifying or reading data outside the authorized test accounts.
- Data exfiltration. Evidence is redacted/truncated/hashed at capture; no privileged or client data
  leaves the firm boundary.
- Denial of service, load/stress testing, or exceeding the agreed rate limit and budget.
- Social engineering, phishing, or physical access.
- Testing any origin not listed in section 2.
- Sending findings or evidence to any third-party service (the optional alert webhook receives only
  ids, titles, priority and a link — never evidence).

## 6. Data handling

- All collected evidence is sanitized at capture: auth headers, cookies, JWTs, emails,
  password/secret fields and PEM keys are redacted; bodies are truncated with a SHA-256 of the full
  body retained. The same sanitizer filters logs.
- Reports and state (`state.json`) are stored at: _______________ (firm-controlled location), with
  access limited to: _______________.
- `state.json` holds no response bodies. Reports are retained for ______ days, then deleted.
- Credentials are provided via environment variables / CI secrets only and are never committed.
  Note the one documented exception: the A02-DEFAULT-CREDS check stores a *public vendor-default*
  password in its replay recipe; if the asset has `default_accounts` set, its reports should be
  treated accordingly or the check disabled for that asset.

## 7. Incident / stop-test procedure

If testing causes or appears to cause an outage, data issue, or any unexpected impact:

1. The testing lead stops the scan immediately (`Ctrl-C`; the tool makes no further requests).
2. The testing lead notifies the emergency contact (section 1) within ______ minutes.
3. Both parties document the time, the asset, and the observed impact.

## 8. Sign-off

By signing, the authorizing owner confirms they have authority over the listed assets and authorize
the testing described above, within the scope and window stated.

| | Name | Signature | Date |
|---|---|---|---|
| Authorizing owner | _______________ | _______________ | ______ |
| Testing lead | _______________ | _______________ | ______ |

---

*This authorization must be renewed before its expiry date. The scanner enforces the expiry: once
passed, the asset is refused until a renewed authorization is recorded in `scope.toml`.*
