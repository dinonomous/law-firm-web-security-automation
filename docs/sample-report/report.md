# sentinel scan report

Run `20261130T030153Z-9300ba`, started 2026-11-30T03:01:53+00:00, mode `active`, sentinel 0.1.0.

## Executive summary

**Posture.** Action needed: 39 open findings across 2 of 2 assets, 4 P1, 16 P2. Most urgent: Vendor-default account is active on client-portal.

**Top risks.**

1. [A02-DEFAULT-CREDS] A shipped default account still accepts a well-known default password, giving anyone who knows the vendor defaults a working, often privileged, login. (client-portal, P1)
2. [A01-MASS-ASSIGN] The registration endpoint trusts a client-supplied role field, so anyone can create an administrator account without authentication and fully compromise the application. (client-portal, P1)
3. [A04-SENSITIVE-DATA] API responses return stored secrets such as other users' password hashes and deluxe tokens, which an attacker can harvest directly for offline cracking or account takeover. (client-portal, P1)

**Is privileged client data exposed?** Yes. 10 confirmed findings on client-portal let an attacker read data they should not: API response exposes secret-shaped data; Boolean-based SQL injection in a query parameter; Mass assignment grants privileged role at registration; Missing function-level authorization (BFLA); Vendor-default account is active; Weak JSON Web Token configuration. _Exposure rule: an open finding at Firm confidence or above, on an asset holding privileged data, whose CVSS vector rates confidentiality impact High (VC:H or SC:H)._

**Trend.** Since the last run: 0 new, 1 reopened, 0 fixed, 38 unchanged, 0 escalated.

**Recommended priorities.**

- P1 on client-portal (owner: Client Portal product owner (IT Applications)): Vendor-default account is active; Mass assignment grants privileged role at registration; API response exposes secret-shaped data; Boolean-based SQL injection in a query parameter
- P2 on client-portal (owner: Client Portal product owner (IT Applications)): Missing function-level authorization (BFLA); API response exposes secret-shaped data; Weak JSON Web Token configuration; Basket accepts negative quantity; Directory listing enabled; Sensitive path exposed; No lockout or rate limit on failed logins; User enumeration via registration; Registration accepts a weak password; Security events leave no log signal; Unhandled error leaks stack trace or framework version; Server or framework version disclosed

## Summary

- **39 findings** on 2 of 2 assets. Severity: Critical 2, High 9, Low 10, Medium 18.
- Priority bands: P1 4, P2 16, P3 7, P4 12.
- Lifecycle: recurring 38, reopened 1; fixed this run: 0; open but not re-tested: 0.
- Highest priority: Vendor-default account is active: admin@juice-sh.op on `client-portal` (P1, 10.0).
- CI gate: passed (no new, reopened or escalated High/Critical finding at Firm or above).

## How findings are scored

Technical **severity** is the CVSS 4.0 rating of the check's vector (Low < 4.0 <= Medium < 7.0 <= High < 9.0 <= Critical). Business **priority** adds asset context:

`priority = CVSS 4.0 base score x criticality factor x data-sensitivity factor`

| Asset | Criticality | Factor | Data sensitivity | Factor |
|---|---|---|---|---|
| `client-portal` | high | 1.0 | privileged | 1.0 |
| `marketing-site` | low | 0.7 | public | 0.8 |

Bands: P1 >= 8.0, P2 >= 6.0, P3 >= 3.5, P4 >= 0.0. The same issue therefore ranks higher on the client portal (privileged client data) than on the public marketing site. **Confidence** is a gate, not a score input: *certain* = the oracle fired and fired again on an independent replay, *firm* = fired once or capped by the check, *tentative* = heuristic only (reported, never alerts or fails CI).

## Findings by priority

| Priority | Severity (CVSS) | Asset | Finding | Location | Confidence | Verification | Lifecycle |
|---|---|---|---|---|---|---|---|
| P1 (10.0) | Critical (10.0) | `client-portal` | Vendor-default account is active: admin@juice-sh.op | POST /rest/user/login [admin@juice-sh.op] | certain | reproduced | recurring |
| P1 (9.3) | Critical (9.3) | `client-portal` | Mass assignment grants privileged role at registration: role | POST /api/Users [role] | certain | reproduced | recurring |
| P1 (8.7) | High (8.7) | `client-portal` | API response exposes secret-shaped data | GET /rest/memories | firm | reproduced | recurring |
| P1 (8.7) | High (8.7) | `client-portal` | Boolean-based SQL injection in a query parameter: q | GET /rest/products/search [q] | certain | reproduced | recurring |
| P2 (7.1) | High (7.1) | `client-portal` | Missing function-level authorization (BFLA) | GET /api/Users | certain | reproduced | recurring |
| P2 (7.1) | High (7.1) | `client-portal` | Missing function-level authorization (BFLA) | GET /rest/user/authentication-details | certain | reproduced | recurring |
| P2 (7.1) | High (7.1) | `client-portal` | API response exposes secret-shaped data | GET /api/Users | firm | reproduced | recurring |
| P2 (7.1) | High (7.1) | `client-portal` | API response exposes secret-shaped data | GET /rest/saveLoginIp | firm | reproduced | recurring |
| P2 (7.1) | High (7.1) | `client-portal` | API response exposes secret-shaped data | GET /rest/user/authentication-details | firm | reproduced | recurring |
| P2 (7.1) | High (7.1) | `client-portal` | Weak JSON Web Token configuration: claims | POST /rest/user/login [claims] | certain | reproduced | recurring |
| P2 (7.1) | High (7.1) | `client-portal` | Basket accepts negative quantity: quantity | POST /api/BasketItems [quantity] | certain | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | Directory listing enabled | GET /ftp/ | certain | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | Sensitive path exposed | GET /metrics | certain | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | No lockout or rate limit on failed logins | POST /rest/user/login | firm | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | User enumeration via registration: email | POST /api/Users [email] | certain | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | Registration accepts a weak password: password | POST /api/Users [password] | certain | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | Security events leave no log signal | \* (log-signal) | firm | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | Unhandled error leaks stack trace or framework version | \* /api/\* | certain | reproduced | recurring |
| P2 (6.9) | Medium (6.9) | `client-portal` | Unhandled error leaks stack trace or framework version | \* /rest/\* | certain | reproduced | recurring |
| P2 (6.3) | Medium (6.3) | `client-portal` | Server or framework version disclosed | GET / | firm | reproduced | recurring |
| P3 (5.3) | Medium (5.3) | `client-portal` | Insecure direct object reference (IDOR) | GET /rest/basket/{id} | certain | reproduced | recurring |
| P3 (5.3) | Medium (5.3) | `client-portal` | Missing or weak security header: content-security-policy | GET / [content-security-policy] | certain | reproduced | recurring |
| P3 (5.3) | Medium (5.3) | `client-portal` | Session token never expires | POST /rest/user/login | firm | reproduced | recurring |
| P3 (5.3) | Medium (5.3) | `client-portal` | File upload does not validate file type: type | POST /file-upload [type] | certain | reproduced | recurring |
| P3 (3.9) | Medium (6.9) | `marketing-site` | Directory listing enabled | GET /assets/docs/ | certain | reproduced | recurring |
| P3 (3.9) | Medium (6.9) | `marketing-site` | Sensitive path exposed | GET /index.html.bak | certain | reproduced | recurring |
| P3 (3.5) | Medium (6.3) | `marketing-site` | Server or framework version disclosed | GET / | firm | reproduced | recurring |
| P4 (3.0) | Medium (5.3) | `marketing-site` | Missing or weak security header: content-security-policy | GET / [content-security-policy] | certain | reproduced | recurring |
| P4 (3.0) | Medium (5.3) | `marketing-site` | Missing or weak security header: x-frame-options | GET / [x-frame-options] | certain | reproduced | recurring |
| P4 (2.3) | Low (2.3) | `client-portal` | Permissive CORS policy | GET / | certain | reproduced | recurring |
| P4 (2.3) | Low (2.3) | `client-portal` | Missing or weak security header: permissions-policy | GET / [permissions-policy] | certain | reproduced | recurring |
| P4 (2.3) | Low (2.3) | `client-portal` | Missing or weak security header: referrer-policy | GET / [referrer-policy] | certain | reproduced | recurring |
| P4 (2.3) | Low (2.3) | `client-portal` | CAPTCHA answer can be replayed: captcha | POST /api/Feedbacks [captcha] | certain | reproduced | recurring |
| P4 (1.3) | Low (2.3) | `marketing-site` | Missing or weak security header: permissions-policy | GET / [permissions-policy] | certain | reproduced | recurring |
| P4 (1.3) | Low (2.3) | `marketing-site` | Missing or weak security header: referrer-policy | GET / [referrer-policy] | certain | reproduced | recurring |
| P4 (1.3) | Low (2.3) | `marketing-site` | Missing or weak security header: x-content-type-options | GET / [x-content-type-options] | certain | reproduced | reopened |
| P4 (1.3) | Low (2.3) | `marketing-site` | Third-party resource without Subresource Integrity | GET / | certain | reproduced | recurring |
| P4 (1.2) | Low (2.1) | `marketing-site` | Cookie set without protective flags: hp\_visitor | GET / [hp\_visitor] | certain | reproduced | recurring |
| P4 (1.2) | Low (2.1) | `marketing-site` | Front-end library with known vulnerabilities: jquery@1.12.4 | GET / [jquery@1.12.4] | firm | reproduced | recurring |

### What to do

**A01-ACCESS-MATRIX** (A01:2025 Broken Access Control, CWE-862, WSTG-ATHZ-02)

- Impact: A low-privilege account reaches administrative data it should never see, such as the full user directory and stored password hashes, enabling account takeover.
- Remediation: Enforce the role check on the server for every administrative route, denying by default, and cover it with authorization tests rather than relying on the UI to hide it.
- Controls: ASVS 5.0 V8 Authorization, ASVS 5.0 V3.5 Browser Origin Separation, SOC 2 CC6.1, SOC 2 CC6.3, ISO 27001:2022 A.5.15 Access control, ISO 27001:2022 A.8.3 Information access restriction
- Observed: `client-portal` GET /api/Users: customer\_a receives HTTP 200 (133079 bytes); the anonymous/denied baseline is HTTP 401 (972 bytes); `client-portal` GET /rest/user/authentication-details: customer\_a receives HTTP 200 (169598 bytes); the anonymous/denied baseline is HTTP 401 (972 bytes)

**A01-CORS** (A01:2025 Broken Access Control, CWE-942, WSTG-CLNT-07)

- Impact: The site lets any web origin read its responses, so a page the victim visits can read data from this site in the victim's browser; with credentials allowed it reads their authenticated data.
- Remediation: Return Access-Control-Allow-Origin only for an explicit allowlist of trusted origins, never \`\*\` on authenticated endpoints, and send Access-Control-Allow-Credentials: true only alongside a single, specific origin.
- Controls: ASVS 5.0 V8 Authorization, ASVS 5.0 V3.5 Browser Origin Separation, SOC 2 CC6.1, SOC 2 CC6.3, ISO 27001:2022 A.5.15 Access control, ISO 27001:2022 A.8.3 Information access restriction
- Observed: `client-portal` GET /: Access-Control-Allow-Origin: \* (any origin)

**A01-IDOR** (A01:2025 Broken Access Control, CWE-639, WSTG-ATHZ-04)

- Impact: One authenticated customer can read another customer's object by its id, so any user can enumerate and read other users' data.
- Remediation: Scope every object lookup to the authenticated owner and return 403/404 for objects the caller does not own, instead of trusting the id in the request.
- Controls: ASVS 5.0 V8 Authorization, ASVS 5.0 V3.5 Browser Origin Separation, SOC 2 CC6.1, SOC 2 CC6.3, ISO 27001:2022 A.5.15 Access control, ISO 27001:2022 A.8.3 Information access restriction
- Observed: `client-portal` GET /rest/basket/{id}: customer\_a reads customer\_b's object (HTTP 200, 157 bytes); body matches B's own view, differs from A's own object, and anonymous is HTTP 401

**A01-MASS-ASSIGN** (A01:2025 Broken Access Control, CWE-915, WSTG-ATHZ-03)

- Impact: The registration endpoint trusts a client-supplied role field, so anyone can create an administrator account without authentication and fully compromise the application.
- Remediation: Bind only the intended fields on registration and set the role server-side; reject or ignore privileged attributes in the request body.
- Controls: ASVS 5.0 V8 Authorization, ASVS 5.0 V3.5 Browser Origin Separation, SOC 2 CC6.1, SOC 2 CC6.3, ISO 27001:2022 A.5.15 Access control, ISO 27001:2022 A.8.3 Information access restriction
- Observed: `client-portal` POST /api/Users [role]: registration accepted field role='admin'; the new account has role 'admin'

**A02-COOKIES** (A02:2025 Security Misconfiguration, CWE-1004, WSTG-SESS-02)

- Impact: A cookie set without HttpOnly and SameSite can be read by injected script and sent on cross-site requests, so any scripting or CSRF flaw turns straight into session theft.
- Remediation: Set HttpOnly and SameSite (Lax or Strict) on every cookie, and Secure once the site is served over HTTPS, so session cookies cannot be read by script or replayed cross-site.
- Controls: ASVS 5.0 V13 Configuration, ASVS 5.0 V3.4 Browser Security Mechanism Headers, ASVS 5.0 V3.3 Cookie Setup, SOC 2 CC7.1, SOC 2 CC8.1, ISO 27001:2022 A.8.9 Configuration management
- Observed: `marketing-site` GET / [hp\_visitor]: Set-Cookie hp\_visitor is missing httponly, samesite

**A02-DEFAULT-CREDS** (A02:2025 Security Misconfiguration, CWE-1392, WSTG-ATHN-02)

- Impact: A shipped default account still accepts a well-known default password, giving anyone who knows the vendor defaults a working, often privileged, login.
- Remediation: Disable or rename vendor-default accounts and force a strong password reset before the system is reachable, so no published default credential works.
- Controls: ASVS 5.0 V13 Configuration, ASVS 5.0 V3.4 Browser Security Mechanism Headers, ASVS 5.0 V3.3 Cookie Setup, SOC 2 CC7.1, SOC 2 CC8.1, ISO 27001:2022 A.8.9 Configuration management
- Observed: `client-portal` POST /rest/user/login [admin@juice-sh.op]: default account [REDACTED:email] logs in with a built-in default password

**A02-DIR-LISTING** (A02:2025 Security Misconfiguration, CWE-548, WSTG-CONF-04)

- Impact: A directory serves an auto-generated index, so an attacker can enumerate files that nobody linked to, including forgotten uploads and backups.
- Remediation: Disable automatic directory indexing (autoindex off / Options -Indexes), and add an index file or an explicit 403 for directories that must not be browsed.
- Controls: ASVS 5.0 V13 Configuration, ASVS 5.0 V3.4 Browser Security Mechanism Headers, ASVS 5.0 V3.3 Cookie Setup, SOC 2 CC7.1, SOC 2 CC8.1, ISO 27001:2022 A.8.9 Configuration management
- Observed: `client-portal` GET /ftp/: /ftp/ returns an auto-generated directory listing; `marketing-site` GET /assets/docs/: /assets/docs/ returns an auto-generated directory listing

**A02-EXPOSED-PATHS** (A02:2025 Security Misconfiguration, CWE-538, WSTG-CONF-05)

- Impact: A file that should not be web-reachable (metrics, a backup, a VCS or env file, an API spec or a key) is served, handing an attacker internal detail or secrets directly.
- Remediation: Remove the file from the web root or block the path, keep backups, .git, .env and keys out of served directories, and restrict metrics and API specs to trusted networks.
- Controls: ASVS 5.0 V13 Configuration, ASVS 5.0 V3.4 Browser Security Mechanism Headers, ASVS 5.0 V3.3 Cookie Setup, SOC 2 CC7.1, SOC 2 CC8.1, ISO 27001:2022 A.8.9 Configuration management
- Observed: `client-portal` GET /metrics: /metrics serves prometheus content; `marketing-site` GET /index.html.bak: /index.html.bak serves backup content

**A02-HEADERS** (A02:2025 Security Misconfiguration, CWE-693, WSTG-CONF-14)

- Impact: Browsers are not told to block framing, content sniffing, injected scripts or referrer leaks, so other flaws on the site are easier to turn against its users.
- Remediation: Send Content-Security-Policy (including frame-ancestors), X-Content-Type-Options: nosniff, Referrer-Policy: strict-origin-when-cross-origin and a Permissions-Policy on every response, and Strict-Transport-Security once the site is served over HTTPS.
- Controls: ASVS 5.0 V13 Configuration, ASVS 5.0 V3.4 Browser Security Mechanism Headers, ASVS 5.0 V3.3 Cookie Setup, SOC 2 CC7.1, SOC 2 CC8.1, ISO 27001:2022 A.8.9 Configuration management
- Observed: `client-portal` GET / [content-security-policy]: content-security-policy absent; `marketing-site` GET / [content-security-policy]: content-security-policy absent; `marketing-site` GET / [x-frame-options]: x-frame-options absent and content-security-policy has no frame-ancestors; `client-portal` GET / [permissions-policy]: permissions-policy absent; `client-portal` GET / [referrer-policy]: referrer-policy absent; `marketing-site` GET / [permissions-policy]: permissions-policy absent; `marketing-site` GET / [referrer-policy]: referrer-policy absent; `marketing-site` GET / [x-content-type-options]: x-content-type-options absent

**A02-VERSION-LEAK** (A02:2025 Security Misconfiguration, CWE-200, WSTG-INFO-08)

- Impact: The exact server and framework versions are published in headers or error pages, letting an attacker look up version-specific exploits instead of probing blindly.
- Remediation: Turn off version banners (server\_tokens off, remove X-Powered-By) and replace framework debug error pages with a generic handler that reveals no version.
- Controls: ASVS 5.0 V13 Configuration, ASVS 5.0 V3.4 Browser Security Mechanism Headers, ASVS 5.0 V3.3 Cookie Setup, SOC 2 CC7.1, SOC 2 CC8.1, ISO 27001:2022 A.8.9 Configuration management
- Observed: `client-portal` GET /: /api/sentinel-afdac9e84df0 error page: Express ^4.22.1; /rest/sentinel-b24c888d75f1 error page: Express ^4.22.1; `marketing-site` GET /: server: nginx/1.30.8

**A03-COMPONENTS** (A03:2025 Software Supply Chain Failures, CWE-1395, WSTG-CONF-01)

- Impact: The site loads a JavaScript library version with publicly documented vulnerabilities, so a known exploit may work against its users without any new research by the attacker.
- Remediation: Upgrade the library to a patched release, pin the version, and track front-end dependencies against an advisory feed so new CVEs are noticed.
- Controls: ASVS 5.0 V15 Secure Coding and Architecture, SOC 2 CC7.1, SOC 2 CC9.2, ISO 27001:2022 A.5.21 Managing information security in the ICT supply chain, ISO 27001:2022 A.8.8 Management of technical vulnerabilities
- Observed: `marketing-site` GET / [jquery@1.12.4]: jquery 1.12.4 is affected by 4 known advisory(ies): CVE-2015-9251, CVE-2019-11358, CVE-2020-11022, CVE-2020-11023

**A04-SENSITIVE-DATA** (A04:2025 Cryptographic Failures, CWE-200, WSTG-CRYP-03)

- Impact: API responses return stored secrets such as other users' password hashes and deluxe tokens, which an attacker can harvest directly for offline cracking or account takeover.
- Remediation: Strip secret fields (password hashes, tokens, TOTP secrets) from API serializers so they never leave the server, and review each endpoint's response against least-privilege.
- Controls: ASVS 5.0 V9 Self-contained Tokens, ASVS 5.0 V11 Cryptography, ASVS 5.0 V14 Data Protection, SOC 2 CC6.1, SOC 2 CC6.7, ISO 27001:2022 A.8.24 Use of cryptography, ISO 27001:2022 A.8.12 Data leakage prevention
- Observed: `client-portal` GET /rest/memories: response carries stored secret-shaped field(s): deluxeToken, password; `client-portal` GET /api/Users: response carries stored secret-shaped field(s): deluxeToken; `client-portal` GET /rest/saveLoginIp: response carries stored secret-shaped field(s): password; `client-portal` GET /rest/user/authentication-details: response carries stored secret-shaped field(s): deluxeToken

**A04-TOKEN** (A04:2025 Cryptographic Failures, CWE-522, WSTG-SESS-10)

- Impact: The session token is a JWT that anyone holding it, including any script on the page since it lives in the browser, can decode to read the user's stored password hash, exposing credentials to offline cracking and reuse.
- Remediation: Keep secrets out of JWT claims: sign only an opaque user id and the minimum needed, store the token in an HttpOnly cookie, and pin the signing algorithm server-side so a token with 'alg: none' is rejected.
- Controls: ASVS 5.0 V9 Self-contained Tokens, ASVS 5.0 V11 Cryptography, ASVS 5.0 V14 Data Protection, SOC 2 CC6.1, SOC 2 CC6.7, ISO 27001:2022 A.8.24 Use of cryptography, ISO 27001:2022 A.8.12 Data leakage prevention
- Observed: `client-portal` POST /rest/user/login [claims]: token payload carries secret-bearing claim(s): password

**A05-SQLI-BOOL** (A05:2025 Injection, CWE-89, WSTG-INPV-05)

- Impact: An attacker can rewrite the database query through a search parameter and read data one true/false answer at a time, so the whole product and user tables are reachable without any account.
- Remediation: Use parameterised queries or an ORM binding for every user-supplied value, validate and reject unexpected input, and never build SQL by string concatenation.
- Controls: ASVS 5.0 V1 Encoding and Sanitization, ASVS 5.0 V2 Validation and Business Logic, SOC 2 CC7.1, SOC 2 CC8.1, ISO 27001:2022 A.8.28 Secure coding, ISO 27001:2022 A.8.26 Application security requirements
- Observed: `client-portal` GET /rest/products/search [q]: true payload returned 56 rows vs baseline 0; false payload returned 0 rows (= baseline)

**A06-CAPTCHA-REPLAY** (A06:2025 Insecure Design, CWE-799, WSTG-BUSL-07)

- Impact: The feedback form's CAPTCHA can be solved once and reused, so it does not stop a script from submitting in bulk; any action relying on this control can be automated.
- Remediation: Invalidate a CAPTCHA the moment it is answered and bind it to a single request, so a solved challenge cannot be submitted a second time.
- Controls: ASVS 5.0 V2 Validation and Business Logic, SOC 2 CC8.1, ISO 27001:2022 A.8.25 Secure development life cycle, ISO 27001:2022 A.8.27 Secure system architecture and engineering principles
- Observed: `client-portal` POST /api/Feedbacks [captcha]: the same CAPTCHA answer was accepted 2 times; the control is not single-use, so it does not prevent automated submissions

**A06-NEGATIVE-QTY** (A06:2025 Insecure Design, CWE-840, WSTG-BUSL-01)

- Impact: A shopper can put a negative quantity in the basket, pushing the order total below the real price and turning a purchase into a refund or free goods.
- Remediation: Validate quantity as a positive integer server-side on add and update, and reject the request instead of storing the line item.
- Controls: ASVS 5.0 V2 Validation and Business Logic, SOC 2 CC8.1, ISO 27001:2022 A.8.25 Secure development life cycle, ISO 27001:2022 A.8.27 Secure system architecture and engineering principles
- Observed: `client-portal` POST /api/BasketItems [quantity]: the shop accepted a basket line item with negative quantity (-1)

**A07-RATE-LIMIT** (A07:2025 Authentication Failures, CWE-307, WSTG-ATHN-03)

- Impact: The login endpoint accepts unlimited failed attempts with no lockout, rate limit or backoff, so an attacker can brute-force or credential-stuff accounts at full speed.
- Remediation: Rate-limit authentication per account and per source address, add exponential backoff or a temporary lockout after repeated failures, and alert on bursts of failed logins.
- Controls: ASVS 5.0 V6 Authentication, ASVS 5.0 V7 Session Management, SOC 2 CC6.1, SOC 2 CC6.2, ISO 27001:2022 A.5.17 Authentication information, ISO 27001:2022 A.8.5 Secure authentication
- Observed: `client-portal` POST /rest/user/login: 15 consecutive failed logins drew no 429, lockout or backoff

**A07-SESSION** (A07:2025 Authentication Failures, CWE-613, WSTG-SESS-07)

- Impact: The session token carries no expiry, so a token that leaks once stays valid indefinitely and the session cannot be timed out server-side.
- Remediation: Issue short-lived tokens with an exp claim, refresh them server-side, and keep a server-side session or revocation store so logout and compromise can invalidate a token.
- Controls: ASVS 5.0 V6 Authentication, ASVS 5.0 V7 Session Management, SOC 2 CC6.1, SOC 2 CC6.2, ISO 27001:2022 A.5.17 Authentication information, ISO 27001:2022 A.8.5 Secure authentication
- Observed: `client-portal` POST /rest/user/login: session token has no expiry claim (exp); the session never times out server-side

**A07-USER-ENUM** (A07:2025 Authentication Failures, CWE-204, WSTG-IDNT-04)

- Impact: Registration answers differently for a known and an unknown email, letting an attacker confirm which addresses have accounts and target them for phishing or password attacks.
- Remediation: Return an identical generic response for known and unknown accounts across registration, login and password reset, and deliver any 'account exists' notice out of band by email.
- Controls: ASVS 5.0 V6 Authentication, ASVS 5.0 V7 Session Management, SOC 2 CC6.1, SOC 2 CC6.2, ISO 27001:2022 A.5.17 Authentication information, ISO 27001:2022 A.8.5 Secure authentication
- Observed: `client-portal` POST /api/Users [email]: registration reveals account existence: known email -&gt; HTTP 400, unknown email -&gt; HTTP 201

**A07-WEAK-PASSWORD** (A07:2025 Authentication Failures, CWE-521, WSTG-ATHN-07)

- Impact: Registration accepts a trivially weak password such as '123', so accounts can be created or taken over with easily guessed credentials.
- Remediation: Enforce a password policy (minimum length and complexity, or a breached-password check) on registration and password change, server-side.
- Controls: ASVS 5.0 V6 Authentication, ASVS 5.0 V7 Session Management, SOC 2 CC6.1, SOC 2 CC6.2, ISO 27001:2022 A.5.17 Authentication information, ISO 27001:2022 A.8.5 Secure authentication
- Observed: `client-portal` POST /api/Users [password]: registration accepted a trivially weak password

**A08-SRI** (A08:2025 Software or Data Integrity Failures, CWE-494, WSTG-CONF-12)

- Impact: The page loads script or styles from a third-party CDN with no integrity hash, so if that CDN or its DNS is compromised, attacker-controlled code runs in every visitor's session.
- Remediation: Add an integrity (SRI) hash and crossorigin attribute to every third-party &lt;script&gt; and stylesheet &lt;link&gt;, or self-host the resource so its contents are under your control.
- Controls: ASVS 5.0 V3.6 External Resource Integrity, ASVS 5.0 V5 File Handling, SOC 2 CC6.8, SOC 2 CC7.1, ISO 27001:2022 A.8.7 Protection against malware, ISO 27001:2022 A.8.26 Application security requirements
- Observed: `marketing-site` GET /: third-party resource(s) loaded without Subresource Integrity: script cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js

**A08-UPLOAD** (A08:2025 Software or Data Integrity Failures, CWE-434, WSTG-BUSL-09)

- Impact: The upload endpoint accepts a file type its own declared policy disallows (the form offers only PDF and ZIP), so server-side type validation is not enforced and cannot be relied on to keep unexpected content out.
- Remediation: Validate uploads server-side against an allowlist of expected types (by content, not just extension) and enforce the declared size limit, rejecting anything else with a 4xx.
- Controls: ASVS 5.0 V3.6 External Resource Integrity, ASVS 5.0 V5 File Handling, SOC 2 CC6.8, SOC 2 CC7.1, ISO 27001:2022 A.8.7 Protection against malware, ISO 27001:2022 A.8.26 Application security requirements
- Observed: `client-portal` POST /file-upload [type]: upload accepted a disallowed type (text/html, HTTP 204) while rejecting an oversized file (HTTP 500): type is not validated

**A09-LOG-SIGNAL** (A09:2025 Security Logging & Alerting Failures, CWE-778, WSTG-CONF-02)

- Impact: Failed logins, access-control denials and injection attempts produce no correlatable log entry, so an attack in progress cannot be detected, investigated or alerted on.
- Remediation: Log authentication failures, authorization denials and input-validation rejections with a request/correlation id, ship them to a monitored store, and alert on spikes.
- Controls: ASVS 5.0 V16 Security Logging and Error Handling, SOC 2 CC7.2, SOC 2 CC7.3, ISO 27001:2022 A.8.15 Logging, ISO 27001:2022 A.8.16 Monitoring activities
- Observed: `client-portal` \* (log-signal): no log entry in client-portal for 3 of 3 event class(es): injection, access-denial, auth-failure

**A10-ERROR-HANDLING** (A10:2025 Mishandling of Exceptional Conditions, CWE-209, WSTG-ERRH-01)

- Impact: Unexpected input makes the server reveal internal file paths, code structure and framework versions, which shortens an attacker's path to a targeted exploit.
- Remediation: Handle errors in one global handler that returns a generic message and a correlation id, log details server-side only, disable framework debug error pages, and answer malformed or oversized input with a 4xx instead of an exception.
- Controls: ASVS 5.0 V16.5 Error Handling, ASVS 5.0 V2 Validation and Business Logic, SOC 2 CC7.1, ISO 27001:2022 A.8.28 Secure coding, ISO 27001:2022 A.8.26 Application security requirements
- Observed: `client-portal` \* /api/\*: HTTP 500 to GET /api/sentinel-4339f97276b6: stack frame '/juice-shop/build/routes/angular.js:18:18', framework version 'Express ^4.22.1'; `client-portal` \* /rest/\*: HTTP 500 to GET /rest/sentinel-6ea4f8395b32: stack frame '/juice-shop/build/routes/angular.js:18:18', framework version 'Express ^4.22.1'; HTTP 500 to POST /rest/user/login: stack frame '/juice-shop/build/server.js:360:33', framework version 'Express ^4.22.1'; HTTP 500 to POST /rest/user/login: stack frame '/juice-shop/build/lib/insecurity.js:56:64', framework version 'Express ^4.22.1'; HTTP 413 to POST /rest/user/login: stack frame '/juice-shop/node\_modules/raw-body/index.js:163:17'

## Coverage

| Check | Asset | Status | Detail |
|---|---|---|---|
| A01-ACCESS-MATRIX | `client-portal` | ran |  |
| A01-CORS | `client-portal` | ran |  |
| A01-IDOR | `client-portal` | ran |  |
| A01-MASS-ASSIGN | `client-portal` | ran |  |
| A02-COOKIES | `client-portal` | ran | cookie Secure flag: not applicable over http |
| A02-DEFAULT-CREDS | `client-portal` | ran |  |
| A02-DIR-LISTING | `client-portal` | ran |  |
| A02-EXPOSED-PATHS | `client-portal` | ran |  |
| A02-HEADERS | `client-portal` | ran | strict-transport-security: not applicable over http |
| A02-VERSION-LEAK | `client-portal` | ran |  |
| A03-COMPONENTS | `client-portal` | ran |  |
| A04-SENSITIVE-DATA | `client-portal` | ran |  |
| A04-TOKEN | `client-portal` | ran | token expiry reported by A07-SESSION |
| A05-SQLI-BOOL | `client-portal` | ran |  |
| A05-SSTI | `client-portal` | ran |  |
| A05-XSS-REFLECT | `client-portal` | ran |  |
| A06-CAPTCHA-REPLAY | `client-portal` | ran |  |
| A06-NEGATIVE-QTY | `client-portal` | ran |  |
| A07-RATE-LIMIT | `client-portal` | ran |  |
| A07-SESSION | `client-portal` | ran |  |
| A07-USER-ENUM | `client-portal` | ran | login negative control: flow does not leak existence |
| A07-WEAK-PASSWORD | `client-portal` | ran |  |
| A08-SRI | `client-portal` | ran |  |
| A08-UPLOAD | `client-portal` | ran |  |
| A09-LOG-SIGNAL | `client-portal` | ran |  |
| A10-ERROR-HANDLING | `client-portal` | ran |  |
| A01-ACCESS-MATRIX | `marketing-site` | ran |  |
| A01-CORS | `marketing-site` | ran |  |
| A01-IDOR | `marketing-site` | skipped | applies to profile 'juice-shop' only |
| A01-MASS-ASSIGN | `marketing-site` | skipped | applies to profile 'juice-shop' only |
| A02-COOKIES | `marketing-site` | ran | cookie Secure flag: not applicable over http |
| A02-DEFAULT-CREDS | `marketing-site` | ran |  |
| A02-DIR-LISTING | `marketing-site` | ran |  |
| A02-EXPOSED-PATHS | `marketing-site` | ran |  |
| A02-HEADERS | `marketing-site` | ran | strict-transport-security: not applicable over http |
| A02-VERSION-LEAK | `marketing-site` | ran |  |
| A03-COMPONENTS | `marketing-site` | ran |  |
| A04-SENSITIVE-DATA | `marketing-site` | skipped | needs customer\_a: asset has no login |
| A04-TOKEN | `marketing-site` | skipped | needs customer\_a: asset has no login |
| A05-SQLI-BOOL | `marketing-site` | ran |  |
| A05-SSTI | `marketing-site` | skipped | applies to profile 'juice-shop' only |
| A05-XSS-REFLECT | `marketing-site` | ran |  |
| A06-CAPTCHA-REPLAY | `marketing-site` | skipped | applies to profile 'juice-shop' only |
| A06-NEGATIVE-QTY | `marketing-site` | skipped | applies to profile 'juice-shop' only |
| A07-RATE-LIMIT | `marketing-site` | skipped | needs customer\_a: asset has no login |
| A07-SESSION | `marketing-site` | skipped | needs customer\_a: asset has no login |
| A07-USER-ENUM | `marketing-site` | skipped | needs customer\_a: asset has no login |
| A07-WEAK-PASSWORD | `marketing-site` | skipped | needs customer\_a: asset has no login |
| A08-SRI | `marketing-site` | ran |  |
| A08-UPLOAD | `marketing-site` | skipped | applies to profile 'juice-shop' only |
| A09-LOG-SIGNAL | `marketing-site` | ran | all 2 probe classes left a trace in marketing-site |
| A10-ERROR-HANDLING | `marketing-site` | ran |  |

## Attack surface

- `client-portal`: 61 routes known; 0 new since the last run.
- `marketing-site`: 5 routes known; 0 new since the last run.

## Limitations

- This build runs 26 checks: A01-ACCESS-MATRIX, A01-CORS, A01-IDOR, A01-MASS-ASSIGN, A02-COOKIES, A02-DEFAULT-CREDS, A02-DIR-LISTING, A02-EXPOSED-PATHS, A02-HEADERS, A02-VERSION-LEAK, A03-COMPONENTS, A04-SENSITIVE-DATA, A04-TOKEN, A05-SQLI-BOOL, A05-SSTI, A05-XSS-REFLECT, A06-CAPTCHA-REPLAY, A06-NEGATIVE-QTY, A07-RATE-LIMIT, A07-SESSION, A07-USER-ENUM, A07-WEAK-PASSWORD, A08-SRI, A08-UPLOAD, A09-LOG-SIGNAL, A10-ERROR-HANDLING. OWASP categories without a check are not tested by this run.
- A check marked skipped or errored proves nothing about that asset; its earlier findings keep their status instead of being marked fixed.
- A finding is marked fixed only when its stored replay recipe runs with fresh identities and the oracle stays silent. Recipes holding a one-time value (the CAPTCHA replay) or judged outside HTTP (log signals) are re-judged only by a fresh scan, so sentinel retest reports them not-retested. Recipes carry no custom request headers and no values chained from one response into a later request.
- Compliance mappings (ASVS 5.0, SOC 2, ISO 27001:2022) are per OWASP category and indicative; they need review by compliance before use in a client questionnaire.
- Discovery mines /api and /rest routes from same-origin bundles and links one hop from the root page. Routes built at runtime or only visible after login can be missed.
- HSTS and TLS findings do not apply to the plain-http lab assets and are not scored.
- Automated checks do not replace human review of business logic, authorization intent and anything that needs judgement about real client data.
