# Planted weaknesses: marketing-site

The mock marketing site (fictional firm "Halden & Pryce LLP") ships with a few
deliberate, low-severity weaknesses. Several of them also exist on the client
portal (Juice Shop), so the same finding type shows up on both assets and the
risk model can show the portal ranking above the marketing site.

All content is dummy. No real secrets, no real PII, nothing destructive.

| ID | Weakness | Where | OWASP 2025 | Why it's here |
|---|---|---|---|---|
| W1 | Missing security headers: no `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options` | every response (`nginx.conf` sets none) | A02 Security Misconfiguration | Most common real-world finding; Juice Shop also lacks some, so it's a cross-asset comparison |
| W2 | nginx version disclosed in `Server` header | `server_tokens on;` in `nginx.conf` | A02 | Banner/version disclosure. Also feeds A03 version mapping. On its own it's a banner, so the scanner should rate it low confidence |
| W3 | Third-party script without SRI, outdated version | `<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js">` in all three pages, no `integrity`/`crossorigin` | A08 Integrity Failures (no SRI); A03 Supply Chain (jQuery 1.12.4 has known CVEs, e.g. CVE-2019-11358, CVE-2020-11022, CVE-2020-11023) | Version is detectable from the URL, so custom version-to-CVE logic has something to match |
| W4 | Exposed backup file | `/index.html.bak` (copy of the homepage with a "TODO delete" comment) | A02 | Forgotten backup in the web root; harmless content |
| W5 | Directory listing | `/assets/docs/` (`autoindex on;`), lists two dummy `.txt` files | A02 | Listing reveals files nobody linked to directly |
| W6 | Insecure cookie | `Set-Cookie: hp_visitor=anon-7f3a9c; Path=/` added on every response, no `Secure`, `HttpOnly` or `SameSite` | A02 | Cookie-flag check; the value is a fixed dummy, not a real session |

Not planted: the contact form posts to `/contact-submit`, which nginx answers with
`405` and stores nothing. A scanner probing it for injection should find nothing,
which is a useful negative control.
