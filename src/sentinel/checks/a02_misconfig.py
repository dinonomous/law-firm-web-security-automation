"""A02:2025 Security Misconfiguration."""

import json
import re
from collections.abc import Iterator, Mapping, Sequence

import httpx

from sentinel.engine.discovery import is_not_found
from sentinel.engine.registry import Candidate, Context, Location, check
from sentinel.engine.verify import Recipe, Request, execute, oracle
from sentinel.safety.http import evidence_of

HSTS = "strict-transport-security"
MEDIUM = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"  # 5.3
# Each header's own CVSS 4.0 vector. The Low ones only matter once an attacker can
# already serve content or run script (AT:P), hence 2.3.
VECTORS = {
    "content-security-policy": MEDIUM,  # the main defence against injected script
    "x-frame-options": MEDIUM,  # clickjacking, unless CSP frame-ancestors covers it
    HSTS: MEDIUM,  # SSL stripping; evaluated over https only
    "x-content-type-options": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
    "referrer-policy": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N",
    "permissions-policy": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N",
}
UNSAFE_REFERRER = frozenset({"unsafe-url", "no-referrer-when-downgrade"})


@oracle("header-weak")
def header_weak(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    headers = responses[-1].headers
    name = args["header"]
    value = headers.get(name, "").strip()
    match name:
        case "x-content-type-options":
            ok = value.lower() == "nosniff"
        case "x-frame-options":
            # CSP frame-ancestors supersedes X-Frame-Options: either one stops framing.
            csp = headers.get("content-security-policy", "").lower()
            ok = value.upper() in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp
        case "referrer-policy":
            # Browsers apply the last policy they understand.
            ok = bool(value) and value.split(",")[-1].strip().lower() not in UNSAFE_REFERRER
        case "strict-transport-security":
            max_age = re.search(r"max-age=(\d+)", value, re.I)
            ok = max_age is not None and int(max_age.group(1)) > 0
        case _:
            ok = bool(value)
    if ok:
        return None
    if name == "x-frame-options" and not value:
        return "x-frame-options absent and content-security-policy has no frame-ancestors"
    return f"{name} has weak value {value!r}" if value else f"{name} absent"


@check(
    id="A02-HEADERS",
    owasp="A02:2025 Security Misconfiguration",
    cwe="CWE-693",
    wstg="WSTG-CONF-14",
    cvss_vector=MEDIUM,  # default; each candidate carries its header's vector from VECTORS
    mode="safe",
    max_confidence="certain",
    title="Missing or weak security header",
    impact=(
        "Browsers are not told to block framing, content sniffing, injected scripts or "
        "referrer leaks, so other flaws on the site are easier to turn against its users."
    ),
    remediation=(
        "Send Content-Security-Policy (including frame-ancestors), X-Content-Type-Options: "
        "nosniff, Referrer-Policy: strict-origin-when-cross-origin and a Permissions-Policy on "
        "every response, and Strict-Transport-Security once the site is served over HTTPS."
    ),
)
def security_headers(ctx: Context) -> Iterator[Candidate]:
    https = ctx.asset.url.startswith("https://")
    if not https:
        ctx.notes.append(f"{HSTS}: not applicable over http")
    request = Request(path="/")
    responses = execute(
        ctx.client, ctx.identities, Recipe(requests=[request], oracle="header-weak")
    )
    for name, vector in sorted(VECTORS.items()):
        if name == HSTS and not https:
            continue
        # Each header is its own finding, so fixing one header closes exactly one finding.
        recipe = Recipe(requests=[request], oracle="header-weak", args={"header": name})
        signal = header_weak(responses, recipe.args)
        if signal:
            location = Location(method="GET", route="/", parameter=name)
            evidence = tuple(evidence_of(r) for r in responses)
            yield Candidate(location, recipe, signal, evidence, cvss_vector=vector)


# --- A02-COOKIES -----------------------------------------------------------------

COOKIE = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 2.1
COOKIE_FLAGS = ("httponly", "samesite")


def _cookie_name(raw: str) -> str:
    return raw.split("=", 1)[0].strip()


@oracle("cookie-insecure")
def cookie_insecure(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    name, https = args["cookie"], args.get("https") == "1"
    for raw in responses[-1].headers.get_list("set-cookie"):
        if _cookie_name(raw) != name:
            continue
        attrs = {part.strip().split("=", 1)[0].lower() for part in raw.split(";")[1:]}
        missing = [flag for flag in COOKIE_FLAGS if flag not in attrs]
        if https and "secure" not in attrs:
            missing.append("secure")
        return f"Set-Cookie {name} is missing {', '.join(missing)}" if missing else None
    return None


@check(
    id="A02-COOKIES",
    owasp="A02:2025 Security Misconfiguration",
    cwe="CWE-1004",
    wstg="WSTG-SESS-02",
    cvss_vector=COOKIE,
    mode="safe",
    max_confidence="certain",
    title="Cookie set without protective flags",
    impact=(
        "A cookie set without HttpOnly and SameSite can be read by injected script and sent "
        "on cross-site requests, so any scripting or CSRF flaw turns straight into session theft."
    ),
    remediation=(
        "Set HttpOnly and SameSite (Lax or Strict) on every cookie, and Secure once the site "
        "is served over HTTPS, so session cookies cannot be read by script or replayed cross-site."
    ),
)
def cookie_flags(ctx: Context) -> Iterator[Candidate]:
    https = ctx.asset.url.startswith("https://")
    if not https:
        ctx.notes.append("cookie Secure flag: not applicable over http")
    request = Request(path="/")
    responses = execute(
        ctx.client, ctx.identities, Recipe(requests=[request], oracle="cookie-insecure")
    )
    evidence = tuple(evidence_of(r) for r in responses)
    names = sorted({_cookie_name(raw) for raw in responses[-1].headers.get_list("set-cookie")})
    for name in names:
        recipe = Recipe(
            requests=[request],
            oracle="cookie-insecure",
            args={"cookie": name, "https": "1" if https else "0"},
        )
        signal = cookie_insecure(responses, recipe.args)
        if signal:
            yield Candidate(
                Location(method="GET", route="/", parameter=name), recipe, signal, evidence
            )


# --- A02-VERSION-LEAK ------------------------------------------------------------

VERSION = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 6.3
VERSION_HEADERS = ("server", "x-powered-by")
_HEADER_VERSION = re.compile(r"[A-Za-z][\w.+-]*[/ ]v?\d+(?:\.\d+)+")
_FRAMEWORK_VERSION = re.compile(
    r"\b(?:Express|Django|Werkzeug|Flask|Rails|Laravel|Spring|ASP\.NET|Tomcat|Jetty|Kestrel"
    r"|PHP|nginx|Apache|Node\.js)[ /]v?[\^~]?\d+(?:\.\d+)+"
)


@oracle("version-leak")
def version_leak(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    leaks: list[str] = []
    for response in responses:
        for header in VERSION_HEADERS:
            value = response.headers.get(header, "").strip()
            if value and _HEADER_VERSION.search(value):
                leaks.append(f"{header}: {value}")
        # A version banner on a 4xx is just a banner; a framework version on a 5xx is a
        # misconfigured error page actively disclosing the stack it runs.
        if response.is_server_error:
            match = _FRAMEWORK_VERSION.search(response.text)
            if match:
                leaks.append(f"{response.request.url.path} error page: {match.group()}")
    return "; ".join(dict.fromkeys(leaks)) or None


@check(
    id="A02-VERSION-LEAK",
    owasp="A02:2025 Security Misconfiguration",
    cwe="CWE-200",
    wstg="WSTG-INFO-08",
    cvss_vector=VERSION,
    mode="safe",
    max_confidence="firm",  # a banner can be wrong or spoofed, so never Certain
    title="Server or framework version disclosed",
    impact=(
        "The exact server and framework versions are published in headers or error pages, "
        "letting an attacker look up version-specific exploits instead of probing blindly."
    ),
    remediation=(
        "Turn off version banners (server_tokens off, remove X-Powered-By) and replace "
        "framework debug error pages with a generic handler that reveals no version."
    ),
)
def version_disclosure(ctx: Context) -> Iterator[Candidate]:
    requests = [Request(path="/")]
    for prefix, baseline in sorted(ctx.surface.not_found.items()):
        if baseline.status >= 500:
            requests.append(Request(path=f"{prefix}sentinel-{{{{random}}}}"))
    recipe = Recipe(requests=requests, oracle="version-leak")
    responses = execute(ctx.client, ctx.identities, recipe)
    signal = version_leak(responses, {})
    if signal:
        yield Candidate(
            Location(method="GET", route="/"),
            recipe,
            signal,
            tuple(evidence_of(r) for r in responses),
        )


# --- A02-EXPOSED-PATHS -----------------------------------------------------------

EXPOSED = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 6.9
# (path, content kind). A path is only reported if it differs from the per-prefix not-found
# baseline AND its body matches the kind's oracle: on the SPA both /.git/HEAD and /.env return
# the 200 shell, so the baseline filter drops them before the content oracle ever runs.
EXPOSED_PATHS = (
    ("/metrics", "prometheus"),
    ("/index.html.bak", "backup"),
    ("/config.php.bak", "backup"),
    ("/backup.sql", "backup"),
    ("/.git/HEAD", "vcs"),
    ("/.git/config", "vcs"),
    ("/.env", "dotenv"),
    ("/swagger.json", "openapi"),
    ("/openapi.json", "openapi"),
    ("/server.key", "pem"),
    ("/.htpasswd", "htpasswd"),
)
_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9 ]*)PRIVATE KEY-----")
_OPENAPI = re.compile(r'"(?:openapi|swagger)"\s*:|"paths"\s*:\s*\{')
_VCS = re.compile(r"ref:\s*refs/|\[core\]|repositoryformatversion")
_DOTENV = re.compile(r"(?mi)^[A-Z][A-Z0-9_]*\s*=.*(?:secret|key|token|pass|api)", re.I)
_HTPASSWD = re.compile(r"(?m)^[\w.-]+:\$?\w?y?\$?")
_BACKUP = re.compile(
    r"<!doctype|<html|<\?php|<\?xml|#!/|-----BEGIN|INSERT INTO|CREATE TABLE|DROP TABLE|<!--", re.I
)


def _content_match(kind: str, text: str) -> bool:
    match kind:
        case "prometheus":
            return "# HELP " in text and "# TYPE " in text
        case "openapi":
            return _OPENAPI.search(text) is not None
        case "pem":
            return _PEM.search(text) is not None
        case "vcs":
            return _VCS.search(text) is not None
        case "dotenv":
            return _DOTENV.search(text) is not None
        case "htpasswd":
            return _HTPASSWD.search(text) is not None
        case "backup":
            return _BACKUP.search(text) is not None
        case _:
            return False


@oracle("exposed-path")
def exposed_path(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    response = responses[-1]
    if response.status_code >= 400:
        return None
    kind = args["kind"]
    if _content_match(kind, response.text):
        return f"{args.get('path', response.request.url.path)} serves {kind} content"
    return None


@check(
    id="A02-EXPOSED-PATHS",
    owasp="A02:2025 Security Misconfiguration",
    cwe="CWE-538",
    wstg="WSTG-CONF-05",
    cvss_vector=EXPOSED,
    mode="safe",
    max_confidence="certain",
    title="Sensitive path exposed",
    impact=(
        "A file that should not be web-reachable (metrics, a backup, a VCS or env file, an API "
        "spec or a key) is served, handing an attacker internal detail or secrets directly."
    ),
    remediation=(
        "Remove the file from the web root or block the path, keep backups, .git, .env and keys "
        "out of served directories, and restrict metrics and API specs to trusted networks."
    ),
)
def exposed_paths(ctx: Context) -> Iterator[Candidate]:
    for path, kind in EXPOSED_PATHS:
        recipe = Recipe(
            requests=[Request(path=path)], oracle="exposed-path", args={"kind": kind, "path": path}
        )
        responses = execute(ctx.client, ctx.identities, recipe)
        response = responses[-1]
        if is_not_found(ctx.surface, response, ctx.notes):
            continue
        signal = exposed_path(responses, recipe.args)
        if signal:
            yield Candidate(
                Location(method="GET", route=path), recipe, signal, (evidence_of(response),)
            )


# --- A02-DIR-LISTING -------------------------------------------------------------

DIR_PATHS = (
    "/ftp/",
    "/assets/docs/",
    "/assets/",
    "/uploads/",
    "/files/",
    "/backup/",
    "/images/",
    "/.git/",
)
_LISTING = re.compile(
    r"(?i)<(?:title|h1)>\s*(?:index of|listing directory|directory listing for)\b"
)
_CHILD_LINK = re.compile(r"<a\s+href=", re.I)


@oracle("dir-listing")
def dir_listing(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    response = responses[-1]
    if response.status_code >= 400:
        return None
    if _LISTING.search(response.text) and _CHILD_LINK.search(response.text):
        return f"{response.request.url.path} returns an auto-generated directory listing"
    return None


@check(
    id="A02-DIR-LISTING",
    owasp="A02:2025 Security Misconfiguration",
    cwe="CWE-548",
    wstg="WSTG-CONF-04",
    cvss_vector=EXPOSED,
    mode="safe",
    max_confidence="certain",
    title="Directory listing enabled",
    impact=(
        "A directory serves an auto-generated index, so an attacker can enumerate files that "
        "nobody linked to, including forgotten uploads and backups."
    ),
    remediation=(
        "Disable automatic directory indexing (autoindex off / Options -Indexes), and add an "
        "index file or an explicit 403 for directories that must not be browsed."
    ),
)
def directory_listing(ctx: Context) -> Iterator[Candidate]:
    for path in DIR_PATHS:
        recipe = Recipe(requests=[Request(path=path)], oracle="dir-listing")
        responses = execute(ctx.client, ctx.identities, recipe)
        response = responses[-1]
        if is_not_found(ctx.surface, response, ctx.notes):
            continue
        signal = dir_listing(responses, {})
        if signal:
            yield Candidate(
                Location(method="GET", route=path), recipe, signal, (evidence_of(response),)
            )


# --- A02-DEFAULT-CREDS -----------------------------------------------------------

DEFAULT_CREDS = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"  # 10.0
# Tiny, bounded list of well-known vendor defaults, tried only against names the scope file
# opted in via `default_accounts`. Never a wordlist, never brute force.
DEFAULT_PASSWORDS = ("admin123", "admin", "password", "Password1", "changeme")


@oracle("default-login")
def default_login(responses: Sequence[httpx.Response], args: Mapping[str, str]) -> str | None:
    response = responses[-1]
    if response.status_code >= 400:
        return None
    return "login succeeded" if '"token"' in response.text else None


@check(
    id="A02-DEFAULT-CREDS",
    owasp="A02:2025 Security Misconfiguration",
    cwe="CWE-1392",
    wstg="WSTG-ATHN-02",
    cvss_vector=DEFAULT_CREDS,
    mode="safe",
    max_confidence="certain",
    title="Vendor-default account is active",
    impact=(
        "A shipped default account still accepts a well-known default password, giving anyone "
        "who knows the vendor defaults a working, often privileged, login."
    ),
    remediation=(
        "Disable or rename vendor-default accounts and force a strong password reset before the "
        "system is reachable, so no published default credential works."
    ),
)
def default_creds(ctx: Context) -> Iterator[Candidate]:
    if not ctx.asset.login_path or not ctx.asset.default_accounts:
        return
    for account in ctx.asset.default_accounts:
        for password in DEFAULT_PASSWORDS:
            recipe = Recipe(
                requests=[
                    Request(
                        method="POST",
                        path=ctx.asset.login_path,
                        body=json.dumps({"email": account, "password": password}),
                        content_type="application/json",
                    )
                ],
                oracle="default-login",
            )
            responses = execute(ctx.client, ctx.identities, recipe)
            if default_login(responses, {}):
                yield Candidate(
                    Location(method="POST", route=ctx.asset.login_path, parameter=account),
                    recipe,
                    f"default account {account} logs in with a built-in default password",
                    (evidence_of(responses[-1]),),
                )
                break  # one confirmed default password per account is enough
