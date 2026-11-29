import hashlib
import json
from collections.abc import Callable

import httpx
import pytest

from sentinel.checks.a02_misconfig import (
    cookie_flags,
    cookie_insecure,
    default_creds,
    default_login,
    dir_listing,
    directory_listing,
    exposed_path,
    exposed_paths,
    header_weak,
    security_headers,
    version_disclosure,
    version_leak,
)
from sentinel.discovery import Baseline, Surface
from sentinel.registry import Context
from sentinel.score import cvss


def _response(status: int = 200, text: str = "", **headers: str) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/api/x")
    return httpx.Response(status, text=text, headers=headers, request=request)


@pytest.mark.parametrize(
    ("header", "headers", "fires"),
    [
        ("content-security-policy", {}, True),
        ("content-security-policy", {"content-security-policy": "default-src 'self'"}, False),
        ("x-content-type-options", {"x-content-type-options": "nosniff"}, False),
        ("x-content-type-options", {"x-content-type-options": "sniff-away"}, True),
        ("x-frame-options", {"x-frame-options": "SAMEORIGIN"}, False),
        ("x-frame-options", {"content-security-policy": "frame-ancestors 'none'"}, False),
        ("x-frame-options", {"x-frame-options": "ALLOW-FROM https://a.test"}, True),
        ("x-frame-options", {}, True),
        ("referrer-policy", {"referrer-policy": "strict-origin-when-cross-origin"}, False),
        ("referrer-policy", {"referrer-policy": "no-referrer, unsafe-url"}, True),
        ("permissions-policy", {"feature-policy": "payment 'self'"}, True),
        ("permissions-policy", {"permissions-policy": "camera=()"}, False),
        ("strict-transport-security", {"strict-transport-security": "max-age=0"}, True),
        ("strict-transport-security", {"strict-transport-security": "max-age=31536000"}, False),
    ],
)
def test_header_oracle(header: str, headers: dict[str, str], fires: bool) -> None:
    assert (header_weak([_response(**headers)], {"header": header}) is not None) is fires


def test_headers_one_finding_per_header_and_hsts_note(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(200, headers={"x-content-type-options": "nosniff"}))
    found = {c.location.parameter for c in security_headers(ctx)}
    assert found == {
        "content-security-policy",
        "permissions-policy",
        "referrer-policy",
        "x-frame-options",
    }
    assert ctx.notes == ["strict-transport-security: not applicable over http"]


def test_each_header_scored_on_its_own_vector(make_context: Callable[..., Context]) -> None:
    candidates = security_headers(make_context(lambda r: httpx.Response(200)))
    severity = {c.location.parameter: cvss(c.cvss_vector or "")[1] for c in candidates}
    assert severity == {
        "content-security-policy": "Medium",
        "x-frame-options": "Medium",
        "x-content-type-options": "Low",
        "referrer-policy": "Low",
        "permissions-policy": "Low",
    }


# --- A02-COOKIES ---------------------------------------------------------------------------


def _cookie(*values: str) -> httpx.Response:
    request = httpx.Request("GET", "http://x.test/")
    return httpx.Response(200, headers=[("set-cookie", v) for v in values], request=request)


@pytest.mark.parametrize(
    ("value", "https", "fires"),
    [
        ("sid=1; Path=/", False, True),  # missing HttpOnly and SameSite
        ("sid=1; HttpOnly; SameSite=Lax", False, False),
        ("sid=1; HttpOnly; SameSite=Lax", True, True),  # missing Secure over https
        ("sid=1; HttpOnly; SameSite=Lax; Secure", True, False),
    ],
)
def test_cookie_oracle(value: str, https: bool, fires: bool) -> None:
    args = {"cookie": "sid", "https": "1" if https else "0"}
    assert (cookie_insecure([_cookie(value)], args) is not None) is fires


def test_cookie_oracle_ignores_other_cookie() -> None:
    assert cookie_insecure([_cookie("sid=1; Path=/")], {"cookie": "other"}) is None


def test_cookie_check_flags_each_insecure_cookie(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(200, headers=[("set-cookie", "hp=1; Path=/")]))
    cands = list(cookie_flags(ctx))
    assert [c.location.parameter for c in cands] == ["hp"]
    assert "httponly" in cands[0].signal and "samesite" in cands[0].signal
    assert ctx.notes == ["cookie Secure flag: not applicable over http"]


def test_cookie_check_silent_when_flags_present(make_context: Callable[..., Context]) -> None:
    secure = "hp=1; HttpOnly; SameSite=Lax"
    assert (
        list(
            cookie_flags(
                make_context(lambda r: httpx.Response(200, headers=[("set-cookie", secure)]))
            )
        )
        == []
    )


# --- A02-VERSION-LEAK ----------------------------------------------------------------------


def _resp(status: int = 200, text: str = "", **headers: str) -> httpx.Response:
    return httpx.Response(
        status, text=text, headers=headers, request=httpx.Request("GET", "http://x.test/api/x")
    )


@pytest.mark.parametrize(
    ("status", "text", "headers", "fires"),
    [
        (200, "", {"server": "nginx/1.30.8"}, True),
        (500, "OWASP Juice Shop (Express ^4.22.1)", {}, True),
        (200, "", {}, False),
        (404, "served by nginx/1.30.8", {}, False),  # version banner in a 4xx body, no header
        (200, "", {"x-powered-by": "Express"}, False),  # name without a version number
    ],
)
def test_version_leak_oracle(status: int, text: str, headers: dict[str, str], fires: bool) -> None:
    assert (version_leak([_resp(status, text, **headers)], {}) is not None) is fires


def test_version_disclosure_from_server_header(make_context: Callable[..., Context]) -> None:
    cands = list(
        version_disclosure(
            make_context(lambda r: httpx.Response(200, headers={"server": "nginx/1.30.8"}))
        )
    )
    assert len(cands) == 1 and "nginx/1.30.8" in cands[0].signal


def test_version_disclosure_silent_without_version(make_context: Callable[..., Context]) -> None:
    assert list(version_disclosure(make_context(lambda r: httpx.Response(200)))) == []


# --- A02-EXPOSED-PATHS ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "status", "text", "fires"),
    [
        ("prometheus", 200, "# HELP a b\n# TYPE a counter\na 0", True),
        ("prometheus", 200, "<html>spa shell</html>", False),
        ("backup", 200, "<!doctype html><!-- TODO delete -->", True),
        ("pem", 200, "-----BEGIN PRIVATE KEY-----\nAAAA", True),
        ("prometheus", 404, "# HELP a b\n# TYPE a counter", False),  # a 4xx is not a live file
    ],
)
def test_exposed_path_oracle(kind: str, status: int, text: str, fires: bool) -> None:
    r = httpx.Response(status, text=text, request=httpx.Request("GET", "http://x.test/metrics"))
    assert (exposed_path([r], {"kind": kind}) is not None) is fires


def test_exposed_paths_reports_metrics_only(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/metrics":
            return httpx.Response(200, text="# HELP a b\n# TYPE a counter\na 0")
        return httpx.Response(404)  # baseline not-found for everything else

    assert [c.location.route for c in exposed_paths(make_context(handler))] == ["/metrics"]


def test_exposed_paths_silent_when_path_is_the_spa_shell(
    make_context: Callable[..., Context],
) -> None:
    shell = "<!doctype html><html>spa shell</html>"
    digest = hashlib.sha256(shell.encode()).hexdigest()
    surface = Surface((), {p: Baseline(200, digest, False) for p in ("/", "/api/", "/rest/")})
    ctx = make_context(lambda r: httpx.Response(200, text=shell), surface=surface)
    # Every wordlist path returns the 200 shell == baseline, so none is "present".
    assert list(exposed_paths(ctx)) == []


# --- A02-DIR-LISTING -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "text", "fires"),
    [
        (200, "<title>Index of /a/</title>\n<a href='x'>x</a>", True),
        (200, '<h1>listing directory /ftp/</h1>\n<a href="y">y</a>', True),
        (200, "<html><a href='x'>normal page</a></html>", False),
        (404, "<title>Index of /a/</title><a href='x'>", False),
    ],
)
def test_dir_listing_oracle(status: int, text: str, fires: bool) -> None:
    r = httpx.Response(status, text=text, request=httpx.Request("GET", "http://x.test/a/"))
    assert (dir_listing([r], {}) is not None) is fires


def test_directory_listing_reports_autoindex(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ftp/":
            return httpx.Response(
                200, text="<title>listing directory /ftp/</title><a href='x'>x</a>"
            )
        return httpx.Response(404)

    assert [c.location.route for c in directory_listing(make_context(handler))] == ["/ftp/"]


def test_directory_listing_silent_on_normal_page(make_context: Callable[..., Context]) -> None:
    assert (
        list(directory_listing(make_context(lambda r: httpx.Response(200, text="<html>hi</html>"))))
        == []
    )


# --- A02-DEFAULT-CREDS ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "text", "fires"),
    [
        (200, '{"authentication":{"token":"eyJx.y.z"}}', True),
        (401, '{"error":"invalid credentials"}', False),
        (200, '{"status":"ok"}', False),  # 2xx but no token issued
    ],
)
def test_default_login_oracle(status: int, text: str, fires: bool) -> None:
    r = httpx.Response(status, text=text, request=httpx.Request("POST", "http://x.test/login"))
    assert (default_login([r], {}) is not None) is fires


def test_default_creds_detects_default_password(make_context: Callable[..., Context]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if json.loads(request.content).get("password") == "admin123":
            return httpx.Response(200, text='{"authentication":{"token":"eyJx.y.z"}}')
        return httpx.Response(401, text='{"error":"invalid"}')

    cands = list(default_creds(make_context(handler, default_accounts=["admin@x.test"])))
    assert len(cands) == 1
    assert cands[0].location.method == "POST" and cands[0].location.parameter == "admin@x.test"


def test_default_creds_silent_without_opted_in_accounts(
    make_context: Callable[..., Context],
) -> None:
    always = lambda r: httpx.Response(200, text='{"authentication":{"token":"t"}}')  # noqa: E731
    assert list(default_creds(make_context(always, default_accounts=[]))) == []
