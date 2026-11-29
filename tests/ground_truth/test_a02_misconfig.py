from collections.abc import Callable

import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth

ALL = {
    "content-security-policy",
    "permissions-policy",
    "referrer-policy",
    "x-content-type-options",
    "x-frame-options",
}


def test_portal_must_find_and_must_not_find(baseline: Report) -> None:
    found = findings(baseline, "A02-HEADERS", "client-portal")
    # Juice Shop sets X-Content-Type-Options and X-Frame-Options; Feature-Policy is not
    # Permissions-Policy.
    assert set(found) == {"content-security-policy", "permissions-policy", "referrer-policy"}
    assert {f["confidence"] for f in found.values()} == {"certain"}


def test_marketing_must_find_every_header(baseline: Report) -> None:
    assert set(findings(baseline, "A02-HEADERS", "marketing-site")) == ALL
    assert coverage(baseline, "A02-HEADERS", "marketing-site") == "ran"


def test_portal_ranks_above_marketing_for_the_same_header(baseline: Report) -> None:
    portal = findings(baseline, "A02-HEADERS", "client-portal")["content-security-policy"]
    marketing = findings(baseline, "A02-HEADERS", "marketing-site")["content-security-policy"]
    assert portal["cvss"] == marketing["cvss"]
    assert portal["priority"]["score"] > marketing["priority"]["score"]
    ranked = [f["id"] for f in baseline["findings"]]
    assert ranked.index(portal["id"]) < ranked.index(marketing["id"])


def test_second_run_is_recurring(baseline: Report, scan: Callable[[], Report]) -> None:
    assert baseline["run"]["baseline"]
    assert {f["lifecycle_status"] for f in baseline["findings"]} == {"new"}
    second = scan()
    assert not second["run"]["baseline"]
    headers = findings(second, "A02-HEADERS", "client-portal")
    assert {f["lifecycle_status"] for f in headers.values()} == {"recurring"}
    assert set(headers) == set(findings(baseline, "A02-HEADERS", "client-portal"))


def test_severity_follows_each_header(baseline: Report) -> None:
    found = findings(baseline, "A02-HEADERS", "marketing-site")
    assert {header: f["severity"] for header, f in found.items()} == {
        "content-security-policy": "Medium",
        "x-frame-options": "Medium",
        "x-content-type-options": "Low",
        "referrer-policy": "Low",
        "permissions-policy": "Low",
    }


# --- A02-COOKIES ---------------------------------------------------------------------------


def test_cookies_marketing_only(baseline: Report) -> None:
    # nginx sets hp_visitor with no flags; Juice Shop sets no cookie on the root response.
    marketing = findings(baseline, "A02-COOKIES", "marketing-site")
    assert "hp_visitor" in marketing
    assert "httponly" in marketing["hp_visitor"]["signal"]
    assert findings(baseline, "A02-COOKIES", "client-portal") == {}


# --- A02-EXPOSED-PATHS ---------------------------------------------------------------------


def test_portal_exposes_metrics_not_dotfiles(baseline: Report) -> None:
    found = findings(baseline, "A02-EXPOSED-PATHS", "client-portal")
    assert set(found) == {"/metrics"}  # # HELP content oracle
    assert found["/metrics"]["confidence"] == "certain"
    # Trap: /.git/HEAD and /.env return the 200 SPA shell == baseline, so they are NOT findings.
    assert "/.git/HEAD" not in found and "/.env" not in found


def test_marketing_exposes_backup(baseline: Report) -> None:
    assert set(findings(baseline, "A02-EXPOSED-PATHS", "marketing-site")) == {"/index.html.bak"}


# --- A02-DIR-LISTING -----------------------------------------------------------------------


def test_dir_listing_on_both_assets(baseline: Report) -> None:
    assert "/ftp/" in findings(baseline, "A02-DIR-LISTING", "client-portal")
    assert "/assets/docs/" in findings(baseline, "A02-DIR-LISTING", "marketing-site")


# --- A02-VERSION-LEAK ----------------------------------------------------------------------


def test_version_leak_firm_on_both_assets(baseline: Report) -> None:
    portal = findings(baseline, "A02-VERSION-LEAK", "client-portal")["/"]
    marketing = findings(baseline, "A02-VERSION-LEAK", "marketing-site")["/"]
    assert portal["confidence"] == "firm" and marketing["confidence"] == "firm"
    assert "Express" in portal["signal"]  # from the 500 error page
    assert "nginx" in marketing["signal"]  # from the Server header


# --- A02-DEFAULT-CREDS ---------------------------------------------------------------------


def test_default_creds_portal_only(baseline: Report) -> None:
    portal = findings(baseline, "A02-DEFAULT-CREDS", "client-portal")
    assert set(portal) == {"admin@juice-sh.op"}
    assert portal["admin@juice-sh.op"]["severity"] == "Critical"
    assert portal["admin@juice-sh.op"]["confidence"] == "certain"
    # marketing has no login and no opted-in default accounts: nothing to try, check still ran.
    assert findings(baseline, "A02-DEFAULT-CREDS", "marketing-site") == {}
    assert coverage(baseline, "A02-DEFAULT-CREDS", "marketing-site") == "ran"
