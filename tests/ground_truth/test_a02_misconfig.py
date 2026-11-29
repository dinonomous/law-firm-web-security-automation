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
