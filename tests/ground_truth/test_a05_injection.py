import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_portal_must_find_boolean_sqli(baseline: Report) -> None:
    found = findings(baseline, "A05-SQLI-BOOL", "client-portal")
    # Exactly one injectable point: the product search q parameter.
    assert set(found) == {"q"}
    sqli = found["q"]
    assert sqli["location"]["route"] == "/rest/products/search"
    assert sqli["location"]["method"] == "GET"
    assert sqli["confidence"] == "certain"
    assert sqli["severity"] == "High"
    assert "rows" in sqli["signal"]


def test_marketing_must_not_find_sqli(baseline: Report) -> None:
    # Static nginx site: every route answers with HTML, not a countable JSON list.
    assert findings(baseline, "A05-SQLI-BOOL", "marketing-site") == {}
    assert coverage(baseline, "A05-SQLI-BOOL", "marketing-site") == "ran"


def test_xss_reflect_runs_but_finds_nothing(baseline: Report) -> None:
    # No genuine reflected-HTML sink is reachable over plain HTTP on either asset: the SPA
    # ignores query params, the API error page URL-encodes, the profile field is escaped.
    for asset in ("client-portal", "marketing-site"):
        assert findings(baseline, "A05-XSS-REFLECT", asset) == {}
        assert coverage(baseline, "A05-XSS-REFLECT", asset) == "ran"


def test_ssti_runs_on_portal_but_finds_nothing(baseline: Report) -> None:
    # Juice Shop disables its SSTI sink on container environments, so the arithmetic marker
    # is never evaluated. The active check still runs against the scanner's own profile.
    assert findings(baseline, "A05-SSTI", "client-portal") == {}
    assert coverage(baseline, "A05-SSTI", "client-portal") == "ran"


def test_ssti_skipped_on_non_juice_shop(baseline: Report) -> None:
    assert coverage(baseline, "A05-SSTI", "marketing-site") == "skipped"
