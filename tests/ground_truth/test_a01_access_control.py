import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_portal_access_matrix_bfla(baseline: Report) -> None:
    found = findings(baseline, "A01-ACCESS-MATRIX", "client-portal")
    # Both admin-only list endpoints are reachable by a plain customer; the admin
    # order overview (negative control in access_matrix.toml) is not reported.
    assert set(found) == {"/api/Users", "/rest/user/authentication-details"}
    assert "/rest/order-history/orders" not in found
    assert {f["confidence"] for f in found.values()} == {"certain"}
    assert {f["severity"] for f in found.values()} == {"High"}


def test_portal_idor_basket(baseline: Report) -> None:
    found = findings(baseline, "A01-IDOR", "client-portal")
    assert set(found) == {"/rest/basket/{id}"}
    assert found["/rest/basket/{id}"]["confidence"] == "certain"


def test_portal_mass_assign_is_critical(baseline: Report) -> None:
    found = findings(baseline, "A01-MASS-ASSIGN", "client-portal")
    assert set(found) == {"role"}
    assert found["role"]["severity"] == "Critical"
    assert found["role"]["confidence"] == "certain"


def test_portal_cors_wildcard(baseline: Report) -> None:
    found = findings(baseline, "A01-CORS", "client-portal")
    assert set(found) == {"/"}
    # Juice Shop sends ACAO:* without credentials: reported, but honestly rated Low.
    assert found["/"]["severity"] == "Low"
    assert found["/"]["confidence"] == "certain"


def test_marketing_has_no_cors_finding_but_check_ran(baseline: Report) -> None:
    # The marketing nginx sets no CORS header: a clean negative control.
    assert findings(baseline, "A01-CORS", "marketing-site") == {}
    assert coverage(baseline, "A01-CORS", "marketing-site") == "ran"
    # The access matrix has no entries for the generic marketing profile.
    assert findings(baseline, "A01-ACCESS-MATRIX", "marketing-site") == {}
    assert coverage(baseline, "A01-ACCESS-MATRIX", "marketing-site") == "ran"


def test_marketing_skips_identity_and_profile_bound_checks(baseline: Report) -> None:
    # No login on the marketing site, and these checks bind to the juice-shop profile.
    for check_id in ("A01-IDOR", "A01-MASS-ASSIGN"):
        assert coverage(baseline, check_id, "marketing-site") == "skipped"
