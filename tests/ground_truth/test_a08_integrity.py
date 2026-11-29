import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_marketing_must_find_cdn_script_without_sri(baseline: Report) -> None:
    found = findings(baseline, "A08-SRI", "marketing-site")
    assert set(found) == {"/"}
    assert "cdnjs.cloudflare.com" in found["/"]["signal"]
    assert found["/"]["confidence"] == "certain"


def test_portal_root_has_no_sri_gap(baseline: Report) -> None:
    # Juice Shop's root only preconnects to Google Fonts (loads nothing), so no SRI finding.
    assert findings(baseline, "A08-SRI", "client-portal") == {}
    assert coverage(baseline, "A08-SRI", "client-portal") == "ran"


def test_portal_upload_accepts_disallowed_type(baseline: Report) -> None:
    found = findings(baseline, "A08-UPLOAD", "client-portal")
    assert found["type"]["confidence"] == "certain"
    assert "type is not validated" in found["type"]["signal"]


def test_marketing_has_no_upload_endpoint(baseline: Report) -> None:
    # A08-UPLOAD binds to the juice-shop profile, so it skips the marketing site.
    assert findings(baseline, "A08-UPLOAD", "marketing-site") == {}
    assert coverage(baseline, "A08-UPLOAD", "marketing-site") == "skipped"
