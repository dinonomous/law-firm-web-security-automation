import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_portal_negative_quantity(baseline: Report) -> None:
    found = findings(baseline, "A06-NEGATIVE-QTY", "client-portal")
    assert set(found) == {"quantity"}
    assert found["quantity"]["severity"] == "High"
    assert found["quantity"]["confidence"] == "certain"


def test_portal_captcha_replay(baseline: Report) -> None:
    found = findings(baseline, "A06-CAPTCHA-REPLAY", "client-portal")
    assert set(found) == {"captcha"}
    # Missing anti-automation on feedback: proven reproducible, honestly rated Low.
    assert found["captcha"]["severity"] == "Low"
    assert found["captcha"]["confidence"] == "certain"


def test_marketing_skips_business_logic_checks(baseline: Report) -> None:
    # Both A06 checks bind to the juice-shop profile and need a write flow the mock site lacks.
    for check_id in ("A06-NEGATIVE-QTY", "A06-CAPTCHA-REPLAY"):
        assert coverage(baseline, check_id, "marketing-site") == "skipped"
        assert findings(baseline, check_id, "marketing-site") == {}
