import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth

CHECKS = ("A07-RATE-LIMIT", "A07-USER-ENUM", "A07-SESSION", "A07-WEAK-PASSWORD")


def test_portal_rate_limit_absent(baseline: Report) -> None:
    found = findings(baseline, "A07-RATE-LIMIT", "client-portal")
    assert found["/rest/user/login"]["confidence"] == "firm"


def test_portal_user_enumeration_via_registration(baseline: Report) -> None:
    found = findings(baseline, "A07-USER-ENUM", "client-portal")
    assert found["email"]["confidence"] == "certain"
    assert "existence" in found["email"]["signal"]
    # The login flow is the verified-identical negative control.
    rows = [
        c
        for c in baseline["coverage"]
        if c["check_id"] == "A07-USER-ENUM" and c["asset"] == "client-portal"
    ]
    assert "does not leak" in rows[0]["detail"]


def test_portal_session_token_never_expires(baseline: Report) -> None:
    found = findings(baseline, "A07-SESSION", "client-portal")
    assert "exp" in found["/rest/user/login"]["signal"]
    assert found["/rest/user/login"]["confidence"] == "firm"


def test_portal_weak_password_accepted(baseline: Report) -> None:
    found = findings(baseline, "A07-WEAK-PASSWORD", "client-portal")
    assert found["password"]["confidence"] == "certain"


def test_marketing_skips_every_a07_check(baseline: Report) -> None:
    for check_id in CHECKS:
        assert findings(baseline, check_id, "marketing-site") == {}
        assert coverage(baseline, check_id, "marketing-site") == "skipped"
