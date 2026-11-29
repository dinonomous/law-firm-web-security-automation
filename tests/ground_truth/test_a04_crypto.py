import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_portal_token_exposes_password_claim(baseline: Report) -> None:
    found = findings(baseline, "A04-TOKEN", "client-portal")
    assert "claims" in found
    claim = found["claims"]
    assert claim["confidence"] == "certain"
    assert "password" in claim["signal"]
    # Algorithm is RS256, so the alg=none candidate must stay silent (in-target negative).
    assert "algorithm" not in found


def test_portal_sensitive_data_leaks_password_hash(baseline: Report) -> None:
    found = findings(baseline, "A04-SENSITIVE-DATA", "client-portal")
    # /rest/memories returns a seeded user's stored password hash to any caller.
    assert "/rest/memories" in found
    assert "password" in found["/rest/memories"]["signal"]
    assert found["/rest/memories"]["severity"] == "High"
    # Reachable anonymously, so it keeps the PR:N vector (8.7) rather than falling back to PR:L.
    assert found["/rest/memories"]["cvss"]["score"] == 8.7
    # /rest/2fa/status returns a fresh enrolment secret each call: a per-request value, not a
    # stored leak, so the two-GET stable-value check must not report it.
    assert "/rest/2fa/status" not in found
    # The masked password on authentication-details must never be flagged (only its deluxe token).
    if "/rest/user/authentication-details" in found:
        assert "password" not in found["/rest/user/authentication-details"]["signal"]


def test_marketing_has_no_token_surface(baseline: Report) -> None:
    # No login on the static marketing site, so both A04 checks skip (needs customer_a).
    assert findings(baseline, "A04-TOKEN", "marketing-site") == {}
    assert coverage(baseline, "A04-TOKEN", "marketing-site") == "skipped"
    assert coverage(baseline, "A04-SENSITIVE-DATA", "marketing-site") == "skipped"
