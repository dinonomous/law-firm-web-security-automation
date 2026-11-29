import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_portal_must_find_one_finding_per_prefix(baseline: Report) -> None:
    found = findings(baseline, "A10-ERROR-HANDLING", "client-portal")
    assert set(found) == {"/api/*", "/rest/*"}
    for finding in found.values():
        assert finding["confidence"] == "certain"
        assert "Express" in finding["signal"]


def test_marketing_must_not_find(baseline: Report) -> None:
    # nginx's 404/405 pages carry a version banner but no stack: not an A10 finding.
    assert findings(baseline, "A10-ERROR-HANDLING", "marketing-site") == {}
    assert coverage(baseline, "A10-ERROR-HANDLING", "marketing-site") == "ran"
