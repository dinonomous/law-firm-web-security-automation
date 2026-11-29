import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_portal_security_events_leave_no_trace(baseline: Report) -> None:
    # Juice Shop does not log a correlatable entry for the probed security events.
    found = findings(baseline, "A09-LOG-SIGNAL", "client-portal")
    assert "(log-signal)" in found
    f = found["(log-signal)"]
    assert f["confidence"] == "firm"
    assert "auth-failure" in f["signal"]


def test_marketing_access_log_observes_probes(baseline: Report) -> None:
    # nginx access-logs every request, so each probe leaves a trace: no logging-gap finding.
    assert findings(baseline, "A09-LOG-SIGNAL", "marketing-site") == {}
    assert coverage(baseline, "A09-LOG-SIGNAL", "marketing-site") == "ran"
