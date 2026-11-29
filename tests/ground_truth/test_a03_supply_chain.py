import pytest

from .conftest import Report, coverage, findings

pytestmark = pytest.mark.ground_truth


def test_marketing_finds_vulnerable_jquery(baseline: Report) -> None:
    found = findings(baseline, "A03-COMPONENTS", "marketing-site")
    assert "jquery@1.12.4" in found
    f = found["jquery@1.12.4"]
    assert f["confidence"] == "firm"  # inferred from a URL, never Certain
    assert "CVE-2019-11358" in f["signal"]


def test_portal_has_no_url_parsable_components(baseline: Report) -> None:
    # Juice Shop serves hashed, unversioned webpack bundles: nothing to map from a URL.
    assert findings(baseline, "A03-COMPONENTS", "client-portal") == {}
    assert coverage(baseline, "A03-COMPONENTS", "client-portal") == "ran"
