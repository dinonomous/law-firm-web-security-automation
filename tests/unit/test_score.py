from collections.abc import Callable
from datetime import date
from pathlib import Path

import pytest

from sentinel.config import Asset, load
from sentinel.findings import score

SCORING = load(Path(__file__).parents[2] / "config" / "scope.toml", date(2026, 1, 1)).scoring


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        # FIRST CVSS v4.0 reference values (spec examples / official calculator).
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", (9.3, "Critical")),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", (10.0, "Critical")),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", (0.0, "None")),
    ],
)
def test_cvss4_reference_scores(vector: str, expected: tuple[float, str]) -> None:
    assert score.cvss(vector) == expected


def test_same_check_ranks_portal_above_marketing(make_asset: Callable[..., Asset]) -> None:
    portal = make_asset(criticality="high", data_sensitivity="privileged")
    marketing = make_asset(criticality="low", data_sensitivity="public")
    on_portal = score.priority(6.9, portal, SCORING)
    on_marketing = score.priority(6.9, marketing, SCORING)
    assert on_portal.score > on_marketing.score
    assert (on_portal.score, on_portal.band) == (6.9, "P2")
    assert (on_marketing.score, on_marketing.band) == (3.9, "P3")
    assert on_marketing.factors == {"cvss": 6.9, "criticality": 0.7, "sensitivity": 0.8}


@pytest.mark.parametrize(
    ("cvss_score", "band"), [(10.0, "P1"), (8.0, "P1"), (7.9, "P2"), (3.5, "P3"), (3.4, "P4")]
)
def test_priority_bands(make_asset: Callable[..., Asset], cvss_score: float, band: str) -> None:
    assert score.priority(cvss_score, make_asset(), SCORING).band == band
