"""Technical severity from the check's CVSS 4.0 vector; business priority from asset context."""

from typing import Literal, cast

from cvss import CVSS4
from pydantic import BaseModel

from sentinel.config import Asset, Scoring

Severity = Literal["None", "Low", "Medium", "High", "Critical"]
# The bands the exec summary recommends acting on now and that can raise an alert.
URGENT = ("P1", "P2")


class Priority(BaseModel):
    score: float
    band: str
    factors: dict[str, float]


def cvss(vector: str) -> tuple[float, Severity]:
    """CVSS 4.0 base score and qualitative rating."""
    result = CVSS4(vector)
    return float(result.base_score), cast(Severity, result.severity)


def priority(cvss_score: float, asset: Asset, scoring: Scoring) -> Priority:
    criticality = scoring.criticality[asset.criticality]
    sensitivity = scoring.sensitivity[asset.data_sensitivity]
    value = round(cvss_score * criticality * sensitivity, 1)
    floors = sorted(scoring.bands.items(), key=lambda band: band[1], reverse=True)
    return Priority(
        score=value,
        band=next(name for name, floor in floors if value >= floor),
        factors={"cvss": cvss_score, "criticality": criticality, "sensitivity": sensitivity},
    )
