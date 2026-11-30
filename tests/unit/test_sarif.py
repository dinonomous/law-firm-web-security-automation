import json
from collections.abc import Callable
from pathlib import Path

from sentinel.findings.model import Cvss, Finding
from sentinel.output.sarif import sarif, write
from tests.unit.test_report import _report


def test_sarif_rules_results_and_fingerprints(
    tmp_path: Path, make_finding: Callable[..., Finding]
) -> None:
    weak = make_finding(id="a" * 64, cvss=Cvss(vector="v", score=2.3), severity="Low")
    strong = make_finding(id="b" * 64, cvss=Cvss(vector="v", score=6.9), severity="Medium")
    rep = _report([weak, strong])
    rep.untested = [make_finding(id="c" * 64, check_id="A10-ERROR-HANDLING")]
    rep.fixed = [make_finding(id="d" * 64)]
    log = sarif(rep)
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    # One check rating candidates differently: the rule carries the worst.
    assert rules["A02-HEADERS"]["properties"]["security-severity"] == "6.9"
    results = {r["partialFingerprints"]["sentinel/v1"]: r for r in run["results"]}
    # Open-but-untested stays in, so code scanning does not close it; fixed is left out.
    assert set(results) == {"a" * 64, "b" * 64, "c" * 64}
    assert results["a" * 64]["ruleId"] == "A02-HEADERS"
    assert results["a" * 64]["level"] == "note"
    assert results["b" * 64]["properties"]["security-severity"] == "6.9"
    location = results["a" * 64]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "config/scope.toml"
    write(tmp_path, rep)
    assert json.loads((tmp_path / "report.sarif").read_text()) == log
    assert "evidence" not in (tmp_path / "report.sarif").read_text()
