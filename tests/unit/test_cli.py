from pathlib import Path

import pytest

from sentinel.cli import main

SCOPE = Path(__file__).parents[2] / "config" / "scope.toml"


def _run(tmp_path: Path, scope_text: str, *extra: str) -> int:
    config = tmp_path / "scope.toml"
    config.write_text(scope_text)
    state = str(tmp_path / "state.json")
    return main(["scan", "--config", str(config), "--state", state, "--out", str(tmp_path), *extra])


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("expires = 2027-12-31", "expires = 2020-01-01"),
        ('"http://localhost:3000"', '"http://localhost:3000@evil.example"'),
        ('reference = "LOCAL-LAB-001"', 'reference = ""'),
    ],
)
def test_refusals_exit_2_before_any_request(tmp_path: Path, old: str, new: str) -> None:
    assert _run(tmp_path, SCOPE.read_text().replace(old, new, 1)) == 2
    assert not (tmp_path / "report.json").exists()


def test_unknown_check_id_exits_2(tmp_path: Path) -> None:
    assert _run(tmp_path, SCOPE.read_text(), "--checks", "A99-NOPE") == 2


def test_corrupt_state_exits_2(tmp_path: Path) -> None:
    (tmp_path / "state.json").write_text("{not json")
    assert _run(tmp_path, SCOPE.read_text()) == 2
