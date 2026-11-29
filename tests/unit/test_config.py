from datetime import date
from pathlib import Path

import pytest

from sentinel.config import ConfigError, load

SCOPE = Path(__file__).parents[2] / "config" / "scope.toml"
TODAY = date(2026, 11, 29)


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "scope.toml"
    path.write_text(text)
    return path


def test_lab_scope_loads() -> None:
    config = load(SCOPE, TODAY)
    portal, marketing = config.assets
    assert (portal.name, portal.url, portal.criticality) == (
        "client-portal",
        "http://localhost:3000",
        "high",
    )
    assert (marketing.criticality, marketing.data_sensitivity) == ("low", "public")
    assert (portal.default_accounts, marketing.default_accounts) == (["admin@juice-sh.op"], [])


def test_expired_authorization_refused() -> None:
    with pytest.raises(ConfigError, match="expired"):
        load(SCOPE, date(2028, 1, 1))


def test_expiry_day_is_still_valid() -> None:
    load(SCOPE, date(2027, 12, 31))


def test_missing_authorization_refused(tmp_path: Path) -> None:
    text = SCOPE.read_text()
    first = text.index("[assets.authorization]")
    end = text.index("[[assets]]", first)
    with pytest.raises(ConfigError, match="authorization"):
        load(_write(tmp_path, text[:first] + text[end:]), TODAY)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://localhost:3000@evil.example",
        "http://localhost:3000/admin",
        "http://localhost:3000/?q=1",
        "ftp://localhost:3000",
    ],
)
def test_asset_url_must_be_bare_origin(tmp_path: Path, bad_url: str) -> None:
    text = SCOPE.read_text().replace('"http://localhost:3000"', f'"{bad_url}"')
    with pytest.raises(ConfigError):
        load(_write(tmp_path, text), TODAY)


def test_unknown_criticality_refused(tmp_path: Path) -> None:
    text = SCOPE.read_text().replace('criticality = "high"', 'criticality = "extreme"')
    with pytest.raises(ConfigError, match="criticality"):
        load(_write(tmp_path, text), TODAY)


def test_missing_file_and_bad_toml_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load(tmp_path / "nope.toml", TODAY)
    with pytest.raises(ConfigError):
        load(_write(tmp_path, "assets = ["), TODAY)
