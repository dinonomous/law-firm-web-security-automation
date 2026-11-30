from collections.abc import Callable

import httpx
import pytest

from sentinel.checks.a03_supply_chain import (
    affected,
    components,
    supply_chain,
    vulnerable_component,
)
from sentinel.engine.registry import Context

JQUERY = (
    '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js"></script>'
)


def _resp(text: str) -> httpx.Response:
    return httpx.Response(200, text=text, request=httpx.Request("GET", "http://x.test/"))


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        (JQUERY, ("jquery", "1.12.4")),
        ('<script src="/vendor/bootstrap-3.4.1.min.js"></script>', ("bootstrap", "3.4.1")),
        ('<script src="https://unpkg.com/lodash@4.17.4/lodash.js"></script>', ("lodash", "4.17.4")),
    ],
)
def test_components_extracts_name_and_version(html: str, expected: tuple[str, str]) -> None:
    found = {(name, version) for name, version, _ in components(html)}
    assert expected in found


def test_components_ignores_unversioned_bundles() -> None:
    # Juice Shop ships hashed, unversioned bundle names: nothing to map.
    assert (
        components('<script src="/main.js"></script><script src="/runtime.js"></script>') == set()
    )


@pytest.mark.parametrize(
    ("version", "rng", "hit"),
    [
        ("1.12.4", {"introduced": "1.12.0", "fixed": "3.5.0", "last_affected": None}, True),
        (
            "3.5.0",
            {"introduced": "1.12.0", "fixed": "3.5.0", "last_affected": None},
            False,
        ),  # fixed is exclusive
        (
            "1.11.0",
            {"introduced": "1.12.0", "fixed": "3.5.0", "last_affected": None},
            False,
        ),  # below introduced
        ("1.12.4", {"introduced": "0", "fixed": None, "last_affected": "1.12.4"}, True),
        ("1.12.5", {"introduced": "0", "fixed": None, "last_affected": "1.12.4"}, False),
    ],
)
def test_affected_semver(version: str, rng: dict[str, str | None], hit: bool) -> None:
    assert affected(version, rng) is hit


def test_vulnerable_component_oracle_positive_and_negative() -> None:
    args = {"needle": "jquery/1.12.4"}
    assert vulnerable_component([_resp(JQUERY)], args) is not None
    assert vulnerable_component([_resp("<script src='/jquery/3.7.1/x.js'>")], args) is None


def test_supply_chain_flags_vulnerable_jquery(make_context: Callable[..., Context]) -> None:
    cands = list(supply_chain(make_context(lambda r: httpx.Response(200, text=JQUERY))))
    assert len(cands) == 1
    assert cands[0].location.parameter == "jquery@1.12.4"
    assert "CVE-" in cands[0].signal


def test_supply_chain_silent_on_patched_version(make_context: Callable[..., Context]) -> None:
    patched = (
        '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js"></script>'
    )
    assert list(supply_chain(make_context(lambda r: httpx.Response(200, text=patched)))) == []
