"""Live tests against the docker-compose lab. Skipped when it is down, unless CI requires it."""

import json
import os
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sentinel.cli import main

SCOPE = Path(__file__).parents[2] / "config" / "scope.toml"
PORTS = (3000, 8080)

Report = dict[str, Any]


def _listening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except OSError:
        return False
    return True


@pytest.fixture(scope="session")
def scan(tmp_path_factory: pytest.TempPathFactory) -> Callable[[], Report]:
    """Run a full active scan; every call reuses the same state file (call 1 is the baseline)."""
    down = [p for p in PORTS if not _listening(p)]
    if down:
        message = f"lab targets not listening on {down}; run: docker compose up -d --wait"
        if os.environ.get("SENTINEL_REQUIRE_TARGETS") == "1":
            pytest.fail(message)
        pytest.skip(message)
    out = tmp_path_factory.mktemp("scan")

    def run() -> Report:
        args = ["scan", "--config", str(SCOPE), "--mode", "active"]
        assert main([*args, "--state", str(out / "state.json"), "--out", str(out)]) == 0
        report: Report = json.loads((out / "report.json").read_text())
        return report

    return run


@pytest.fixture(scope="session")
def baseline(scan: Callable[[], Report]) -> Report:
    return scan()


def findings(report: Report, check_id: str, asset: str) -> dict[str, Any]:
    """This run's findings for one check and asset, keyed by route or parameter."""
    return {
        f["location"]["parameter"] or f["location"]["route"]: f
        for f in report["findings"]
        if f["check_id"] == check_id and f["asset"] == asset
    }


def coverage(report: Report, check_id: str, asset: str) -> str:
    rows = [c for c in report["coverage"] if c["check_id"] == check_id and c["asset"] == asset]
    assert len(rows) == 1
    return str(rows[0]["status"])
