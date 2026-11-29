from collections.abc import Callable
from datetime import date
from typing import Any

import pytest

from sentinel.config import Asset, Authorization


@pytest.fixture
def make_asset() -> Callable[..., Asset]:
    def make(**overrides: Any) -> Asset:
        fields: dict[str, Any] = {
            "name": "client-portal",
            "url": "http://portal.test",
            "owner": "test owner",
            "criticality": "high",
            "data_sensitivity": "privileged",
            "authorization": Authorization(
                reference="TEST-1", approver="tester", expires=date(2099, 1, 1)
            ),
            "rate_limit_rps": 50,
            "request_budget": 100,
            "login_path": "/rest/user/login",
            "register_path": "/api/Users",
            "self_register": True,
            "allow_active": True,
        }
        return Asset(**fields | overrides)

    return make
