"""Test identities by role. Credentials and tokens never leave this module except as headers."""

import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from sentinel.config import Asset

CUSTOMERS = ("customer_a", "customer_b")
ROLES = ("anonymous", *CUSTOMERS, "admin")


@dataclass(frozen=True)
class Identity:
    role: str
    token: str | None = field(default=None, repr=False)
    # Values checks may reference by role at replay time, e.g. {{customer_b.basket_id}}.
    attrs: Mapping[str, str] = field(default_factory=dict)


class Unavailable(Exception):
    """A role could not be provisioned. The message never contains credentials."""


def auth_headers(identity: Identity) -> dict[str, str]:
    if identity.token is None:
        return {}
    # The portal accepts either; send both so checks see what a browser session sees.
    return {"Authorization": f"Bearer {identity.token}", "Cookie": f"token={identity.token}"}


def provision(
    client: httpx.Client, asset: Asset, run_id: str, env: Mapping[str, str] = os.environ
) -> tuple[dict[str, Identity], dict[str, str]]:
    """Return the identities that logged in, and the reason for each role that did not."""
    identities = {"anonymous": Identity("anonymous")}
    unavailable: dict[str, str] = {}
    for role in ROLES[1:]:
        try:
            identities[role] = _provision(client, asset, run_id, role, env)
        except Unavailable as e:
            unavailable[role] = str(e)
    return identities, unavailable


def _provision(
    client: httpx.Client, asset: Asset, run_id: str, role: str, env: Mapping[str, str]
) -> Identity:
    if asset.login_path is None:
        raise Unavailable("asset has no login")
    if asset.self_register and asset.register_path and role in CUSTOMERS:
        # Fresh credentials every run: the lab database resets on restart.
        email = f"sentinel-{role.replace('_', '-')}-{run_id}@sentinel.test".lower()
        password = secrets.token_urlsafe(18)
        # Juice Shop's registration contract, the only self-registering profile so far.
        _post_json(
            client,
            asset.register_path,
            {
                "email": email,
                "password": password,
                "passwordRepeat": password,
                "securityQuestion": {"id": 1},
                "securityAnswer": secrets.token_urlsafe(8),
            },
            "registration",
        )
        return _login(client, asset.login_path, role, email, password)
    if asset.credentials_env is None:
        raise Unavailable("asset has no credentials_env")
    variable = f"{asset.credentials_env}_{role.upper()}"
    env_email, env_password = env.get(f"{variable}_EMAIL"), env.get(f"{variable}_PASSWORD")
    if not (env_email and env_password):
        raise Unavailable(f"no credentials in {variable}_EMAIL / {variable}_PASSWORD")
    return _login(client, asset.login_path, role, env_email, env_password)


def _login(client: httpx.Client, path: str, role: str, email: str, password: str) -> Identity:
    data = _post_json(client, path, {"email": email, "password": password}, "login")
    auth = data.get("authentication")
    if not isinstance(auth, dict) or not isinstance(auth.get("token"), str):
        raise Unavailable("login response carried no token")
    attrs = {"email": email}
    if auth.get("bid") is not None:
        attrs["basket_id"] = str(auth["bid"])
    return Identity(role, auth["token"], attrs)


def _post_json(client: httpx.Client, path: str, body: object, step: str) -> dict[str, Any]:
    try:
        response = client.post(path, json=body)
        data = response.json() if response.is_success else None
    except (httpx.HTTPError, ValueError) as e:
        raise Unavailable(f"{step} failed: {type(e).__name__}") from e
    if not isinstance(data, dict):
        raise Unavailable(f"{step} failed: HTTP {response.status_code}")
    return data
