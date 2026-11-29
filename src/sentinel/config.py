"""Load and validate config/scope.toml. Anything wrong here is a refusal to scan (exit 2)."""

import tomllib
from datetime import date
from pathlib import Path
from typing import Self

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator


class ConfigError(Exception):
    """Invalid, unauthorized or expired scope configuration."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Authorization(_Strict):
    reference: str = Field(min_length=1)
    approver: str = Field(min_length=1)
    expires: date


class Asset(_Strict):
    name: str = Field(pattern=r"^[a-z0-9-]+$")
    url: str
    owner: str = Field(min_length=1)
    criticality: str
    data_sensitivity: str
    authorization: Authorization
    rate_limit_rps: float = Field(gt=0, le=50)
    request_budget: int = Field(gt=0)
    allow_active: bool = False
    self_register: bool = False
    profile: str | None = None
    log_source: str | None = None
    login_path: str | None = None
    register_path: str | None = None
    # Env var prefix for pre-provisioned identities, e.g. "JS" reads JS_ADMIN_EMAIL.
    credentials_env: str | None = None
    # Vendor-default account names to try with built-in default passwords. Names only:
    # passwords never belong in this file.
    default_accounts: list[str] = []

    @field_validator("url")
    @classmethod
    def _origin_only(cls, value: str) -> str:
        try:
            url = httpx.URL(value)
        except httpx.InvalidURL as e:
            raise ValueError(str(e)) from e
        if url.scheme not in ("http", "https") or not url.host:
            raise ValueError("asset url must be an http(s) origin")
        if url.userinfo or url.raw_path not in (b"", b"/") or url.fragment:
            raise ValueError("asset url must be a bare origin (no userinfo, path, query)")
        return f"{url.scheme}://{url.netloc.decode()}"

    @model_validator(mode="after")
    def _register_needs_login(self) -> Self:
        if self.self_register and not (self.login_path and self.register_path):
            raise ValueError("self_register requires login_path and register_path")
        return self


class Scoring(_Strict):
    criticality: dict[str, float]
    sensitivity: dict[str, float]
    # Band name -> minimum priority score. Checked from the highest floor down.
    bands: dict[str, float]


class Config(_Strict):
    scoring: Scoring
    assets: list[Asset] = Field(min_length=1)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if min(self.scoring.bands.values(), default=1.0) != 0.0:
            raise ValueError("scoring.bands needs a lowest band with floor 0.0")
        names = [a.name for a in self.assets]
        if len(names) != len(set(names)):
            raise ValueError("asset names must be unique")
        for a in self.assets:
            if a.criticality not in self.scoring.criticality:
                raise ValueError(f"{a.name}: unknown criticality {a.criticality!r}")
            if a.data_sensitivity not in self.scoring.sensitivity:
                raise ValueError(f"{a.name}: unknown data_sensitivity {a.data_sensitivity!r}")
        return self


def load(path: Path, today: date) -> Config:
    try:
        config = Config.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
    except (OSError, tomllib.TOMLDecodeError, ValidationError) as e:
        raise ConfigError(f"{path}: {e}") from e
    for asset in config.assets:
        if asset.authorization.expires < today:
            raise ConfigError(
                f"{asset.name}: authorization {asset.authorization.reference} "
                f"expired on {asset.authorization.expires}"
            )
    return config
