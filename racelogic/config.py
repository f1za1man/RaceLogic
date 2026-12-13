"""RaceLogic Module 1: target configuration loader.

Loads a TOML target definition and validates it with pydantic, so the
rest of the engine receives a clean, typed Config object."""
from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

FlawClass = Literal["coupon", "stock", "wallet", "idempotency"]


class TargetConfig(BaseModel):
    name: str
    base_url: str
    flaw_class: FlawClass


class ScopeConfig(BaseModel):
    allowed_hosts: list[str]


class AuthConfig(BaseModel):
    type: Literal["none", "bearer", "cookie"] = "none"
    login_url: str | None = None
    username: str | None = None
    password: str | None = None


class AttackConfig(BaseModel):
    endpoint: str
    method: str = "POST"
    concurrency: int = 20
    runs: int = 10
    body: str = ""
    headers: dict[str, str] = {}
    reset_endpoint: str | None = None

class Config(BaseModel):
    target: TargetConfig
    scope: ScopeConfig
    auth: AuthConfig = AuthConfig()
    attack: AttackConfig

    @property
    def full_url(self) -> str:
        return self.target.base_url.rstrip("/") + "/" + self.attack.endpoint.lstrip("/")


def load_config(path: str | Path) -> Config:
    with open(path, "rb") as f:
        data = tomllib.load(f)
    return Config(**data)
