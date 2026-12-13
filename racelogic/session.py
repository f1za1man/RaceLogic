"""RaceLogic Module 3: authentication / session handling.

Logs in to the target once and returns the headers that authenticate every
attack request. Supports bearer-token login and a no-auth mode."""
from __future__ import annotations

import httpx

from racelogic.config import Config

TOKEN_KEYS = ("token", "access_token", "jwt")


def extract_token(data: dict) -> str:
    """Pull a token out of a login JSON response, trying common shapes.

    Handles the Juice Shop shape {"authentication": {"token": ...}} as well
    as flat shapes like {"access_token": ...}."""
    if isinstance(data.get("authentication"), dict):
        inner = data["authentication"]
        for k in TOKEN_KEYS:
            if isinstance(inner.get(k), str):
                return inner[k]
    for k in TOKEN_KEYS:
        if isinstance(data.get(k), str):
            return data[k]
    raise ValueError(f"no token found in login response keys={list(data)}")


def authenticate(cfg: Config, client: httpx.Client | None = None) -> dict[str, str]:
    """Return the auth headers to attach to every attack request."""
    auth = cfg.auth
    if auth.type == "none":
        return {}
    if auth.type != "bearer":
        raise ValueError(f"unsupported auth type: {auth.type!r}")
    if not auth.login_url:
        raise ValueError("bearer auth requires a login_url in the config")

    owns = client is None
    client = client or httpx.Client(timeout=10.0)
    try:
        resp = client.post(
            auth.login_url,
            json={"email": auth.username, "password": auth.password},
        )
        resp.raise_for_status()
        return {"Authorization": f"Bearer {extract_token(resp.json())}"}
    finally:
        if owns:
            client.close()
