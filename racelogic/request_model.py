"""RaceLogic Module 2: the normalized request model.

A single AttackRequest object describes one HTTP request. All three timing
modes (sequential, naive, single-packet) consume this same object, so they
stay consistent and only differ in how they send it."""
from __future__ import annotations

from dataclasses import dataclass, field

from racelogic.config import Config


@dataclass
class AttackRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""

    def with_header(self, key: str, value: str) -> "AttackRequest":
        """Return a copy with one extra header (e.g. an auth token)."""
        merged = dict(self.headers)
        merged[key] = value
        return AttackRequest(self.method, self.url, merged, self.body)


def build_request(cfg: Config, extra_headers: dict[str, str] | None = None) -> AttackRequest:
    """Build the single attack request described by the target config."""
    headers: dict[str, str] = dict(cfg.attack.headers)
    if cfg.attack.body:
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)
    return AttackRequest(
        method=cfg.attack.method,
        url=cfg.full_url,
        headers=headers,
        body=cfg.attack.body,
    )


def build_batch(cfg: Config, extra_headers: dict[str, str] | None = None) -> list[AttackRequest]:
    """Build N identical requests for one attack batch (N = concurrency)."""
    req = build_request(cfg, extra_headers)
    return [req for _ in range(cfg.attack.concurrency)]
