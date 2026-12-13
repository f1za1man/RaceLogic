"""RaceLogic Module 1: scope guard.

A safety control that refuses any request to a host that is not in the
authorised allowlist taken from the target config."""
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when a request targets a host outside the authorised scope."""


class ScopeGuard:
    def __init__(self, allowed_hosts: list[str]):
        self.allowed = {h.lower() for h in allowed_hosts}

    def check(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if host not in self.allowed:
            raise ScopeError(
                f"Blocked: {host!r} is not in authorised scope {sorted(self.allowed)}"
            )
