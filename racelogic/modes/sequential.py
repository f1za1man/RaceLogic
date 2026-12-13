"""RaceLogic Module 4: sequential runner.

Sends the N requests of a batch one after another and records each response
as a ResultSet with mode='sequential'. This is the baseline timing mode:
because the requests are spread out in time, a server-side lock will almost
always hold, so this mode should report an endpoint as safe."""
from __future__ import annotations

import time

import httpx

from racelogic.config import Config
from racelogic.request_model import build_batch
from racelogic.resultset import ResultSet, ResponseRecord
from racelogic.scope import ScopeGuard


def run_sequential(cfg: Config, run_id: int = 0,
                   extra_headers: dict[str, str] | None = None) -> ResultSet:
    guard = ScopeGuard(cfg.scope.allowed_hosts)
    guard.check(cfg.full_url)                 # safety: never leave the allowlist

    batch = build_batch(cfg, extra_headers)
    responses: list[ResponseRecord] = []

    with httpx.Client(timeout=10.0) as client:
        batch_start = time.perf_counter()
        for i, req in enumerate(batch):
            t0 = time.perf_counter()
            offset = round((t0 - batch_start) * 1000, 2)
            try:
                resp = client.request(req.method, req.url,
                                      headers=req.headers, content=req.body)
                latency = round((time.perf_counter() - t0) * 1000, 2)
                responses.append(ResponseRecord(
                    request_index=i, status=resp.status_code,
                    headers=dict(resp.headers), body=resp.text,
                    latency_ms=latency, sent_offset_ms=offset))
            except Exception as e:
                responses.append(ResponseRecord(
                    request_index=i, status=0, body="",
                    latency_ms=0.0, sent_offset_ms=offset, error=str(e)))

    return ResultSet(
        target=cfg.full_url, flaw_class=cfg.target.flaw_class,
        mode="sequential", concurrency=cfg.attack.concurrency,
        run_id=run_id, responses=responses)
