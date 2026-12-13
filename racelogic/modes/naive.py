"""RaceLogic Module 5: naive concurrency runner.

Fires the N requests of a batch at once on separate threads, each on its own
connection. This mimics how existing business-logic scanners test for races.
Network jitter spreads the arrivals apart by milliseconds, so an endpoint
with even a basic server-side lock usually survives this mode and is wrongly
reported as safe -- which is exactly the gap RaceLogic exposes."""
from __future__ import annotations

import time
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx

from racelogic.config import Config
from racelogic.request_model import build_batch
from racelogic.resultset import ResultSet, ResponseRecord
from racelogic.scope import ScopeGuard


def run_naive(cfg: Config, run_id: int = 0,
              extra_headers: dict[str, str] | None = None) -> ResultSet:
    guard = ScopeGuard(cfg.scope.allowed_hosts)
    guard.check(cfg.full_url)

    batch = build_batch(cfg, extra_headers)
    n = len(batch)
    barrier = threading.Barrier(n)            # line every thread up, then release
    batch_start = time.perf_counter()

    def send(i, req):
        barrier.wait()                        # all threads fire together
        t0 = time.perf_counter()
        offset = round((t0 - batch_start) * 1000, 2)
        try:
            with httpx.Client(timeout=10.0) as client:   # own connection per thread
                resp = client.request(req.method, req.url,
                                      headers=req.headers, content=req.body)
            latency = round((time.perf_counter() - t0) * 1000, 2)
            return ResponseRecord(request_index=i, status=resp.status_code,
                headers=dict(resp.headers), body=resp.text,
                latency_ms=latency, sent_offset_ms=offset)
        except Exception as e:
            return ResponseRecord(request_index=i, status=0, body="",
                latency_ms=0.0, sent_offset_ms=offset, error=str(e))

    with ThreadPoolExecutor(max_workers=n) as pool:
        futures = [pool.submit(send, i, req) for i, req in enumerate(batch)]
        responses = [f.result() for f in futures]

    responses.sort(key=lambda r: r.request_index)
    return ResultSet(target=cfg.full_url, flaw_class=cfg.target.flaw_class,
        mode="naive", concurrency=cfg.attack.concurrency,
        run_id=run_id, responses=responses)
