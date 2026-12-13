"""RaceLogic ResultSet schema v1.0 -- the frozen contract between the
request engine (Fiza) and the detection oracles (Marwah)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

Mode = Literal["sequential", "naive", "single_packet"]
FlawClass = Literal["coupon", "stock", "wallet", "idempotency"]


class ResponseRecord(BaseModel):
    request_index: int            # which request in the batch, 0..N-1
    status: int                   # HTTP status code
    headers: dict[str, str] = {}  # response headers (some signals live here)
    body: str                     # response body (truncate very large bodies)
    latency_ms: float             # send to first byte
    sent_offset_ms: float         # final byte flush time, relative to batch start
    error: str | None = None      # set if the request failed to complete


class ResultSet(BaseModel):
    schema_version: str = "1.0"
    target: str                   # endpoint under test
    flaw_class: FlawClass
    mode: Mode
    concurrency: int              # N requests in this batch
    run_id: int                   # which of the 10 repeats, 0..9
    responses: list[ResponseRecord]


def save_resultsets(resultsets: list[ResultSet], path: str | Path) -> None:
    """Engine side: write the list of ResultSets (e.g. 30 per endpoint) to disk."""
    data = [rs.model_dump() for rs in resultsets]
    Path(path).write_text(json.dumps(data, indent=2))


def load_resultsets(path: str | Path) -> list[ResultSet]:
    """Detection side: read them back for the oracles to judge."""
    data = json.loads(Path(path).read_text())
    return [ResultSet.model_validate(item) for item in data]
