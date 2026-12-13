"""RaceLogic Module 6: synchronized-release attack engine (the race-only mode).

Opens N separate connections, writes each request except its final byte,
and then releases all the final bytes together with Nagle's algorithm
disabled. This removes almost all of the jitter that spreads naive
concurrent requests apart, so a server-side race window that a lock would
normally cover can be hit.

This is HTTP/1.1 last-byte synchronization, the practical form of
PortSwigger's single-packet attack for HTTP/1.1 targets such as the local
lab apps. The HTTP/2 single-packet variant applies the same idea within one
connection and can be added for h2 targets."""
from __future__ import annotations

import socket
import time
from urllib.parse import urlparse

from racelogic.config import Config
from racelogic.request_model import build_batch, AttackRequest
from racelogic.resultset import ResultSet, ResponseRecord
from racelogic.scope import ScopeGuard


def _raw_request_bytes(req: AttackRequest, host_header: str) -> bytes:
    path = urlparse(req.url).path or "/"
    lines = [f"{req.method} {path} HTTP/1.1", f"Host: {host_header}", "Connection: close"]
    for k, v in req.headers.items():
        lines.append(f"{k}: {v}")
    body = req.body.encode()
    lines.append(f"Content-Length: {len(body)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode()
    return head + body


def _parse_response(raw: bytes) -> tuple[int, str]:
    if not raw:
        return 0, ""
    head, _, body = raw.partition(b"\r\n\r\n")
    first = head.split(b"\r\n", 1)[0].decode(errors="replace")
    parts = first.split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, body.decode(errors="replace")


def run_single_packet(cfg: Config, run_id: int = 0,
                      extra_headers: dict[str, str] | None = None) -> ResultSet:
    guard = ScopeGuard(cfg.scope.allowed_hosts)
    guard.check(cfg.full_url)

    parsed = urlparse(cfg.full_url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host_header = host if port in (80, 443) else f"{host}:{port}"
    batch = build_batch(cfg, extra_headers)

    # 1. open every connection and send each request EXCEPT its final byte
    socks, payloads = [], []
    for req in batch:
        data = _raw_request_bytes(req, host_header)
        s = socket.create_connection((host, port), timeout=10.0)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # don't buffer the final byte
        s.sendall(data[:-1])                                     # withhold the final byte
        socks.append(s)
        payloads.append(data)

    # 2. release all the final bytes as close together as possible
    batch_start = time.perf_counter()
    offsets = []
    for s, data in zip(socks, payloads):
        offsets.append(round((time.perf_counter() - batch_start) * 1000, 3))
        s.sendall(data[-1:])

    # 3. read the responses
    responses: list[ResponseRecord] = []
    for i, s in enumerate(socks):
        try:
            raw = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                raw += chunk
            status, bdy = _parse_response(raw)
            responses.append(ResponseRecord(request_index=i, status=status, body=bdy,
                latency_ms=0.0, sent_offset_ms=offsets[i]))
        except Exception as e:
            responses.append(ResponseRecord(request_index=i, status=0, body="",
                latency_ms=0.0, sent_offset_ms=offsets[i], error=str(e)))
        finally:
            s.close()

    return ResultSet(target=cfg.full_url, flaw_class=cfg.target.flaw_class,
        mode="single_packet", concurrency=cfg.attack.concurrency,
        run_id=run_id, responses=responses)
