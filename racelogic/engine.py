"""RaceLogic engine orchestrator."""

from __future__ import annotations

import httpx

from racelogic.config import Config
from racelogic.session import authenticate
from racelogic.resultset import ResultSet
from racelogic.modes.sequential import run_sequential
from racelogic.modes.naive import run_naive
from racelogic.modes.single_packet import run_single_packet

MODES = {
    "sequential": run_sequential,
    "naive": run_naive,
    "single_packet": run_single_packet,
}


def reset_target(cfg: Config) -> None:
    endpoint = cfg.attack.reset_endpoint

    if not endpoint:
        return

    url = cfg.target.base_url.rstrip("/") + "/" + endpoint.lstrip("/")

    response = httpx.post(url, timeout=10)
    response.raise_for_status()


def run_engine(cfg: Config) -> list[ResultSet]:
    headers = authenticate(cfg)
    results: list[ResultSet] = []

    for mode_name, runner in MODES.items():
        for run_id in range(cfg.attack.runs):
            reset_target(cfg)
            result = runner(
                cfg,
                run_id=run_id,
                extra_headers=headers,
            )
            results.append(result)

    return results
