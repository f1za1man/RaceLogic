"""RaceLogic Module 7: orchestrator.

Ties the whole engine together: authenticate once, then run all three timing
modes (sequential, naive, single_packet), each repeated `runs` times. Returns
the full list of ResultSets -- 3 modes x runs per endpoint -- for the
detection side to judge."""
from __future__ import annotations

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


def run_engine(cfg: Config) -> list[ResultSet]:
    headers = authenticate(cfg)
    results: list[ResultSet] = []
    for mode_name, runner in MODES.items():
        for run_id in range(cfg.attack.runs):
            results.append(runner(cfg, run_id=run_id, extra_headers=headers))
    return results
