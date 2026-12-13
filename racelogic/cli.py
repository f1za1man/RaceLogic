"""RaceLogic Module 7: command-line interface.

Usage:  python -m racelogic.cli targets/coupon.toml --out results.json
"""
from __future__ import annotations

import click

from racelogic.config import load_config
from racelogic.resultset import save_resultsets
from racelogic.engine import run_engine


@click.command()
@click.argument("target_file")
@click.option("--out", "out_path", default="results.json",
              help="where to write the ResultSets")
def main(target_file: str, out_path: str) -> None:
    cfg = load_config(target_file)
    click.echo(f"Target: {cfg.target.name}  ({cfg.full_url})")
    click.echo(f"Running 3 modes x {cfg.attack.runs} runs x "
               f"{cfg.attack.concurrency} requests each...")
    results = run_engine(cfg)
    save_resultsets(results, out_path)
    click.echo(f"Wrote {len(results)} ResultSets to {out_path}")


if __name__ == "__main__":
    main()
