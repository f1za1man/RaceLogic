"""RaceLogic: integrated race-condition security scanner."""
from __future__ import annotations

import json
import html
from pathlib import Path
from datetime import datetime, timezone

import click

from racelogic.config import load_config
from racelogic.engine import run_engine
from racelogic.resultset import save_resultsets

from detection.coupon_oracle import analyze_coupon
from detection.wallet_oracle import analyze_wallet
from detection.stock_oracle import analyze_stock
from detection.idempotency_oracle import analyze_idempotency


ORACLES = {
    "coupon": analyze_coupon,
    "wallet": analyze_wallet,
    "stock": analyze_stock,
    "idempotency": analyze_idempotency,
}


def generate_reports(results, cfg, output_path):
    reports = []

    for result in results:
        oracle = ORACLES[result.flaw_class]
        report = oracle(result)
        reports.append(report)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    report_json = output.with_name(output.stem + "_report.json")
    report_html = output.with_name(output.stem + "_report.html")

    summary = {
        "tool": "RaceLogic",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target_name": cfg.target.name,
        "target_url": cfg.full_url,
        "flaw_class": cfg.target.flaw_class,
        "total_requests": sum(
            len(result.responses) for result in results
        ),
        "total_resultsets": len(results),
        "total_signals": sum(
            report["possible_vulnerability"] for report in reports
        ),
        "confirmed_vulnerabilities": sum(
            report.get("confirmed", False) for report in reports
        ),
        "interpretation": (
            "Detection signals require business-impact verification. "
            "A response-count signal alone does not confirm a race condition."
        ),
        "results": reports,
    }

    report_json.write_text(json.dumps(summary, indent=2))

    rows = ""
    for report in reports:
        rows += f"""
        <tr>
          <td>{html.escape(report['mode'])}</td>
          <td>{report['run_id']}</td>
          <td>{report['total_requests']}</td>
          <td>{report.get('successful_coupon_applications',
                         report.get('successful_withdrawals',
                         report.get('successful_purchases',
                         report.get('processed_payments', 'N/A'))))}</td>
          <td>{'SIGNAL' if report['possible_vulnerability'] else 'NONE'}</td>
        </tr>
        """

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RaceLogic Scan Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 35px; color: #222; }}
h1 {{ color: #183153; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
th, td {{ padding: 12px; border: 1px solid #ddd; text-align: left; }}
th {{ background: #183153; color: white; }}
tr:nth-child(even) {{ background: #f2f2f2; }}
.note {{ margin-top: 25px; padding: 15px; background: #f2f2f2; }}
</style>
</head>
<body>
<h1>RaceLogic — Scan Report</h1>
<p>Target: {html.escape(cfg.target.name)}</p>
<p>Endpoint: {html.escape(cfg.full_url)}</p>
<p>Flaw class: {html.escape(cfg.target.flaw_class)}</p>
<p>Generated: {summary['generated_at']}</p>

<h2>Summary</h2>
<p>Total requests: {summary['total_requests']}</p>
<p>ResultSets: {summary['total_resultsets']}</p>
<p>Detection signals: {summary['total_signals']}</p>
<p>Confirmed vulnerabilities: {summary['confirmed_vulnerabilities']}</p>

<h2>Mode results</h2>
<table>
<tr>
<th>Mode</th><th>Run</th><th>Requests</th>
<th>Successful operations</th><th>Detection</th>
</tr>
{rows}
</table>

<div class="note">
<strong>Important:</strong>
A detection signal is not proof of a vulnerability.
Business impact must be verified independently.
The single_packet mode uses the synchronization implementation
currently provided by the engine.
</div>
</body>
</html>
"""

    report_html.write_text(page)

    return summary, report_json, report_html


@click.command()
@click.argument("target_file")
@click.option(
    "--out",
    "out_path",
    default="results.json",
    help="Path for raw ResultSets",
)
def main(target_file: str, out_path: str) -> None:
    cfg = load_config(target_file)

    click.echo("\n====================================")
    click.echo("       RaceLogic Security Scanner")
    click.echo("====================================")
    click.echo(f"Target:      {cfg.target.name}")
    click.echo(f"Endpoint:    {cfg.full_url}")
    click.echo(f"Flaw class:  {cfg.target.flaw_class}")
    click.echo(f"Concurrency: {cfg.attack.concurrency}")
    click.echo(f"Runs:        {cfg.attack.runs}")
    click.echo("------------------------------------")

    click.echo("[1/4] Authenticating and running scan...")

    results = run_engine(cfg)
    save_resultsets(results, out_path)

    click.echo("[2/4] Analyzing responses with detection oracle...")

    click.echo("[3/4] Calculating scan summary...")

    summary, report_json, report_html = generate_reports(
        results, cfg, out_path
    )

    click.echo("[4/4] Generating reports...")

    click.echo("\n============== SCAN RESULTS ==============")
    click.echo(f"Requests processed:       {summary['total_requests']}")
    click.echo(f"ResultSets:                {summary['total_resultsets']}")
    click.echo(f"Detection signals:         {summary['total_signals']}")
    click.echo(
        f"Confirmed vulnerabilities: {summary['confirmed_vulnerabilities']}"
    )
    click.echo("------------------------------------------")
    click.echo(f"Raw results:  {out_path}")
    click.echo(f"JSON report:  {report_json}")
    click.echo(f"HTML report:  {report_html}")
    click.echo("==========================================\n")
    click.echo(
        "Note: Detection signals require business-impact verification."
    )


if __name__ == "__main__":
    main()
