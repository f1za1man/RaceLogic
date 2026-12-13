import json
import html
from pathlib import Path
from datetime import datetime, timezone

RESULTS = Path("results")

with open(RESULTS / "oracle_reports.json") as f:
    detections = json.load(f)

with open(RESULTS / "scoring_report.json") as f:
    scores = json.load(f)

total_tests = len(detections)
detected = sum(
    1 for item in detections
    if item["possible_vulnerability"]
)

summary = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "total_tests": total_tests,
    "detections": detected,
    "no_vulnerability_signals": total_tests - detected,
    "detection_results": detections,
    "scoring_results": scores
}

# Generate combined JSON report
with open(RESULTS / "final_report.json", "w") as f:
    json.dump(summary, f, indent=2)

# Generate HTML score table
score_rows = ""

for item in scores:
    rate_name = (
        "False-positive rate"
        if item["target_type"] == "protected"
        else "Detection rate"
    )

    score_rows += f"""
    <tr>
        <td>{html.escape(item['flaw_class'])}</td>
        <td>{html.escape(item['mode'])}</td>
        <td>{html.escape(item['target_type'])}</td>
        <td>{item['detections']}/{item['total_runs']}</td>
        <td>{rate_name}: {item['hit_rate_percent']}%</td>
        <td>{html.escape(item['confidence'])}</td>
    </tr>
    """

page = f"""
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>RaceLogic Final Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    margin: 35px;
    background: #f5f5f5;
    color: #222;
}}
h1, h2 {{ color: #183153; }}
.summary {{
    display: flex;
    gap: 20px;
    margin: 20px 0;
}}
.box {{
    background: white;
    padding: 18px;
    border-radius: 8px;
    border: 1px solid #ddd;
    flex: 1;
}}
table {{
    width: 100%;
    border-collapse: collapse;
    background: white;
}}
th, td {{
    padding: 11px;
    border: 1px solid #ddd;
    text-align: left;
}}
th {{ background: #183153; color: white; }}
tr:nth-child(even) {{ background: #eee; }}
.note {{
    background: white;
    padding: 15px;
    border-left: 4px solid #183153;
}}
</style>
</head>
<body>

<h1>RaceLogic — Final Test Report</h1>
<p>Generated: {html.escape(summary['generated_at'])}</p>

<h2>Test Summary</h2>
<div class="summary">
    <div class="box">
        <h2>{total_tests}</h2>
        <p>Total test results</p>
    </div>
    <div class="box">
        <h2>{detected}</h2>
        <p>Vulnerability signals</p>
    </div>
    <div class="box">
        <h2>{total_tests - detected}</h2>
        <p>No vulnerability signals</p>
    </div>
</div>

<h2>Detection and Scoring Results</h2>
<table>
<tr>
    <th>Flaw Class</th>
    <th>Mode</th>
    <th>Target</th>
    <th>Detections / Runs</th>
    <th>Rate</th>
    <th>Confidence</th>
</tr>
{score_rows}
</table>

<h2>Interpretation</h2>
<div class="note">
<p>Vulnerable and protected Flask endpoints were tested separately.
Concurrent detection results are compared against the known vulnerable
and protected variants.</p>
<p>Sequential results serve as the baseline. A detection on a protected
target is treated as a false-positive signal.</p>
<p>These results represent the local Flask test lab and do not establish
that an external application is vulnerable.</p>
</div>

</body>
</html>
"""

with open(RESULTS / "final_report.html", "w") as f:
    f.write(page)

print("Final reports generated successfully.")
print("JSON: results/final_report.json")
print("HTML: results/final_report.html")
print(f"Total tests: {total_tests}")
print(f"Vulnerability signals: {detected}")
