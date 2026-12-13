import json
from pathlib import Path

from racelogic.resultset import load_resultsets

from detection.coupon_oracle import analyze_coupon
from detection.wallet_oracle import analyze_wallet
from detection.stock_oracle import analyze_stock
from detection.idempotency_oracle import analyze_idempotency
from detection.scoring import calculate_scores


ORACLES = {
    "coupon": analyze_coupon,
    "wallet": analyze_wallet,
    "stock": analyze_stock,
    "idempotency": analyze_idempotency,
}

RESULT_FILES = [
    "results/flask_coupon_vulnerable.json",
    "results/flask_coupon_protected.json",
    "results/flask_wallet_vulnerable.json",
    "results/flask_wallet_protected.json",
    "results/flask_stock_vulnerable.json",
    "results/flask_stock_protected.json",
    "results/flask_idempotency_vulnerable.json",
    "results/flask_idempotency_protected.json",
]


def main():
    all_reports = []

    for file_path in RESULT_FILES:
        print(f"\nProcessing: {file_path}")
        resultsets = load_resultsets(file_path)

        for resultset in resultsets:
            oracle = ORACLES[resultset.flaw_class]
            report = oracle(resultset)
            report["source_file"] = file_path
            all_reports.append(report)

            print(
                f"  {report['flaw_class']:12} "
                f"{report['mode']:15} "
                f"Run {report['run_id']} "
                f"Vulnerable: {report['possible_vulnerability']}"
            )

    scores = calculate_scores(all_reports)

    output_dir = Path("results")
    output_dir.mkdir(exist_ok=True)

    raw_path = output_dir / "oracle_reports.json"
    score_path = output_dir / "evaluation_scores.json"
    final_path = output_dir / "final_evaluation.json"

    raw_path.write_text(json.dumps(all_reports, indent=2))
    score_path.write_text(json.dumps(scores, indent=2))

    final_report = {
        "project": "RaceLogic",
        "evaluation": "Controlled Flask vulnerability validation",
        "total_resultsets": len(all_reports),
        "total_configurations": len(RESULT_FILES),
        "scores": scores,
        "oracle_reports": all_reports,
    }

    final_path.write_text(json.dumps(final_report, indent=2))

    print("\n========== EVALUATION SUMMARY ==========")
    for score in scores:
        metric = (
            "Detection rate"
            if score["target_type"] == "vulnerable"
            else "False-positive rate"
        )
        value = (
            score.get("detection_rate_percent")
            if score["target_type"] == "vulnerable"
            else score.get("false_positive_rate_percent")
        )

        print(
            f"{score['flaw_class']:12} "
            f"{score['mode']:15} "
            f"{score['target_type']:12} "
            f"{metric}: {value}%"
        )

    print(f"\nIndividual oracle reports: {raw_path}")
    print(f"Scoring results:           {score_path}")
    print(f"Combined evaluation:       {final_path}")
    print("========================================")


if __name__ == "__main__":
    main()
