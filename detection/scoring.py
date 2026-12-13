def calculate_scores(reports: list[dict]) -> list[dict]:
    groups = {}

    for report in reports:
        source = report.get("source_file", "")

        if "_vulnerable.json" in source:
            target_type = "vulnerable"
        elif "_protected.json" in source:
            target_type = "protected"
        else:
            continue

        key = (
            report["flaw_class"],
            report["mode"],
            target_type
        )

        groups.setdefault(key, []).append(report)

    scores = []

    for (flaw, mode, target_type), items in sorted(groups.items()):
        detections = sum(
            bool(item.get("possible_vulnerability", False))
            for item in items
        )

        total = len(items)
        rate = detections / total * 100 if total else 0

        if target_type == "vulnerable":
            metric_name = "detection_rate_percent"

            if mode == "sequential":
                confidence = "BASELINE"
            elif rate == 100:
                confidence = "HIGH"
            elif rate >= 50:
                confidence = "MEDIUM"
            else:
                confidence = "LOW"

        else:
            metric_name = "false_positive_rate_percent"

            if rate == 0:
                confidence = "HIGH"
            elif rate <= 50:
                confidence = "MEDIUM"
            else:
                confidence = "LOW"

        scores.append({
            "flaw_class": flaw,
            "mode": mode,
            "target_type": target_type,
            "total_runs": total,
            "detections": detections,
            metric_name: round(rate, 2),
            "confidence": confidence
        })

    return scores
