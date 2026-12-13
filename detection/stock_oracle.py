import json
from racelogic.resultset import ResultSet


def analyze_stock(resultset: ResultSet) -> dict:
    if resultset.flaw_class != "stock":
        raise ValueError("Stock oracle received a non-stock ResultSet")

    successful_purchases = 0
    negative_inventory = False
    valid_responses = 0
    failed_responses = 0

    for response in resultset.responses:
        if response.error is not None:
            failed_responses += 1
            continue

        if not 200 <= response.status < 300:
            continue

        valid_responses += 1

        try:
            body = json.loads(response.body)
        except (json.JSONDecodeError, TypeError):
            continue

        if isinstance(body, dict) and body.get("ok") is True:
            successful_purchases += 1

            remaining = body.get("remaining")
            if isinstance(remaining, (int, float)) and remaining < 0:
                negative_inventory = True

    possible_vulnerability = (
        successful_purchases > 1 or negative_inventory
    )

    return {
        "target": resultset.target,
        "flaw_class": "stock",
        "mode": resultset.mode,
        "run_id": resultset.run_id,
        "total_requests": resultset.concurrency,
        "valid_responses": valid_responses,
        "failed_responses": failed_responses,
        "successful_purchases": successful_purchases,
        "negative_inventory_detected": negative_inventory,
        "possible_vulnerability": possible_vulnerability,
        "classification": (
            "POSSIBLE_INVENTORY_OVERSELL"
            if possible_vulnerability
            else "NO_OVERSELL_SIGNAL"
        ),
        "confirmed": False
    }
