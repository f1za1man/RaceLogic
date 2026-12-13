import json
from racelogic.resultset import ResultSet


def analyze_idempotency(resultset: ResultSet) -> dict:
    if resultset.flaw_class != "idempotency":
        raise ValueError(
            "Idempotency oracle received a non-idempotency ResultSet"
        )

    processed_payments = 0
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

        if not isinstance(body, dict):
            continue

        if (
            body.get("processed") is True
            or (
                body.get("ok") is True
                and body.get("payment_count") == 1
            )
        ):
            processed_payments += 1

    possible_vulnerability = processed_payments > 1

    return {
        "target": resultset.target,
        "flaw_class": "idempotency",
        "mode": resultset.mode,
        "run_id": resultset.run_id,
        "total_requests": resultset.concurrency,
        "valid_responses": valid_responses,
        "failed_responses": failed_responses,
        "processed_payments": processed_payments,
        "possible_vulnerability": possible_vulnerability,
        "classification": (
            "POSSIBLE_IDEMPOTENCY_BYPASS"
            if possible_vulnerability
            else "NO_DUPLICATE_PAYMENT_SIGNAL"
        ),
        "confirmed": False
    }
