import json
from racelogic.resultset import ResultSet


def analyze_coupon(resultset: ResultSet) -> dict:
    if resultset.flaw_class != "coupon":
        raise ValueError("Coupon oracle received a non-coupon ResultSet")

    applied_count = 0
    max_uses = 0
    valid_responses = 0
    failed_responses = 0
    business_state_observed = False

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

        if body.get("applied") is True:
            applied_count += 1

        if isinstance(body.get("uses"), int):
            business_state_observed = True
            max_uses = max(max_uses, body["uses"])

    if business_state_observed:
        possible_vulnerability = max_uses > 1
        classification = (
            "POSSIBLE_DUPLICATE_COUPON_REDEMPTION"
            if possible_vulnerability
            else "NO_DUPLICATE_REDEMPTION_SIGNAL"
        )
    else:
        possible_vulnerability = False
        classification = "INCONCLUSIVE_BUSINESS_IMPACT_NOT_OBSERVED"

    return {
        "target": resultset.target,
        "flaw_class": "coupon",
        "mode": resultset.mode,
        "run_id": resultset.run_id,
        "total_requests": resultset.concurrency,
        "valid_responses": valid_responses,
        "failed_responses": failed_responses,
        "successful_coupon_applications": applied_count,
        "maximum_observed_uses": max_uses,
        "business_state_observed": business_state_observed,
        "possible_vulnerability": possible_vulnerability,
        "classification": classification,
        "confirmed": False
    }
