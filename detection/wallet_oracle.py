import json
from racelogic.resultset import ResultSet


def analyze_wallet(resultset: ResultSet) -> dict:
    if resultset.flaw_class != "wallet":
        raise ValueError("Wallet oracle received a non-wallet ResultSet")

    successful_withdrawals = 0
    negative_balance = False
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
            successful_withdrawals += 1

            balance = body.get("balance")
            if isinstance(balance, (int, float)) and balance < 0:
                negative_balance = True

    possible_vulnerability = (
        successful_withdrawals > 1 or negative_balance
    )

    return {
        "target": resultset.target,
        "flaw_class": "wallet",
        "mode": resultset.mode,
        "run_id": resultset.run_id,
        "total_requests": resultset.concurrency,
        "valid_responses": valid_responses,
        "failed_responses": failed_responses,
        "successful_withdrawals": successful_withdrawals,
        "negative_balance_detected": negative_balance,
        "possible_vulnerability": possible_vulnerability,
        "classification": (
            "POSSIBLE_WALLET_DOUBLE_SPEND"
            if possible_vulnerability
            else "NO_DOUBLE_SPEND_SIGNAL"
        ),
        "confirmed": False
    }
