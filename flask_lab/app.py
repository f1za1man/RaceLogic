
from flask import Flask, jsonify, request
from threading import Lock

app = Flask(__name__)

# Separate state for vulnerable and protected endpoints
state = {
    "coupon_v": {"uses": 0, "limit": 1},
    "coupon_s": {"uses": 0, "limit": 1},
    "wallet_v": {"balance": 100},
    "wallet_s": {"balance": 100},
    "stock_v": {"quantity": 1},
    "stock_s": {"quantity": 1},
    "payments_v": {"processed": []},
    "payments_s": {"processed": []},
}

locks = {
    "coupon": Lock(),
    "wallet": Lock(),
    "stock": Lock(),
    "idempotency": Lock(),
}


# 1. COUPON REDEMPTION

@app.post("/coupon/vulnerable")
def coupon_vulnerable():
    item = state["coupon_v"]

    if item["uses"] >= item["limit"]:
        return jsonify(ok=False, applied=False, message="Coupon already used"), 409

    # Intentionally unsafe: check and update are not atomic
    import time
    time.sleep(0.05)
    item["uses"] += 1

    return jsonify(ok=True, applied=True, uses=item["uses"]), 200


@app.post("/coupon/protected")
def coupon_protected():
    with locks["coupon"]:
        item = state["coupon_s"]

        if item["uses"] >= item["limit"]:
            return jsonify(ok=False, applied=False, message="Coupon already used"), 409

        item["uses"] += 1
        return jsonify(ok=True, applied=True, uses=item["uses"]), 200


# 2. WALLET DOUBLE SPENDING

@app.post("/wallet/vulnerable")
def wallet_vulnerable():
    amount = request.json.get("amount", 0)

    if amount <= 0:
        return jsonify(ok=False, message="Invalid amount"), 400

    item = state["wallet_v"]

    if item["balance"] < amount:
        return jsonify(ok=False, message="Insufficient balance"), 409

    import time
    time.sleep(0.05)
    item["balance"] -= amount

    return jsonify(ok=True, balance=item["balance"]), 200


@app.post("/wallet/protected")
def wallet_protected():
    data = request.get_json(silent=True) or {}
    amount = data.get("amount", 0)

    if not isinstance(amount, (int, float)) or isinstance(amount, bool) or amount <= 0:
        return jsonify(ok=False, message="Invalid amount"), 400

    with locks["wallet"]:
        item = state["wallet_s"]

        if item["balance"] < amount:
            return jsonify(ok=False, message="Insufficient balance"), 409

        item["balance"] -= amount
        return jsonify(ok=True, balance=item["balance"]), 200


# 3. STOCK OVERSELLING

@app.post("/stock/vulnerable")
def stock_vulnerable():
    item = state["stock_v"]

    if item["quantity"] < 1:
        return jsonify(ok=False, message="Out of stock"), 409

    import time
    time.sleep(0.05)
    item["quantity"] -= 1

    return jsonify(ok=True, remaining=item["quantity"]), 200


@app.post("/stock/protected")
def stock_protected():
    with locks["stock"]:
        item = state["stock_s"]

        if item["quantity"] < 1:
            return jsonify(ok=False, message="Out of stock"), 409

        item["quantity"] -= 1
        return jsonify(ok=True, remaining=item["quantity"]), 200


# 4. IDEMPOTENCY-KEY BYPASS

@app.post("/payment/vulnerable")
def payment_vulnerable():
    data = request.get_json(silent=True) or {}
    key = request.headers.get("Idempotency-Key")

    if not key:
        return jsonify(ok=False, message="Missing idempotency key"), 400

    item = state["payments_v"]

    if key in item["processed"]:
        return jsonify(
            ok=False,
            message="Payment already processed"
        ), 409

    import time
    time.sleep(0.05)

    item["processed"].append(key)

    return jsonify(
        ok=True,
        processed=True,
        message="Payment processed"
    ), 200

@app.post("/payment/protected")
def payment_protected():
    data = request.get_json(silent=True) or {}
    key = request.headers.get("Idempotency-Key")

    if not key:
        return jsonify(ok=False, message="Idempotency-Key required"), 400

    with locks["idempotency"]:
        processed = state["payments_s"]["processed"]

        if key in processed:
            return jsonify(ok=False, message="Duplicate payment rejected"), 409

        processed.append(key)
        return jsonify(ok=True, payment_count=len(processed), key=key), 200


# RESET AND STATUS ENDPOINTS

@app.post("/reset")
def reset():
    state["coupon_v"] = {"uses": 0, "limit": 1}
    state["coupon_s"] = {"uses": 0, "limit": 1}
    state["wallet_v"] = {"balance": 100}
    state["wallet_s"] = {"balance": 100}
    state["stock_v"] = {"quantity": 1}
    state["stock_s"] = {"quantity": 1}
    state["payments_v"] = {"processed": []}
    state["payments_s"] = {"processed": []}

    return jsonify(ok=True, message="Lab state reset")


@app.get("/status")
def status():
    return jsonify(state)


@app.get("/")
def home():
    return jsonify(
        application="RaceLogic Flask Test Lab",
        vulnerabilities=["coupon", "wallet", "stock", "idempotency"],
        variants=["vulnerable", "protected"]
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, threaded=True)
