"""Module 2 smoke test: build the attack request and batch from the config."""
from racelogic.config import load_config
from racelogic.request_model import build_request, build_batch

cfg = load_config("targets/coupon.toml")

req = build_request(cfg, extra_headers={"Authorization": "Bearer TEST"})
print("Method :", req.method)
print("URL    :", req.url)
print("Headers:", req.headers)
print("Body   :", repr(req.body))

batch = build_batch(cfg, extra_headers={"Authorization": "Bearer TEST"})
print("\nBatch size:", len(batch), "(expected", cfg.attack.concurrency, ")")

assert req.method == "POST"
assert req.url == cfg.full_url
assert req.headers["Authorization"] == "Bearer TEST"
assert len(batch) == cfg.attack.concurrency

print("\nModule 2 OK")
