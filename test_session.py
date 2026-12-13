"""Module 3 smoke test: token extraction and the no-auth path (offline).

The live login is verified later, once a target app is running. For now we
test the logic that does not need a server."""
from racelogic.config import load_config
from racelogic.session import extract_token, authenticate

# 1. token extraction from a Juice Shop-style response
sample = {"authentication": {"token": "abc.def.ghi", "bid": 1}}
assert extract_token(sample) == "abc.def.ghi"
print("extract_token (Juice Shop shape) OK ->", extract_token(sample))

# 2. token extraction from a flat response
assert extract_token({"access_token": "xyz"}) == "xyz"
print("extract_token (flat shape) OK")

# 3. a no-auth config yields empty headers
cfg = load_config("targets/coupon.toml")
cfg.auth.type = "none"
assert authenticate(cfg) == {}
print("no-auth path OK")

print("\nModule 3 OK")
