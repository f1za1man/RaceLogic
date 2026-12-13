"""Module 1 smoke test: load a target config and prove the scope guard works."""
from racelogic.config import load_config
from racelogic.scope import ScopeGuard, ScopeError

cfg = load_config("targets/coupon.toml")
print("Loaded target:", cfg.target.name)
print("Flaw class   :", cfg.target.flaw_class)
print("Full URL     :", cfg.full_url)
print("Concurrency  :", cfg.attack.concurrency, "| runs:", cfg.attack.runs)

guard = ScopeGuard(cfg.scope.allowed_hosts)

# in-scope URL: should pass silently
guard.check(cfg.full_url)
print("\n[OK] in-scope URL allowed:", cfg.full_url)

# out-of-scope URL: should raise
try:
    guard.check("http://example.com/anything")
    print("[FAIL] out-of-scope URL was NOT blocked")
except ScopeError as e:
    print("[OK] out-of-scope URL blocked:", e)

print("\nModule 1 OK")
