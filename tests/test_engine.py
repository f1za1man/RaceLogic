"""Module 7 smoke test: run the full engine (3 modes x N runs) against a stub."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from racelogic.config import Config, TargetConfig, ScopeConfig, AuthConfig, AttackConfig
from racelogic.engine import run_engine
from racelogic.resultset import save_resultsets, load_resultsets


class Stub(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')
    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 8096), Stub)
threading.Thread(target=server.serve_forever, daemon=True).start()

cfg = Config(
    target=TargetConfig(name="stub", base_url="http://127.0.0.1:8096", flaw_class="coupon"),
    scope=ScopeConfig(allowed_hosts=["127.0.0.1"]),
    auth=AuthConfig(type="none"),
    attack=AttackConfig(endpoint="/coupon", method="GET", concurrency=3, runs=2),
)

results = run_engine(cfg)
server.shutdown()

modes = sorted(set(r.mode for r in results))
print("Total ResultSets:", len(results), "(expected 3 modes x 2 runs = 6)")
print("Modes present   :", modes)

save_resultsets(results, "results.json")
reloaded = load_resultsets("results.json")
print("Saved + reloaded :", len(reloaded), "ResultSets")

assert len(results) == 6
assert modes == ["naive", "sequential", "single_packet"]
assert len(reloaded) == 6

print("\nModule 7 OK")
