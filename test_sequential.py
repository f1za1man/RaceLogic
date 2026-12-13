"""Module 4 smoke test: run the sequential runner against a local stub server."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from racelogic.config import Config, TargetConfig, ScopeConfig, AuthConfig, AttackConfig
from racelogic.modes.sequential import run_sequential


class Stub(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')
    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 8099), Stub)
threading.Thread(target=server.serve_forever, daemon=True).start()

cfg = Config(
    target=TargetConfig(name="stub", base_url="http://127.0.0.1:8099", flaw_class="coupon"),
    scope=ScopeConfig(allowed_hosts=["127.0.0.1"]),
    auth=AuthConfig(type="none"),
    attack=AttackConfig(endpoint="/coupon", method="GET", concurrency=5, runs=1),
)

rs = run_sequential(cfg, run_id=0)
server.shutdown()

print("Mode        :", rs.mode)
print("Responses   :", len(rs.responses))
print("Status codes:", [r.status for r in rs.responses])
print("Offsets (ms):", [r.sent_offset_ms for r in rs.responses])

assert len(rs.responses) == 5
assert all(r.status == 200 for r in rs.responses)

print("\nModule 4 OK")
