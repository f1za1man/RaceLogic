"""Module 6 smoke test: synchronized-release engine against a local stub."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from racelogic.config import Config, TargetConfig, ScopeConfig, AuthConfig, AttackConfig
from racelogic.modes.single_packet import run_single_packet


class Stub(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')
    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 8097), Stub)
threading.Thread(target=server.serve_forever, daemon=True).start()

cfg = Config(
    target=TargetConfig(name="stub", base_url="http://127.0.0.1:8097", flaw_class="coupon"),
    scope=ScopeConfig(allowed_hosts=["127.0.0.1"]),
    auth=AuthConfig(type="none"),
    attack=AttackConfig(endpoint="/coupon", method="GET", concurrency=5, runs=1),
)

rs = run_single_packet(cfg, run_id=0)
server.shutdown()

print("Mode        :", rs.mode)
print("Responses   :", len(rs.responses))
print("Status codes:", [r.status for r in rs.responses])
print("Offsets (ms):", [r.sent_offset_ms for r in rs.responses])
spread = max(r.sent_offset_ms for r in rs.responses) - min(r.sent_offset_ms for r in rs.responses)
print("Final-byte release spread (ms):", round(spread, 3))

assert len(rs.responses) == 5
assert all(r.status == 200 for r in rs.responses)

print("\nModule 6 OK")
