"""Closure adapter (STAGED PROPOSAL — not wired into the repo).

Derived from the ClosureMap for Snowflake SQL report-to-decision behavior.
Pin: 5e6c2ebf12151501505a8c10d3885ba3d72ab724.
Promote into /home/maceo/ntm_Dev/architecture-consolidation and complete each
TODO(promote) before use. Speaks the seven-op closure-oracle contract.
"""

import http.server
import json
import sys

ASYNC_EDGES = []
CONNECTOR = {edge: True for edge in ASYNC_EDGES}
SINK = []
SEEDED = {}


def handle(op, payload):
    if op == "/reset":
        SINK.clear()
        SEEDED.clear()
        CONNECTOR.update({edge: True for edge in ASYNC_EDGES})
        return {"ok": True}
    if op == "/set_connector":
        CONNECTOR[payload["edge"]] = payload["enabled"]
        return {"ok": True}
    if op == "/seed_sink":
        SINK.append(payload["value"])
        return {"ok": True}
    if op == "/seed":
        # TODO(promote): seed HookInput command plus optional local SQL files.
        # Source resolution: src/evaluator.rs:10875-11043.
        SEEDED.update(payload.get("data", {}))
        return {"ok": True}
    if op == "/trigger":
        # TODO(promote): call
        # evaluate_command_with_pack_order_deadline_at_path_in_dialect(...)
        # with database.snowflake enabled (src/evaluator.rs:5965;
        # production hook caller src/main.rs:762).
        return {"ok": True}
    if op == "/drive":
        if not CONNECTOR.get(payload["edge"], True):
            return {"ok": True}
        # No async edges in this behavior.
        return {"ok": True}
    if op == "/observe":
        # TODO(promote): return the EvaluationResult from
        # evaluate_command_with_pack_order_deadline_at_path_in_dialect
        # (src/evaluator.rs:5965), including decision and pattern_info.
        return {"ok": True, "value": json.dumps(SINK)}
    return {"ok": False, "error": "unknown op"}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        request = json.loads(self.rfile.read(length) or "{}")
        response = json.dumps(handle(self.path, request)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *_args):
        pass


http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
