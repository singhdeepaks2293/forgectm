#!/usr/bin/env python3
"""Mock ForgeWitness server for ForgeCTM adapter contract tests.

Fixture only — NOT a real ForgeWitness/device. Implements the
forgecheck/1 surface the adapter uses: pack lookup, idempotent
check-run create (device_hits increments only on a new
idempotency key), gate evaluate (ack=false only; adapter cannot
ack), evidence refs. Control via POST /__control:
  {"pack": {"id","version","hash"}, "verdicts": {"pre","post"},
   "down": bool, "delay_secs": float}
State via GET /__state. Auth: Bearer must equal --token if given.
Usage: fake_forgewitness.py --port N [--token T]
"""
import argparse, hashlib, json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE = {
    "pack": {"id": "pack-mock-1", "version": 1, "hash": "a" * 64},
    "verdicts": {"pre": "PASS", "post": "PASS"},
    "down": False, "delay_secs": 0,
    "runs": {}, "keys": {}, "device_hits": 0,
}
TOKEN = ""

def gate_allows(overall, ack):
    return overall == "PASS" or (overall == "PASS_WITH_WARNINGS" and ack)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw or b"{}")
        except Exception:
            return {}

    def authed(self):
        return not TOKEN or self.headers.get("Authorization") == f"Bearer {TOKEN}"

    def do_GET(self):
        if self.path == "/__state":
            return self.send_json(200, {
                "device_hits": STATE["device_hits"],
                "runs": list(STATE["runs"].values()),
                "keys": list(STATE["keys"].keys()),
                "verdicts": STATE["verdicts"], "down": STATE["down"]})
        if not self.authed():
            return self.send_json(401, {"error": "unauthorized"})
        if STATE["down"]:
            return self.send_json(503, {"error": "mock down"})
        if self.path.startswith("/api/packs/"):
            pid = self.path.rsplit("/", 1)[-1]
            if pid != STATE["pack"]["id"]:
                return self.send_json(404, {"error": "pack not found"})
            return self.send_json(200, {**STATE["pack"], "pack": {"name": "mock"}})
        if self.path.startswith("/api/check-runs/") and self.path.endswith("/evidence"):
            rid = self.path.split("/")[3]
            if rid not in STATE["runs"]:
                return self.send_json(404, {"error": "run not found"})
            return self.send_json(200, {"run_id": rid, "evidence": [
                {"check": "mock-check", "evidence_hash": "e" * 64,
                 "verdict": STATE["runs"][rid]["overall"],
                 "redacted_sample": None}]})
        if self.path.startswith("/api/check-runs/"):
            rid = self.path.rsplit("/", 1)[-1]
            run = STATE["runs"].get(rid)
            return self.send_json(200 if run else 404, run or {"error": "run not found"})
        return self.send_json(404, {"error": "route not found"})

    def do_POST(self):
        body = self.body()
        if self.path == "/__control":
            for k in ("pack", "verdicts", "down", "delay_secs"):
                if k in body:
                    STATE[k] = body[k]
            if body.get("reset"):
                STATE["runs"], STATE["keys"], STATE["device_hits"] = {}, {}, 0
            return self.send_json(200, {"ok": True})
        if not self.authed():
            return self.send_json(401, {"error": "unauthorized"})
        if STATE["delay_secs"]:
            time.sleep(float(STATE["delay_secs"]))
        if STATE["down"]:
            return self.send_json(503, {"error": "mock down"})
        if self.path in ("/api/check-runs", "/api/collection-runs"):
            key = body.get("idempotency_key", "")
            if not key:
                return self.send_json(400, {"error": "idempotency_key required"})
            if key in STATE["keys"]:
                run = dict(STATE["runs"][STATE["keys"][key]])
                run["idempotent_replay"] = True
                return self.send_json(200, run)
            if body.get("pack_hash") not in (None, STATE["pack"]["hash"]):
                return self.send_json(409, {"error": "pack_hash mismatch"})
            stage = body.get("stage", "health")
            verdict = STATE["verdicts"].get(stage, "UNKNOWN")
            STATE["device_hits"] += 1  # new key = one device hit
            rid = "run-" + hashlib.sha256(key.encode()).hexdigest()[:16]
            run = {
                "id": rid, "contract": "forgecheck/1", "status": "COMPLETED",
                "stage": stage, "device": body.get("device", body.get("device_id", "")),
                "correlation": body.get("correlation"),
                "pack_id": body.get("pack_id"), "pack_hash": body.get("pack_hash"),
                "overall": verdict, "idempotent_replay": False,
                "results": [{"name": "mock-check", "verdict":
                             "PASS" if verdict == "PASS" else
                             "FAIL" if verdict in ("FAIL", "PASS_WITH_WARNINGS") else "UNKNOWN",
                             "evidence_hash": "e" * 64,
                             "redacted_sample": "RAW-MOCK-SAMPLE-MUST-NOT-BE-CACHED"}],
                "evidence_ref": {"run_id": rid,
                                 "evidence_url": f"/api/check-runs/{rid}/evidence",
                                 "raw_evidence_included": False},
            }
            STATE["runs"][rid] = run
            STATE["keys"][key] = rid
            return self.send_json(201, run)
        if self.path.startswith("/api/check-runs/") and self.path.endswith("/gate"):
            rid = self.path.split("/")[3]
            run = STATE["runs"].get(rid)
            if not run:
                return self.send_json(404, {"error": "run not found"})
            if body.get("ack"):
                return self.send_json(403, {"error": "adapter cannot ack"})
            overall = run["overall"]
            return self.send_json(200, {
                "run_id": rid, "action": body.get("action"), "overall": overall,
                "allowed": gate_allows(overall, False),
                "requires_ack": overall == "PASS_WITH_WARNINGS",
                "rollback_offered": body.get("action") == "complete"
                                    and not gate_allows(overall, False),
                "auto_rollback": False})
        return self.send_json(404, {"error": "route not found"})

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18799)
    ap.add_argument("--token", default="")
    args = ap.parse_args()
    TOKEN = args.token
    print(f"fake-forgewitness listening on 127.0.0.1:{args.port} (mock fixture)", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), H).serve_forever()
