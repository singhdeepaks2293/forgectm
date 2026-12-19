#!/usr/bin/env python3
"""TEST FIXTURE ONLY -- fake RunForge for ForgeCTM M4 push tests.

This is NOT RunForge and must never be used to push to a real device.
It implements just enough of the real RunForge HTTP surface for
ForgeCTM's push client to be exercised end to end against a simulated
device (a local config file):

  POST /api/projects/{pid}/templates/{tid}/run   (Bearer token required)
  GET  /api/runs/{id}
  POST /__control                                (test-only)
  GET  /__control                                (test-only)

Contract: docs/RUNFORGE-HANDOFF.md. Manifest schema:
docs/push-manifest.schema.json (schema_version
"forgectm-push-manifest/1").

Verification performed before any run is created (mismatch -> HTTP 422
{"error": ..., "kind": "manifest_mismatch"} and NO run is created):
  * manifest_hash recomputes as sha256 of the canonical JSON of the
    manifest without the manifest_hash field (sorted keys, separators
    "," and ":", UTF-8, non-ASCII unescaped);
  * sha256(base64-decoded artifact_b64) == inputs.artifact_hash ==
    manifest.artifact.hash (and artifact.size, when present, matches);
  * every secret reference is versioned: source.secret_refs[] entries
    carry a non-empty "ref" and an integer "version" >= 1, and any
    {"$secret_ref": ...} object inside source.variable_snapshot also
    carries an integer "version" >= 1.

Simulated apply (control registry: device_name -> {config_file, mode}):
  * mode "fail": run status "failed", config file untouched.
  * mode "success" (default for unregistered devices, which have no
    config file to write):
      - kind "rollback", or source.type "render"/"rollback":
        the artifact text replaces the config file wholesale;
      - source.type "remediation": artifact lines are applied as a
        patch -- "+ <line>" adds the line if absent, "- <line>"
        removes the matching line, "!" comment lines (and any other
        lines) are ignored.
  * Runs finish immediately ("success"/"failed"); there is no
    queued/running phase in the fixture.
  * A repeated idempotency_key returns the original run without
    re-applying, mirroring real RunForge.

The artifact content and any secret material are never stored in the
run record, never returned by GET, and never logged. Stdlib only.
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

SCHEMA_VERSION = "forgectm-push-manifest/1"

RUN_ROUTE = re.compile(r"^/api/projects/([^/]+)/templates/([^/]+)/run$")
GET_RUN_ROUTE = re.compile(r"^/api/runs/([^/]+)$")


def canonical_manifest_hash(manifest):
    """sha256 hex of canonical JSON of manifest minus manifest_hash."""
    body = {k: v for k, v in manifest.items() if k != "manifest_hash"}
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _versioned(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _check_snapshot_secret_refs(node):
    """Any {"$secret_ref": ...} object anywhere must be versioned."""
    if isinstance(node, dict):
        if "$secret_ref" in node:
            if not node.get("$secret_ref") or not _versioned(node.get("version")):
                return False
        return all(_check_snapshot_secret_refs(v) for v in node.values())
    if isinstance(node, list):
        return all(_check_snapshot_secret_refs(v) for v in node)
    return True


class ManifestMismatch(Exception):
    pass


def verify_submission(body):
    """Verify a run submission. Returns (manifest, artifact_bytes).

    Raises ManifestMismatch on any verification failure. Error messages
    name the failed check only; they never echo artifact or secret
    content.
    """
    if not isinstance(body, dict):
        raise ManifestMismatch("request body must be a JSON object")
    inputs = body.get("inputs")
    if not isinstance(inputs, dict):
        raise ManifestMismatch("inputs object is required")
    manifest = inputs.get("forgectm_manifest")
    if not isinstance(manifest, dict):
        raise ManifestMismatch("inputs.forgectm_manifest object is required")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ManifestMismatch("manifest schema_version mismatch")

    claimed_hash = manifest.get("manifest_hash")
    if not isinstance(claimed_hash, str) or claimed_hash != canonical_manifest_hash(manifest):
        raise ManifestMismatch("manifest_hash does not recompute")

    artifact_b64 = inputs.get("artifact_b64")
    if not isinstance(artifact_b64, str):
        raise ManifestMismatch("inputs.artifact_b64 is required")
    try:
        artifact = base64.b64decode(artifact_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ManifestMismatch("inputs.artifact_b64 is not valid base64")

    artifact_meta = manifest.get("artifact")
    if not isinstance(artifact_meta, dict):
        raise ManifestMismatch("manifest.artifact object is required")
    actual_hash = hashlib.sha256(artifact).hexdigest()
    if inputs.get("artifact_hash") != actual_hash:
        raise ManifestMismatch("inputs.artifact_hash does not match artifact_b64")
    if artifact_meta.get("hash") != actual_hash:
        raise ManifestMismatch("manifest artifact.hash does not match artifact_b64")
    size = artifact_meta.get("size")
    if size is not None and size != len(artifact):
        raise ManifestMismatch("manifest artifact.size does not match artifact_b64")

    source = manifest.get("source")
    if not isinstance(source, dict):
        raise ManifestMismatch("manifest.source object is required")
    secret_refs = source.get("secret_refs")
    if not isinstance(secret_refs, list):
        raise ManifestMismatch("manifest source.secret_refs list is required")
    for entry in secret_refs:
        if (
            not isinstance(entry, dict)
            or not entry.get("ref")
            or not _versioned(entry.get("version"))
        ):
            raise ManifestMismatch("every secret ref must carry ref and integer version >= 1")
    if not _check_snapshot_secret_refs(source.get("variable_snapshot") or {}):
        raise ManifestMismatch("variable_snapshot secret refs must be versioned")

    return manifest, artifact


def apply_remediation(config_file, artifact):
    """Apply +/- patch lines from a remediation artifact to config_file."""
    try:
        with open(config_file, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        lines = []
    for raw in artifact.decode("utf-8", errors="replace").splitlines():
        if raw.startswith("!"):
            continue  # comment
        if raw.startswith("+ "):
            line = raw[2:]
            if line not in lines:
                lines.append(line)
        elif raw.startswith("- "):
            line = raw[2:]
            lines = [existing for existing in lines if existing != line]
        # Any other line is ignored: remediation artifacts are patches,
        # not full configs.
    parent = os.path.dirname(os.path.abspath(config_file))
    os.makedirs(parent, exist_ok=True)
    with open(config_file, "w", encoding="utf-8") as fh:
        if lines:
            fh.write("\n".join(lines) + "\n")


def apply_full_config(config_file, artifact):
    parent = os.path.dirname(os.path.abspath(config_file))
    os.makedirs(parent, exist_ok=True)
    with open(config_file, "wb") as fh:
        fh.write(artifact)


class FixtureState:
    """All mutable fixture state, guarded by one lock."""

    def __init__(self, token):
        self.token = token
        self.lock = threading.Lock()
        self.devices = {}        # device_name -> {"config_file":..., "mode":...}
        self.runs = {}           # run_id -> run record (summary only)
        self.idempotency = {}    # idempotency_key -> run_id
        self.counter = 0

    def control_summary(self):
        return {
            "fixture": "fake_runforge TEST FIXTURE",
            "devices": {
                name: {"config_file": dev.get("config_file"), "mode": dev.get("mode", "success")}
                for name, dev in sorted(self.devices.items())
            },
            "run_count": len(self.runs),
            "run_ids": sorted(self.runs),
        }

    def apply_control(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("control body must be a JSON object")
        devices = payload.get("devices") or {}
        if not isinstance(devices, dict):
            raise ValueError("devices must be an object")
        for name, dev in devices.items():
            if not isinstance(dev, dict):
                raise ValueError(f"device {name!r} must be an object")
            mode = dev.get("mode", "success")
            if mode not in ("success", "fail"):
                raise ValueError(f"device {name!r} mode must be success|fail")
        with self.lock:
            if payload.get("reset"):
                self.devices = {}
                self.runs = {}
                self.idempotency = {}
                self.counter = 0
            for name, dev in devices.items():
                self.devices[name] = {
                    "config_file": dev.get("config_file"),
                    "mode": dev.get("mode", "success"),
                }
            return self.control_summary()

    def create_run(self, project_id, template_id, body, manifest, artifact):
        """Apply the simulated device change and record the run.

        Caller must have verified the submission already. Returns the
        public run record (never contains artifact content).
        """
        idempotency_key = body.get("idempotency_key")
        with self.lock:
            if idempotency_key and idempotency_key in self.idempotency:
                return self.runs[self.idempotency[idempotency_key]]

            target = manifest.get("target") or {}
            device_name = target.get("device_name")
            device = self.devices.get(device_name) or {}
            mode = device.get("mode", "success")
            config_file = device.get("config_file")
            source_type = (manifest.get("source") or {}).get("type")

            status = "success"
            if mode == "fail":
                status = "failed"
            elif config_file:
                try:
                    if source_type == "remediation" and manifest.get("kind") != "rollback":
                        apply_remediation(config_file, artifact)
                    else:
                        # kind=rollback, source.type=render/rollback, and
                        # anything else that is a full-config artifact.
                        apply_full_config(config_file, artifact)
                except OSError:
                    status = "failed"

            self.counter += 1
            run_id = f"fake-run-{self.counter}"
            now = int(time.time())
            record = {
                "id": run_id,
                "status": status,
                "project_id": project_id,
                "template_id": template_id,
                "created": now,
                "finished": now,
                "summary": {
                    "forgectm_plan_id": manifest.get("plan_id"),
                    "device_name": device_name,
                    "verified_hashes": True,
                },
            }
            self.runs[run_id] = record
            if idempotency_key:
                self.idempotency[idempotency_key] = run_id
            return record


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        server_version = "FakeRunForgeFixture/1"
        protocol_version = "HTTP/1.1"

        # -- helpers -------------------------------------------------
        def _send_json(self, status, payload):
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"))

        def log_message(self, fmt, *args):
            # Method + path + status only. Never headers or bodies:
            # they may carry the bearer token or secret material.
            sys.stderr.write(
                "fake_runforge %s %s\n" % (self.command, urlparse(self.path).path)
            )

        # -- routes --------------------------------------------------
        def do_POST(self):
            path = urlparse(self.path).path
            match = RUN_ROUTE.match(path)
            if match:
                self._post_run(unquote(match.group(1)), unquote(match.group(2)))
            elif path == "/__control":
                self._post_control()
            else:
                self._send_json(404, {"error": "not found", "kind": "not_found"})

        def do_GET(self):
            path = urlparse(self.path).path
            match = GET_RUN_ROUTE.match(path)
            if match:
                run_id = unquote(match.group(1))
                with state.lock:
                    record = state.runs.get(run_id)
                if record is None:
                    self._send_json(404, {"error": "run not found", "kind": "not_found"})
                else:
                    self._send_json(200, record)
            elif path == "/__control":
                with state.lock:
                    summary = state.control_summary()
                self._send_json(200, summary)
            else:
                self._send_json(404, {"error": "not found", "kind": "not_found"})

        def _post_run(self, project_id, template_id):
            auth = self.headers.get("Authorization") or ""
            if auth != f"Bearer {state.token}":
                self._send_json(401, {"error": "unauthorized", "kind": "unauthorized"})
                return
            try:
                body = self._read_json()
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"error": "invalid JSON body", "kind": "bad_request"})
                return
            try:
                manifest, artifact = verify_submission(body)
            except ManifestMismatch as exc:
                # No run is created on mismatch.
                self._send_json(422, {"error": str(exc), "kind": "manifest_mismatch"})
                return
            record = state.create_run(project_id, template_id, body, manifest, artifact)
            self._send_json(200, record)

        def _post_control(self):
            try:
                payload = self._read_json()
                summary = state.apply_control(payload)
            except (ValueError, UnicodeDecodeError) as exc:
                self._send_json(400, {"error": str(exc), "kind": "bad_request"})
                return
            self._send_json(200, summary)

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="TEST FIXTURE ONLY: fake RunForge for ForgeCTM M4 push tests."
    )
    parser.add_argument("--port", type=int, default=0,
                        help="port to listen on (default 0 = ephemeral)")
    parser.add_argument("--token", default="test-token",
                        help="bearer token required to create runs (default test-token)")
    parser.add_argument("--host", "--bind", dest="host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1)")
    args = parser.parse_args(argv)

    state = FixtureState(args.token)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    server.daemon_threads = True
    actual_port = server.server_address[1]
    print(
        f"fake_runforge TEST FIXTURE listening on http://{args.host}:{actual_port}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
