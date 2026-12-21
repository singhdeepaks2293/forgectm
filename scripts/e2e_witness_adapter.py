#!/usr/bin/env python3
"""ForgeCTM ForgeWitness-adapter E2E: mock ForgeWitness
(scripts/fake_forgewitness.py) + fake RunForge + fake SSH device.
PASS/PASS_WITH_WARNINGS/FAIL/UNKNOWN/adapter-down/timeout gates,
audited ack, detach+re-approval escape, pack-change invalidation,
idempotent pre/post (no duplicate device hit), evidence by
reference only (raw mock sample never cached). Mock/fixture only:
no real ForgeWitness/RunForge/device.
Usage: python3 scripts/e2e_witness_adapter.py [path-to-binary]"""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/forgectm"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
passed = failed = 0

def check(name, cond, extra=""):
    global passed, failed
    if cond: passed += 1; print(f"  ok  {name}")
    else: failed += 1; print(f"FAIL  {name} {extra}")

def req(port, method, path, body=None, token=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.startswith(("{", "[")) else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw

PORT, RF, FW, DEV = 18681, 19092, 18799, 12261
FW_TOKEN = "mock-witness-service-token-value"

def cfg(name, ntp):
    return f"hostname {name}\n!\ninterface Management1\n   ip address 10.20.4.21/24\n!\nntp server {ntp}\n"

with tempfile.TemporaryDirectory() as td:
    procs = []
    try:
        dev_cfg = f"{td}/fake-leaf.cfg"
        open(dev_cfg, "w").write(cfg("leaf-01", "10.20.0.99"))
        env = {**os.environ, "FORGECTM_FAKE_PASSWORD": "example-lab-password"}
        p = subprocess.Popen([BIN, "fake-device", "--port", str(DEV),
                              "--username", "readonly", "--config-file", dev_cfg],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        assert "fake-device listening" in p.stdout.readline()
        procs.append(p)
        rf = subprocess.Popen([sys.executable, f"{ROOT}/scripts/fake_runforge.py",
                               "--port", str(RF), "--token", "test-token"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        assert "fake" in rf.stdout.readline().lower(); procs.append(rf)
        fw = subprocess.Popen([sys.executable, f"{ROOT}/scripts/fake_forgewitness.py",
                               "--port", str(FW), "--token", FW_TOKEN],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        assert "fake-forgewitness" in fw.stdout.readline(); procs.append(fw)
        req(RF, "POST", "/__control",
            {"devices": {"leaf-01": {"config_file": dev_cfg, "mode": "success"}}})

        def boot(port, no_ui, data):
            env = {**os.environ, "FORGECTM_ADMIN_PASSWORD": "e2e-admin-password",
                   "FORGECTM_BACKUP_PASSPHRASE": "e2e-backup-passphrase",
                   "DEVICE_PW": "example-lab-password", "RF_TOKEN": "test-token",
                   "FW_TOKEN": FW_TOKEN}
            args = [BIN, "serve", "--port", str(port), "--data-dir", data] + \
                   (["--no-ui"] if no_ui else [])
            p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            for _ in range(60):
                try:
                    req(port, "GET", "/api/health"); return p
                except Exception: time.sleep(0.2)
            p.kill(); raise RuntimeError("server did not start")

        srv = boot(PORT, False, f"{td}/data"); procs.append(srv)
        code, html = req(PORT, "GET", "/")
        check("GUI has ForgeWitness gate surface",
              code == 200 and "ForgeWitness gate" in html and "Attach pack" in html
              and "built-in-gates-only" in html)
        def login(u, pw):
            _, j = req(PORT, "POST", "/api/auth/login", {"username": u, "password": pw})
            return j["token"]
        admin = login("admin", "e2e-admin-password")
        for user, role in [("operator1", "operator"), ("approver1", "approver"),
                           ("viewer1", "viewer")]:
            req(PORT, "POST", "/api/users",
                {"username": user, "password": "e2e-user-password", "role": role}, admin)
        op, appr, viewer = (login(u, "e2e-user-password")
                            for u in ["operator1", "approver1", "viewer1"])
        code, h = req(PORT, "GET", "/api/health", token=op)
        check("health witness unconfigured initially",
              h["forgewitness_configured"] is False
              and h["forgewitness_contract"] == "forgecheck/1", str(h)[:200])
        code, spec = req(PORT, "GET", "/api/openapi.json", token=op)
        check("openapi witness routes",
              "/api/push-plans/{id}/witness/attach" in spec["paths"]
              and "/api/push-plans/{id}/witness/detach" in spec["paths"])
        # settings: token by env ref only
        code, j = req(PORT, "PUT", "/api/settings",
                      {"forgewitness_token_ref": FW_TOKEN}, admin)
        check("plaintext witness token refused", code == 400, str(j))
        code, j = req(PORT, "PUT", "/api/settings",
                      {"forgewitness_token_ref": "file:/tmp/tok"}, admin)
        check("file witness token ref refused (env only)", code == 400, str(j))
        code, _ = req(PORT, "PUT", "/api/settings",
                      {"runforge_base_url": f"http://127.0.0.1:{RF}",
                       "runforge_project_id": "p1", "runforge_template_id": "t1",
                       "runforge_token_ref": "env:RF_TOKEN",
                       "forgewitness_base_url": f"http://127.0.0.1:{FW}",
                       "forgewitness_token_ref": "env:FW_TOKEN",
                       "forgewitness_timeout_secs": 5}, admin)
        check("configure runforge + witness by env ref", code == 200, str(code))
        code, s = req(PORT, "GET", "/api/settings", token=admin)
        check("settings witness configured, token value absent",
              s["forgewitness"]["configured"] is True
              and FW_TOKEN not in json.dumps(s), str(s["forgewitness"]))

        # device + template
        _, tmpl = req(PORT, "POST", "/api/templates",
            {"name": "eos-intended", "vendor": "Arista", "os_family": "EOS",
             "body": cfg("leaf-01", "10.20.0.10").replace("leaf-01", "{{ device.name }}")}, op)
        tid = tmpl["id"]
        _, dev = req(PORT, "POST", "/api/devices",
            {"name": "leaf-01", "site": "Pune", "role": "leaf", "vendor": "Arista",
             "os_family": "EOS", "mgmt_ip": "10.20.4.21/24"}, op)
        did = dev["id"]
        req(PORT, "PUT", f"/api/devices/{did}/collection",
            {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": DEV,
             "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW"}, op)

        def control(**kw):
            req(FW, "POST", "/__control", kw)
        def fw_state():
            _, j = req(FW, "GET", "/__state"); return j
        def make_plan(name):
            req(PORT, "POST", f"/api/devices/{did}/collect", {}, op)
            _, rend = req(PORT, "POST", "/api/render",
                          {"template_id": tid, "device_id": did}, op)
            rid = rend["renders"][0]["render_id"]
            code, plan = req(PORT, "POST", "/api/push-plans",
                {"name": name, "source_type": "render",
                 "targets": [{"device_id": did, "render_id": rid}]}, op)
            assert code == 201, plan
            return plan["id"]
        def attach(pid, **kw):
            return req(PORT, "POST", f"/api/push-plans/{pid}/witness/attach",
                       {"pack_id": "pack-mock-1", "intent": {"peer": "10.0.0.1"}, **kw}, op)
        def approve(pid):
            req(PORT, "POST", f"/api/push-plans/{pid}/simulate", {}, op)
            req(PORT, "POST", f"/api/push-plans/{pid}/request-approval", {}, op)
            return req(PORT, "POST", f"/api/push-plans/{pid}/approve",
                       {"acknowledge_simulated_capability": True}, appr)

        # A: PASS/PASS happy path + idempotent pre retry + evidence ref
        control(verdicts={"pre": "PASS", "post": "PASS"}, down=False, delay_secs=0)
        pid = make_plan("witness-pass")
        code, plan = req(PORT, "GET", f"/api/push-plans/{pid}", token=op)
        check("no pack = built-in-gates-only label",
              plan["witness"]["attached"] is False
              and plan["gate_label"] == "built-in-gates-only")
        code, plan = attach(pid)
        check("attach pack pin", code == 200 and plan["witness"]["attached"] is True
              and plan["witness"]["pack_version"] == 1
              and len(plan["witness"]["intent_hash"]) == 64, str(plan.get("witness"))[:300])
        hits0 = fw_state()["device_hits"]
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        check("pre-check PASS gate open", code == 200
              and plan["witness_check"]["verdict"] == "PASS"
              and plan["witness_check"]["gate_allowed"] is True, str(plan.get("witness_check")))
        check("evidence ref only, raw not cached in detail",
              "evidence_url" in json.dumps(plan["witness"]["pre"]["evidence_ref"])
              and "RAW-MOCK-SAMPLE" not in json.dumps(plan))
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        check("idempotent pre retry: no duplicate device hit",
              fw_state()["device_hits"] == hits0 + 1, str(fw_state()["device_hits"]))
        code, plan = approve(pid)
        check("approve with witness pin", code == 200 and plan["state"] == "approved", str(plan)[:200])
        code, man = req(PORT, "GET", f"/api/push-plans/{pid}/manifest", token=op)
        mw = man["manifests"][0]["witness"]
        check("manifest pins pack+intent+pre_run",
              mw["pack_id"] == "pack-mock-1" and mw["pack_version"] == 1
              and bool(mw["pre_run_id"]) and len(mw["intent_hash"]) == 64, str(mw))
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("submit gated open", code == 200 and plan["state"] == "submitted", str(plan)[:200])
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        check("post PASS completes", plan["state"] == "completed"
              and plan["witness"]["post"]["verdict"] == "PASS", str(plan["state"]))

        # B: pre FAIL blocks submit; detach escape + re-approval
        control(verdicts={"pre": "FAIL", "post": "PASS"})
        pid = make_plan("witness-pre-fail"); attach(pid)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        check("pre FAIL gate closed", plan["witness_check"]["verdict"] == "FAIL"
              and plan["witness_check"]["gate_allowed"] is False)
        approve(pid)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("pre FAIL submit refused, stays approved",
              code == 409 and j.get("kind") == "witness_gate_closed"
              and j.get("verdict") == "FAIL", str(j))
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/witness/detach",
                      {"reason": "x", "acknowledge_built_in_gates_only": True}, op)
        check("operator cannot detach", code == 403, str(j))
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/witness/detach",
                         {"reason": "witness pack wrong for this change",
                          "acknowledge_built_in_gates_only": True}, appr)
        check("detach -> re-approval, built-in label",
              code == 200 and plan["state"] == "awaiting_approval"
              and plan["gate_label"] == "built-in-gates-only"
              and plan["detach"]["reapproval_required"] is True, str(plan)[:300])
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/approve",
                         {"acknowledge_simulated_capability": True}, appr)
        check("re-approve after detach", code == 200 and plan["state"] == "approved")
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        code, plan = req(PORT, "GET", f"/api/push-plans/{pid}", token=op)
        check("built-in-only completes after detach", plan["state"] == "completed")

        # C: PWW pre+post audited ack
        control(verdicts={"pre": "PASS_WITH_WARNINGS", "post": "PASS_WITH_WARNINGS"})
        pid = make_plan("witness-pww"); attach(pid)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        check("pre PWW requires ack", plan["witness_check"]["requires_ack"] is True
              and plan["witness_check"]["gate_allowed"] is False)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/witness/ack",
                      {"stage": "pre", "ack_reason": "accepted"}, op)
        check("operator cannot ack warnings", code == 403, str(j))
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/witness/ack",
                      {"stage": "pre", "ack_reason": ""}, appr)
        check("ack reason required", code == 403, str(j))
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/witness/ack",
                         {"stage": "pre", "ack_reason": "version warn accepted"}, appr)
        check("approver ack recorded", code == 200
              and plan["witness"]["pre"]["warning_ack"]["actor"] == "approver1")
        approve(pid)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("PWW+ack submit open", code == 200 and plan["state"] == "submitted", str(plan)[:200])
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        check("post PWW blocks complete", plan["state"] == "verification_required"
              and plan["targets"][0]["post_check_state"] == "witness_blocked_builtin_verified",
              str(plan["targets"]))
        hits = fw_state()["device_hits"]
        req(PORT, "POST", f"/api/push-plans/{pid}/witness/ack",
            {"stage": "post", "ack_reason": "post warn accepted"}, appr)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        check("post PWW+ack completes on re-poll, idempotent post",
              plan["state"] == "completed" and fw_state()["device_hits"] == hits,
              f"{plan['state']} hits {hits}->{fw_state()['device_hits']}")

        # D: post FAIL blocks complete, rollback offered not auto, detach escape
        control(verdicts={"pre": "PASS", "post": "FAIL"})
        pid = make_plan("witness-post-fail"); attach(pid)
        req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        approve(pid)
        req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        check("post FAIL not verified, no auto-rollback",
              plan["state"] == "verification_required"
              and "rollback offered, never auto" in plan["targets"][0]["error"], str(plan["targets"]))
        req(PORT, "POST", f"/api/push-plans/{pid}/witness/detach",
            {"reason": "pack defect confirmed", "acknowledge_built_in_gates_only": True}, appr)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        check("detach escape completes built-in-only",
              plan["state"] == "completed"
              and plan["targets"][0]["post_check_state"] == "verified_built_in_gates_only",
              str(plan["targets"]))

        # E: UNKNOWN pre + adapter down/timeout at submit block
        control(verdicts={"pre": "UNKNOWN", "post": "PASS"})
        pid = make_plan("witness-unknown"); attach(pid)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        approve(pid)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("UNKNOWN pre submit refused", code == 409 and j.get("verdict") == "UNKNOWN", str(j))
        req(PORT, "POST", f"/api/push-plans/{pid}/cancel", {}, op)

        control(verdicts={"pre": "PASS", "post": "PASS"})
        pid = make_plan("witness-down"); attach(pid)
        req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        approve(pid)
        control(down=True)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("adapter down at submit = UNKNOWN blocked",
              code == 409 and j.get("verdict") == "UNKNOWN", str(j))
        control(down=False, delay_secs=3)
        req(PORT, "PUT", "/api/settings", {"forgewitness_timeout_secs": 1}, admin)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("adapter timeout at submit = UNKNOWN blocked",
              code == 409 and j.get("verdict") == "UNKNOWN", str(j))
        control(delay_secs=0)
        req(PORT, "PUT", "/api/settings", {"forgewitness_timeout_secs": 5}, admin)
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("submit recovers when adapter back", code == 200 and plan["state"] == "submitted")
        req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)

        # F: pack change after approval invalidates
        pid = make_plan("witness-pack-change"); attach(pid)
        req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, op)
        approve(pid)
        control(pack={"id": "pack-mock-1", "version": 2, "hash": "b" * 64})
        code, plan = attach(pid)
        check("pack change after approval invalidates",
              code == 409 and plan["state"] == "invalidated"
              and plan.get("kind") == "witness_pack_changed_after_approval", str(plan)[:300])
        control(pack={"id": "pack-mock-1", "version": 1, "hash": "a" * 64})

        # viewer read-only witness view
        code, j = req(PORT, "GET", f"/api/push-plans/{pid}/witness", token=viewer)
        check("viewer can read witness refs", code == 200 and "witness" in j)
        code, _ = req(PORT, "POST", f"/api/push-plans/{pid}/witness/pre-check", {}, viewer)
        check("viewer cannot run witness check", code == 403, str(code))

        # DB scan: token value + raw evidence never stored
        srv.terminate(); srv.wait(timeout=10); procs.remove(srv)
        blob = b""
        for root, _, files in os.walk(f"{td}/data"):
            for f in files:
                blob += open(os.path.join(root, f), "rb").read()
        check("DB has no witness token value", FW_TOKEN.encode() not in blob)
        check("DB has no raw mock evidence", b"RAW-MOCK-SAMPLE" not in blob)

        srv2 = boot(PORT + 1, True, f"{td}/data"); procs.append(srv2)
        code, _ = req(PORT + 1, "GET", "/")
        check("--no-ui GUI 404", code == 404)
        tok2 = login.__wrapped__ if hasattr(login, "__wrapped__") else None
        _, j = req(PORT + 1, "POST", "/api/auth/login",
                   {"username": "operator1", "password": "e2e-user-password"})
        code, j = req(PORT + 1, "GET", f"/api/push-plans/{pid}/witness", token=j["token"])
        check("--no-ui witness API works", code == 200 and "witness" in j)
    finally:
        for p in procs:
            try: p.terminate()
            except Exception: pass

print(f"\nE2E WITNESS ADAPTER: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
