#!/usr/bin/env python3
"""ForgeCTM M4 E2E: push plans via fake-RunForge fixture + fake SSH
devices, both serve modes. Simulated only: no real RunForge/device.
Usage: python3 scripts/e2e_m4.py [path-to-binary]"""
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
        with urllib.request.urlopen(r, timeout=20) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.startswith(("{", "[")) else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw

def cfg(name, ntp, secret=False):
    s = f"hostname {name}\n!\ninterface Management1\n   ip address 10.20.4.21/24\n!\nntp server {ntp}\n"
    if secret:
        s += "snmp-server community S3cretCommunity ro\n"
    return s

def start_fake_device(port, config_text, td, tag):
    path = f"{td}/fake-{tag}.cfg"
    open(path, "w").write(config_text)
    env = {**os.environ, "FORGECTM_FAKE_PASSWORD": "example-lab-password"}
    p = subprocess.Popen([BIN, "fake-device", "--port", str(port),
                          "--username", "readonly", "--config-file", path],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = p.stdout.readline()
    assert "fake-device listening" in line, line
    return p, path

def boot(port, no_ui, data):
    env = {**os.environ, "FORGECTM_ADMIN_PASSWORD": "e2e-admin-password",
           "FORGECTM_BACKUP_PASSPHRASE": "e2e-backup-passphrase",
           "DEVICE_PW": "example-lab-password", "RF_TOKEN": "test-token"}
    args = [BIN, "serve", "--port", str(port), "--data-dir", data] + (["--no-ui"] if no_ui else [])
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            req(port, "GET", "/api/health"); return p
        except Exception: time.sleep(0.2)
    p.kill(); raise RuntimeError("server did not start")

def login(port, user, pw):
    _, j = req(port, "POST", "/api/auth/login", {"username": user, "password": pw})
    return j["token"]

PORT = 18671
RF = 19091
with tempfile.TemporaryDirectory() as td:
    procs = []
    try:
        # fake RunForge fixture
        rf = subprocess.Popen([sys.executable, f"{ROOT}/scripts/fake_runforge.py",
                               "--port", str(RF), "--token", "test-token"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        procs.append(rf)
        line = rf.stdout.readline()
        assert "fake" in line.lower(), line
        devices = {}
        for i, name in enumerate(["leaf-01", "leaf-02", "leaf-03", "leaf-04", "leaf-05"]):
            p, path = start_fake_device(12251 + i, cfg(name, "10.20.0.99", secret=(name == "leaf-01")), td, name)
            procs.append(p); devices[name] = path
        # register simulated apply targets with fixture
        code, _ = req(RF, "POST", "/__control",
                      {"devices": {n: {"config_file": devices[n], "mode": "success"}
                                   for n in devices}})
        check("fake-runforge control", code == 200, str(code))

        srv = boot(PORT, False, f"{td}/data"); procs.append(srv)
        code, html = req(PORT, "GET", "/")
        check("GUI 200 M4 push plans", code == 200 and "Push Plans" in html and "Executions" in html)
        code, _ = req(PORT, "GET", "/api/push-plans")
        check("unauthenticated 401", code == 401)
        admin = login(PORT, "admin", "e2e-admin-password")
        for user, role in [("operator1", "operator"), ("approver1", "approver"), ("viewer1", "viewer")]:
            code, _ = req(PORT, "POST", "/api/users",
                          {"username": user, "password": "e2e-user-password", "role": role}, admin)
            assert code in (200, 201), (user, code)
        op = login(PORT, "operator1", "e2e-user-password")
        appr = login(PORT, "approver1", "e2e-user-password")
        viewer = login(PORT, "viewer1", "e2e-user-password")
        code, h = req(PORT, "GET", "/api/health", token=admin)
        check("health M4 + runforge unconfigured", h["milestone"] in ("M4","M5","M5+forgewitness-adapter")
              and h["runforge_configured"] is False, str(h)[:200])
        code, spec = req(PORT, "GET", "/api/openapi.json", token=admin)
        check("openapi push paths", "/api/push-plans" in spec["paths"]
              and "/api/executions" in spec["paths"], str(len(spec["paths"])))

        # template + devices + collect + render
        code, tmpl = req(PORT, "POST", "/api/templates",
            {"name": "eos-intended", "vendor": "Arista", "os_family": "EOS",
             "body": "hostname {{ device.name }}\n!\ninterface Management1\n   ip address 10.20.4.21/24\n!\nntp server 10.20.0.10\n"}, op)
        tid = tmpl["id"]
        dids, rids = {}, {}
        for i, name in enumerate(devices):
            code, dev = req(PORT, "POST", "/api/devices",
                {"name": name, "site": "Pune", "role": "leaf", "vendor": "Arista",
                 "os_family": "EOS", "mgmt_ip": "10.20.4.21/24"}, op)
            did = dev["id"]; dids[name] = did
            req(PORT, "PUT", f"/api/devices/{did}/collection",
                {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": 12251 + i,
                 "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW"}, op)
            code, col = req(PORT, "POST", f"/api/devices/{did}/collect", {}, op)
            assert code == 200, (name, col)
            code, rend = req(PORT, "POST", "/api/render",
                             {"template_id": tid, "device_id": did}, op)
            rids[name] = rend["renders"][0]["render_id"]

        def make_plan(names, **kw):
            body = {"name": kw.pop("name", "plan"), "source_type": "render",
                    "targets": [{"device_id": dids[n], "render_id": rids[n]} for n in names], **kw}
            return req(PORT, "POST", "/api/push-plans", body, op)

        def approve_flow(plan_id, ack=True):
            req(PORT, "POST", f"/api/push-plans/{plan_id}/simulate", {}, op)
            req(PORT, "POST", f"/api/push-plans/{plan_id}/request-approval", {}, op)
            return req(PORT, "POST", f"/api/push-plans/{plan_id}/approve",
                       {"acknowledge_simulated_capability": ack}, appr)

        # viewer cannot create
        code, _ = req(PORT, "POST", "/api/push-plans",
                      {"name": "x", "source_type": "render", "targets": []}, viewer)
        check("viewer create plan 403", code == 403, str(code))

        # main wave plan leaf-01+leaf-02, wave_size 1
        code, plan = make_plan(["leaf-01", "leaf-02"], name="ntp-fix-waves", wave_size=1)
        check("create push plan draft", code == 201 and plan["state"] == "draft", str(plan)[:300])
        pid = plan["id"]
        check("plan hash + rollback labelled", bool(plan["plan_hash"])
              and plan["targets"][0]["rollback_supported"] is True
              and "simulated" in plan["targets"][0]["capability_label"])
        code, man = req(PORT, "GET", f"/api/push-plans/{pid}/manifest", token=op)
        m0 = man["manifests"][0]
        check("manifest pinned fields", m0["schema_version"].startswith("forgectm-push-manifest")
              and bool(m0["manifest_hash"]) and bool(m0["preconditions"]["pre_push_backup_hash"])
              and m0["artifact"]["contains_resolved_secrets"] is False)
        code, sim = req(PORT, "POST", f"/api/push-plans/{pid}/simulate", {}, op)
        check("simulate dry-run", code == 200 and sim["state"] == "simulation")
        code, _ = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("submit before approval 409", code == 409, str(code))
        req(PORT, "POST", f"/api/push-plans/{pid}/request-approval", {}, op)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/approve",
                      {"acknowledge_simulated_capability": True}, op)
        check("operator cannot approve 403", code == 403, str(j))
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/approve", {}, appr)
        check("simulated ack required 403", code == 403, str(j))
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/approve",
                         {"acknowledge_simulated_capability": True}, appr)
        check("approve SoD ok", code == 200 and plan["state"] == "approved"
              and plan["approved_by"] == "approver1", str(plan)[:200])
        # RunForge unconfigured: loud, stays approved
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("unconfigured submit 503 loud", code == 503
              and j.get("kind") == "runforge_unconfigured", str(j))
        code, plan = req(PORT, "GET", f"/api/push-plans/{pid}", token=op)
        check("still approved-not-submitted", plan["state"] == "approved")
        # configure RunForge (token by ref only)
        code, j = req(PORT, "PUT", "/api/settings",
                      {"runforge_base_url": f"http://127.0.0.1:{RF}",
                       "runforge_project_id": "p1", "runforge_template_id": "t1",
                       "runforge_token_ref": "env:RF_TOKEN"}, admin)
        check("configure runforge", code == 200, str(j))
        code, j = req(PORT, "PUT", "/api/settings",
                      {"runforge_token_ref": "plaintext-token-value"}, admin)
        check("plaintext token ref refused", code == 400, str(code))
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/submit", {}, op)
        check("submit wave1", code == 200 and plan["state"] == "submitted", str(plan)[:300])
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        states = {t["device_name"]: t["state"] for t in plan["targets"]}
        check("wave1 verified, wave2 submitted", states.get("leaf-01") == "completed"
              and states.get("leaf-02") == "submitted", str(states))
        check("leaf-01 config applied by executor fixture",
              "ntp server 10.20.0.10" in open(devices["leaf-01"]).read())
        code, plan = req(PORT, "POST", f"/api/push-plans/{pid}/poll", {}, op)
        check("plan completed verified", plan["state"] == "completed", str([(t["device_name"],t["state"],t["error"]) for t in plan["targets"]])+str(plan.get("poll")))
        code, ex = req(PORT, "GET", f"/api/executions?plan_id={pid}", token=op)
        check("execution history correlated", len(ex["executions"]) == 2
              and all(e["runforge_execution_id"] for e in ex["executions"]), str(ex)[:300])

        # SoD: creator admin cannot approve own plan
        code, plan2 = req(PORT, "POST", "/api/push-plans",
            {"name": "sod", "source_type": "render",
             "targets": [{"device_id": dids["leaf-03"], "render_id": rids["leaf-03"]}]}, admin)
        pid2 = plan2["id"]
        req(PORT, "POST", f"/api/push-plans/{pid2}/simulate", {}, admin)
        req(PORT, "POST", f"/api/push-plans/{pid2}/request-approval", {}, admin)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid2}/approve",
                      {"acknowledge_simulated_capability": True}, admin)
        check("SoD creator cannot approve", code == 403 and "separation of duties" in j["error"], str(j))
        req(PORT, "POST", f"/api/push-plans/{pid2}/cancel", {}, admin)

        # mismatch: out-of-band change after approval -> invalidated
        code, plan3 = make_plan(["leaf-03"], name="mismatch")
        pid3 = plan3["id"]; approve_flow(pid3)
        open(devices["leaf-03"], "w").write(cfg("leaf-03", "10.20.0.77"))
        code, j = req(PORT, "POST", f"/api/push-plans/{pid3}/submit", {}, op)
        check("pre-push hash mismatch 409", code == 409
              and j.get("kind") == "pre_push_hash_mismatch", str(j))
        code, plan3 = req(PORT, "GET", f"/api/push-plans/{pid3}", token=op)
        check("plan invalidated, no execution", plan3["state"] == "invalidated")

        # expiry: ttl 1s, approve, wait, submit -> expired
        open(devices["leaf-03"], "w").write(cfg("leaf-03", "10.20.0.99"))
        req(PORT, "POST", f"/api/devices/{dids['leaf-03']}/collect", {}, op)
        code, plan4 = make_plan(["leaf-03"], name="expiry", artifact_ttl_secs=1)
        pid4 = plan4["id"]; approve_flow(pid4)
        time.sleep(1.3)
        code, j = req(PORT, "POST", f"/api/push-plans/{pid4}/submit", {}, op)
        check("expired artifact submit refused", code in (409, 410), str((code, j)))
        code, plan4 = req(PORT, "GET", f"/api/push-plans/{pid4}", token=op)
        check("plan expired + shredded", plan4["state"] == "expired", plan4["state"])

        # abort threshold: leaf-04 executor fails, leaf-05 wave2 aborted
        req(RF, "POST", "/__control",
            {"devices": {"leaf-04": {"config_file": devices["leaf-04"], "mode": "fail"}}})
        code, plan5 = make_plan(["leaf-04", "leaf-05"], name="abort",
                                wave_size=1, abort_threshold_percent=1)
        pid5 = plan5["id"]; approve_flow(pid5)
        req(PORT, "POST", f"/api/push-plans/{pid5}/submit", {}, op)
        code, plan5 = req(PORT, "POST", f"/api/push-plans/{pid5}/poll", {}, op)
        states = {t["device_name"]: t["state"] for t in plan5["targets"]}
        check("abort stops later wave", states.get("leaf-04") == "failed"
              and states.get("leaf-05") == "aborted", str(states))
        check("abort plan failed", plan5["state"] == "failed", plan5["state"])

        # remediation-source plan creation (advisory -> push artifact)
        code, rem = req(PORT, "POST", "/api/remediation-plans",
                        {"device_id": dids["leaf-05"]}, op)
        code, plan6 = req(PORT, "POST", "/api/push-plans",
            {"name": "remediation-push", "source_type": "remediation",
             "remediation_plan_ids": [rem["id"]]}, op)
        check("remediation push plan created", code == 201
              and plan6["source_type"] == "remediation", str(plan6)[:300])
        if code == 201:
            req(PORT, "POST", f"/api/push-plans/{plan6['id']}/cancel", {}, op)

        # rollback of completed plan
        code, j = req(PORT, "POST", f"/api/push-plans/{pid}/rollback", {}, op)
        check("rollback secret ack required", code == 403, str(j))
        code, rb = req(PORT, "POST", f"/api/push-plans/{pid}/rollback",
                       {"acknowledge_rollback_secret_transfer": True}, op)
        check("rollback plan created", code == 201 and rb["kind"] == "rollback", str(rb)[:300])
        rbid = rb["id"]; approve_flow(rbid)
        code, rb = req(PORT, "POST", f"/api/push-plans/{rbid}/submit", {}, op)
        check("rollback submit wave1", code == 200, str(rb)[:200])
        req(PORT, "POST", f"/api/push-plans/{rbid}/poll", {}, op)
        code, rb = req(PORT, "POST", f"/api/push-plans/{rbid}/poll", {}, op)
        check("rollback completed", rb["state"] == "completed", str([(t["device_name"],t["state"],t["error"]) for t in rb["targets"]])+str(rb.get("poll")))
        check("config restored to pre-push", "ntp server 10.20.0.99" in open(devices["leaf-01"]).read())
        code, plan = req(PORT, "GET", f"/api/push-plans/{pid}", token=op)
        check("parent marked rolled_back", plan["state"] == "rolled_back", plan["state"])

        # no direct-push routes in ForgeCTM (ZTP enrollments exist from M5)
        for path in [f"/api/push-plans/{pid}/execute", f"/api/devices/{dids['leaf-01']}/push",
]:  # ZTP enrollments exist from M5
            code, _ = req(PORT, "POST", path, {}, op)
            check(f"no direct route {path}", code in (404, 405), str(code))

        # DB byte-scan: rollback secret never plaintext at rest
        srv.terminate(); srv.wait(timeout=10); procs.remove(srv)
        blob = b""
        for root, _, files in os.walk(f"{td}/data"):
            for f in files:
                blob += open(os.path.join(root, f), "rb").read()
        check("DB has no plaintext secret", b"S3cretCommunity" not in blob)

        # --no-ui same data: API full, GUI 404
        srv2 = boot(PORT + 1, True, f"{td}/data"); procs.append(srv2)
        code, _ = req(PORT + 1, "GET", "/")
        check("--no-ui GUI 404", code == 404)
        tok2 = login(PORT + 1, "operator1", "e2e-user-password")
        code, plan = req(PORT + 1, "GET", f"/api/push-plans/{pid}", token=tok2)
        check("--no-ui push plan API works", code == 200 and plan["state"] == "rolled_back")
        code, h = req(PORT + 1, "GET", "/api/health", token=tok2)
        check("--no-ui health M4", h["mode"] == "api-only" and h["milestone"] in ("M4","M5","M5+forgewitness-adapter"))
    finally:
        for p in procs:
            try: p.terminate()
            except Exception: pass

print(f"\nE2E M4: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
