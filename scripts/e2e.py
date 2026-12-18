#!/usr/bin/env python3
"""ForgeCTM M1 E2E: boots both modes, exercises the API end to end.
Usage: python3 scripts/e2e.py [path-to-binary]"""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/forgectm"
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
        with urllib.request.urlopen(r, timeout=5) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.startswith(("{", "[")) else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw

def boot(port, no_ui, data):
    env = {**os.environ, "FORGECTM_ADMIN_PASSWORD": "e2e-admin-password"}
    args = [BIN, "serve", "--port", str(port), "--data-dir", data] + (["--no-ui"] if no_ui else [])
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            req(port, "GET", "/api/health"); return p
        except Exception: time.sleep(0.2)
    p.kill(); raise RuntimeError("server did not start")

with tempfile.TemporaryDirectory() as td:
    # ---- GUI mode ----
    p = boot(18641, False, f"{td}/gui")
    try:
        code, html = req(18641, "GET", "/")
        check("GUI 200", code == 200 and "ForgeCTM" in html)
        code, _ = req(18641, "GET", "/api/health")
        check("unauthenticated API 401", code == 401)
        code, j = req(18641, "POST", "/api/auth/login",
                      {"username": "admin", "password": "e2e-admin-password"})
        check("login", code == 200 and j.get("token"))
        tok = j["token"]
        code, h = req(18641, "GET", "/api/health", token=tok)
        check("health gui+api", code == 200 and h["mode"] == "gui+api" and h["gui"] is True)
        code, spec = req(18641, "GET", "/api/openapi.json", token=tok)
        check("openapi paths", code == 200 and len(spec["paths"]) >= 25, str(len(spec.get("paths", {}))))
        # variable layers
        req(18641, "PUT", "/api/variables/global/-", {"vars": {"ntp_server": "10.0.0.1", "dns": "10.0.0.53"}}, tok)
        req(18641, "PUT", "/api/variables/site/Pune", {"vars": {"ntp_server": "10.20.0.10"}}, tok)
        code, j = req(18641, "PUT", "/api/variables/global/-",
                      {"vars": {"password": "plaintext123"}}, tok)
        check("plaintext secret in vars rejected 422", code == 422)
        # device + import
        code, dev = req(18641, "POST", "/api/devices",
            {"name": "leaf-01", "site": "Pune", "country": "IN", "role": "leaf",
             "vendor": "Arista", "os_family": "EOS", "mgmt_ip": "10.20.4.21/24",
             "tags": ["prod"]}, tok)
        check("create device", code == 201)
        did = dev["id"]
        code, imp = req(18641, "POST", "/api/import/forgesot",
            {"devices": [{"name": "leaf-02", "site": {"name": "Pune", "country": "IN"},
                          "device_role": "leaf", "platform": "EOS", "primary_ip": "10.20.4.22/24"}]}, tok)
        check("forgesot-shaped import", code == 200 and imp["imported"] == 1)
        # template CRUD + version
        body = ("hostname {{ device.name }}\n"
                " ip {{ device.mgmt_ip | ip_address }} {{ device.mgmt_ip | ip_netmask }}\n"
                "ntp server {{ ntp_server }}\n"
                "snmp-server community {{ secret(\"vault://network/snmp/ro\", version=3) }} ro")
        code, tpl = req(18641, "POST", "/api/templates",
            {"name": "eos-base", "vendor": "Arista", "os_family": "EOS",
             "selector": {"role": "leaf"}, "features": ["interfaces", "vlans"], "body": body}, tok)
        check("create template v1", code == 201 and tpl["latest_version"] == 1)
        tid = tpl["id"]
        code, tpl2 = req(18641, "PUT", f"/api/templates/{tid}",
                         {"body": body + "\n! v2", "note": "comment"}, tok)
        check("update creates v2", code == 200 and tpl2["latest_version"] == 2)
        code, v1 = req(18641, "GET", f"/api/templates/{tid}/versions/1", token=tok)
        check("v1 still readable", code == 200 and "v2" not in v1["body"])
        # validation: syntax vs capability distinct; unsupported feature loud
        code, val = req(18641, "POST", f"/api/templates/{tid}/validate", {"device_id": did}, tok)
        check("validate ok", code == 200 and val["syntax_valid"] and val["capability_validated"])
        code, bad = req(18641, "POST", "/api/templates",
            {"name": "eos-copp", "vendor": "Arista", "os_family": "EOS",
             "features": ["copp"], "body": "hostname {{ device.name }}"}, tok)
        code, val2 = req(18641, "POST", f"/api/templates/{bad['id']}/validate", {"device_id": did}, tok)
        check("unsupported capability not validated", val2["syntax_valid"] and not val2["capability_validated"])
        code, chk = req(18641, "POST", "/api/capability/check",
                        {"vendor": "Arista", "os_family": "EOS", "feature": "copp"}, tok)
        check("capability check unsupported 422", code == 422 and chk["loud_failure"])
        code, m = req(18641, "GET", "/api/capability-matrix", token=tok)
        check("capability matrix migrated", code == 200 and len(m["plugins"]) == 3
              and "intent-to-config" in m["provenance"]["migrated_from"])
        # render: layered vars (site wins), redacted secret, diff
        baseline = "hostname leaf-01\nsnmp-server community S3cretValue ro\nntp server 10.0.0.99"
        code, r = req(18641, "POST", "/api/render",
                      {"template_id": tid, "device_id": did, "baseline_text": baseline}, tok)
        entry = r["renders"][0] if code == 200 else {}
        check("render 200", code == 200, str(r)[:200])
        check("site layer wins", "ntp server 10.20.0.10" in entry.get("redacted_text", ""))
        check("secret redacted placeholder", "<redacted:vault://network/snmp/ro@v3>" in entry.get("redacted_text", ""))
        check("diff redacts baseline secret", "S3cretValue" not in json.dumps(entry.get("diff", {})))
        check("render stored", bool(entry.get("render_id")))
        code, stored = req(18641, "GET", f"/api/renders/{entry['render_id']}", token=tok)
        check("stored render redacted", code == 200 and "S3cretValue" not in json.dumps(stored))
        # loud failures
        code, r2 = req(18641, "POST", "/api/render",
                       {"template_id": tid, "device_id": did, "extra_vars": {"ntp_server": None}}, tok)
        # null override renders empty or fails; missing var template must fail:
        code, mt = req(18641, "POST", "/api/templates",
                       {"name": "needs-var", "body": "x {{ missing_var }}"}, tok)
        code, r3 = req(18641, "POST", "/api/render",
                       {"template_id": mt["id"], "device_id": did}, tok)
        check("missing variable render 422 loud", code == 422 and r3.get("issues"))
        code, uf = req(18641, "POST", "/api/templates",
                       {"name": "bad-filter", "body": "{{ x | nosuchfilter }}"}, tok)
        check("unsupported filter template 422", code == 422)
        # selector bulk render
        code, bulk = req(18641, "POST", "/api/render",
                         {"template_id": tid, "all_matching": True}, tok)
        check("selector bulk render 2 devices", code == 200 and len(bulk["renders"]) == 2,
              str(bulk)[:200])
        # api token auth + viewer read-only
        code, tk = req(18641, "POST", "/api/tokens", {"name": "e2e"}, tok)
        check("create api token", code == 201 and tk["token"].startswith("fctm_"))
        code, me = req(18641, "GET", "/api/auth/me", token=tk["token"])
        check("api token auth", code == 200 and me["via"] == "api_token")
        req(18641, "POST", "/api/users",
            {"username": "viewer1", "password": "viewer-password", "role": "viewer"}, tok)
        _, vj = req(18641, "POST", "/api/auth/login",
                    {"username": "viewer1", "password": "viewer-password"})
        code, _ = req(18641, "POST", "/api/devices", {"name": "nope"}, vj["token"])
        check("viewer write 403", code == 403)
        # audit actor
        code, au = req(18641, "GET", "/api/audit?limit=50", token=tok)
        actions = {(a["actor"], a["action"]) for a in au["audit"]}
        check("audit actor recorded", ("admin", "render") in actions
              and ("admin", "template.create") in actions, str(actions)[:200])
    finally:
        p.terminate()
    # ---- API-only mode ----
    p = boot(18642, True, f"{td}/api")
    try:
        code, _ = req(18642, "GET", "/")
        check("--no-ui GUI 404", code == 404)
        code, _ = req(18642, "GET", "/api/health")
        check("--no-ui unauthenticated 401", code == 401)
        _, j = req(18642, "POST", "/api/auth/login",
                   {"username": "admin", "password": "e2e-admin-password"})
        code, h = req(18642, "GET", "/api/health", token=j["token"])
        check("--no-ui API works", code == 200 and h["mode"] == "api-only" and h["gui"] is False)
    finally:
        p.terminate()

print(f"\nE2E: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
