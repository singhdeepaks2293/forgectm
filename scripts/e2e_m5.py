#!/usr/bin/env python3
"""ForgeCTM M5 E2E: Day-0 ZTP fake-device flow, both serve modes +
HTTPS bootstrap listener. Simulated only: no real device/DHCP.
Usage: python3 scripts/e2e_m5.py [path-to-binary]"""
import json, os, ssl, subprocess, sys, tempfile, time, urllib.request, urllib.error

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/release/forgectm"
passed = failed = 0

def check(name, cond, extra=""):
    global passed, failed
    if cond: passed += 1; print(f"  ok  {name}")
    else: failed += 1; print(f"FAIL  {name} {extra}")

def req(port, method, path, body=None, token=None, headers=None, https=False):
    proto = "https" if https else "http"
    r = urllib.request.Request(f"{proto}://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {}),
                 **(headers or {})})
    ctx = ssl._create_unverified_context() if https else None
    try:
        with urllib.request.urlopen(r, timeout=20, context=ctx) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.startswith(("{", "[")) else raw), dict(resp.headers)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw), dict(e.headers)
        except Exception: return e.code, raw, dict(e.headers)

def boot(port, no_ui, data, extra_env=None):
    env = {**os.environ, "FORGECTM_ADMIN_PASSWORD": "e2e-admin-password",
           "FORGECTM_BACKUP_PASSPHRASE": "e2e-backup-passphrase", **(extra_env or {})}
    args = [BIN, "serve", "--port", str(port), "--data-dir", data] + (["--no-ui"] if no_ui else [])
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            req(port, "GET", "/api/health"); return p
        except Exception: time.sleep(0.2)
    p.kill(); raise RuntimeError("server did not start")

def login(port, user, pw):
    _, j, _ = req(port, "POST", "/api/auth/login", {"username": user, "password": pw})
    return j["token"]

PORT = 18681
with tempfile.TemporaryDirectory() as td:
    procs = []
    try:
        srv = boot(PORT, False, f"{td}/data"); procs.append(srv)
        code, html, _ = req(PORT, "GET", "/")
        check("GUI 200 M5 ZTP", code == 200 and "Day-0 ZTP" in html)
        code, _, _ = req(PORT, "GET", "/api/ztp/enrollments")
        check("unauthenticated operator 401", code == 401)
        admin = login(PORT, "admin", "e2e-admin-password")
        for user, role in [("operator1", "operator"), ("viewer1", "viewer")]:
            req(PORT, "POST", "/api/users",
                {"username": user, "password": "e2e-user-password", "role": role}, admin)
        op = login(PORT, "operator1", "e2e-user-password")
        viewer = login(PORT, "viewer1", "e2e-user-password")
        code, h, _ = req(PORT, "GET", "/api/health", token=op)
        check("health M5 ztp default-off", h["milestone"] in ("M5","M5+forgewitness-adapter") and h["ztp_enabled"] is False
              and h["ztp_pending_claims"] == 0, str(h)[:200])
        code, spec, _ = req(PORT, "GET", "/api/openapi.json", token=op)
        check("openapi ztp paths", "/api/ztp/enrollments" in spec["paths"]
              and "/ztp/v1/claim" in spec["paths"] and "/ztp/v1/config" in spec["paths"])

        code, tmpl, _ = req(PORT, "POST", "/api/templates",
            {"name": "eos-bootstrap", "vendor": "Arista", "os_family": "EOS",
             "body": "hostname {{ device.name }}\n!\ninterface Management1\n   ip address 10.20.9.7/24\n!\nntp server 10.20.0.10\nsnmp-server community {{ secret(\"vault://ztp/snmp\", version=1) }} ro\n"}, op)
        tid = tmpl["id"]
        code, enr, _ = req(PORT, "POST", "/api/ztp/enrollments",
            {"serial": "EOS-1111", "mac": "aa:bb:cc:dd:ee:01", "device_name": "spine-07",
             "site": "London", "role": "spine", "vendor": "Arista", "os_family": "EOS",
             "template_id": tid, "bootstrap_cred_ref": "vault://ztp/bootstrap"}, op)
        check("allowlist pre-register", code == 201 and enr["enrollment"]["state"] == "expected", str(enr)[:200])
        eid = enr["enrollment"]["id"]
        code, _, _ = req(PORT, "POST", "/api/ztp/enrollments",
                         {"serial": "EOS-2222"}, viewer)
        check("viewer create enrollment 403", code == 403)

        # endpoint default-off refuses claim
        code, j, _ = req(PORT, "POST", "/ztp/v1/claim",
                         {"serial": "EOS-1111", "mac": "aa:bb:cc:dd:ee:01"})
        check("claim refused endpoint off 503", code == 503, str(j))
        # enable but HTTP not acknowledged -> refused loudly
        req(PORT, "PUT", "/api/settings", {"ztp_enabled": True}, admin)
        code, j, _ = req(PORT, "POST", "/ztp/v1/claim",
                         {"serial": "EOS-1111", "mac": "aa:bb:cc:dd:ee:01"})
        check("http claim refused without ack 403", code == 403 and "not secure" in j["error"], str(j))
        req(PORT, "PUT", "/api/settings", {"ztp_http_ack_isolated_network": True}, admin)
        # wrong MAC
        code, _, _ = req(PORT, "POST", "/ztp/v1/claim",
                         {"serial": "EOS-1111", "mac": "aa:bb:cc:dd:ee:99"})
        check("mac mismatch 409", code == 409)
        # correct claim -> pending confirm + receipt
        code, claim, _ = req(PORT, "POST", "/ztp/v1/claim",
                             {"serial": "eos-1111", "mac": "AA-BB-CC-DD-EE-01"})
        check("allowlisted claim pending confirm", code == 202
              and claim["state"] == "claimed_pending_confirm" and claim["allowlisted"] is True, str(claim))
        receipt = claim["claim_receipt"]
        code, st, _ = req(PORT, "POST", "/ztp/v1/claim/status",
                          {"serial": "EOS-1111", "claim_receipt": receipt})
        check("status pending, no token yet", code == 200 and st["state"] == "claimed_pending_confirm"
              and "token" not in st, str(st))
        code, _, _ = req(PORT, "POST", f"/api/ztp/enrollments/{eid}/confirm", {}, viewer)
        check("viewer confirm 403", code == 403)
        code, conf, _ = req(PORT, "POST", f"/api/ztp/enrollments/{eid}/confirm", {}, op)
        check("owner confirm renders+pins", code == 200
              and conf["enrollment"]["state"] == "confirmed"
              and len(conf["rendered"]["config_hash"]) == 64, str(conf)[:300])
        code, det, _ = req(PORT, "GET", f"/api/ztp/enrollments/{eid}", token=op)
        prev = det["enrollment"]["config_preview_redacted"]
        check("redacted preview, secret ref only", "hostname spine-07" in prev
              and "vault://ztp/snmp" in prev and "S3cret" not in prev, prev)
        # token once via claim status
        code, st, _ = req(PORT, "POST", "/ztp/v1/claim/status",
                          {"serial": "EOS-1111", "claim_receipt": receipt})
        check("token issued once via status", code == 200 and st["state"] == "token_issued"
              and st["token"].startswith("fctm_ztp_"), str(st)[:200])
        token = st["token"]
        code, st2, _ = req(PORT, "POST", "/ztp/v1/claim/status",
                           {"serial": "EOS-1111", "claim_receipt": receipt})
        check("token not shown twice", "token" not in st2 and st2["state"] == "token_issued")
        # wrong serial / operator token on device route
        code, _, _ = req(PORT, "GET", "/ztp/v1/config", token=token,
                         headers={"X-ForgeCTM-Serial": "EOS-9999"})
        check("wrong serial config 401", code == 401)
        code, _, _ = req(PORT, "GET", "/ztp/v1/config", token=op,
                         headers={"X-ForgeCTM-Serial": "EOS-1111"})
        check("operator token refused on device route", code == 401)
        # deliver once
        code, cfg, hdrs = req(PORT, "GET", "/ztp/v1/config", token=token,
                              headers={"X-ForgeCTM-Serial": "EOS-1111"})
        check("config delivered once", code == 200 and "hostname spine-07" in cfg
              and hdrs.get("X-Forgectm-Config-Hash") or hdrs.get("x-forgectm-config-hash"), str(cfg)[:200])
        cb = hdrs.get("X-Forgectm-Callback-Token") or hdrs.get("x-forgectm-callback-token")
        check("callback token issued", bool(cb))
        code, _, _ = req(PORT, "GET", "/ztp/v1/config", token=token,
                         headers={"X-ForgeCTM-Serial": "EOS-1111"})
        check("config replay refused 410", code == 410)
        # device token cannot call operator API
        code, _, _ = req(PORT, "GET", "/api/devices", token=token)
        check("device token refused on operator API", code == 401)
        # callback
        code, _, _ = req(PORT, "POST", "/ztp/v1/callback",
                         {"serial": "EOS-1111", "status": "enrolled"}, token="fctm_ztp_wrong")
        check("bad callback token 401", code == 401)
        code, cbj, _ = req(PORT, "POST", "/ztp/v1/callback",
                           {"serial": "EOS-1111", "status": "enrolled"}, token=cb)
        check("callback enrolled + rotation pending + collection off",
              code == 200 and cbj["state"] == "enrolled"
              and cbj["rotation"]["state"] == "pending_rotation"
              and cbj["collection_enabled"] is False, str(cbj))
        code, _, _ = req(PORT, "POST", "/ztp/v1/callback",
                         {"serial": "EOS-1111", "status": "enrolled"}, token=cb)
        check("callback replay refused 410", code == 410)
        # re-delivery requires reconfirm
        code, _, _ = req(PORT, "POST", f"/api/ztp/enrollments/{eid}/issue-token", {}, op)
        check("re-delivery without reconfirm 409", code == 409)
        code, iss, _ = req(PORT, "POST", f"/api/ztp/enrollments/{eid}/issue-token",
                           {"reconfirm": True}, op)
        check("reconfirm + new token", code == 200 and iss["token"] != token)

        # non-allowlisted claim -> pending + alert, reject, re-claim, confirm w/ assignment
        code, claim2, _ = req(PORT, "POST", "/ztp/v1/claim", {"serial": "XXX-9999"})
        check("non-allowlisted claim pending", code == 202 and claim2["allowlisted"] is False)
        id2 = claim2["enrollment_id"]
        code, att, _ = req(PORT, "GET", "/api/ztp/attempts?alerts=true", token=op)
        check("alerts recorded", any(a["serial"] == "XXX-9999" and a["alert"] == 1
              for a in att["attempts"]), str(att)[:200])
        code, rej, _ = req(PORT, "POST", f"/api/ztp/enrollments/{id2}/reject",
                           {"reason": "unknown serial"}, op)
        check("reject path", code == 200 and rej["enrollment"]["state"] == "rejected")
        code, claim2, _ = req(PORT, "POST", "/ztp/v1/claim", {"serial": "XXX-9999"})
        check("re-claim after reject pending", code == 202)
        code, _, _ = req(PORT, "POST", f"/api/ztp/enrollments/{id2}/confirm", {}, op)
        check("confirm without template/device 422", code == 422)
        code, conf2, _ = req(PORT, "POST", f"/api/ztp/enrollments/{id2}/confirm",
            {"template_id": tid, "device_name": "leaf-99", "site": "London",
             "role": "leaf", "vendor": "Arista", "os_family": "EOS"}, op)
        check("confirm with assignment", code == 200
              and conf2["enrollment"]["state"] == "confirmed", str(conf2)[:200])

        # expired token
        req(PORT, "PUT", "/api/settings", {"ztp_token_ttl_secs": 10}, admin)
        code, enr3, _ = req(PORT, "POST", "/api/ztp/enrollments",
            {"serial": "EOS-3333", "device_name": "leaf-33", "template_id": tid}, op)
        id3 = enr3["enrollment"]["id"]
        req(PORT, "POST", "/ztp/v1/claim", {"serial": "EOS-3333"})
        req(PORT, "POST", f"/api/ztp/enrollments/{id3}/confirm", {}, op)
        code, iss3, _ = req(PORT, "POST", f"/api/ztp/enrollments/{id3}/issue-token", {}, op)
        tok3 = iss3["token"]
        time.sleep(11)
        code, _, _ = req(PORT, "GET", "/ztp/v1/config", token=tok3,
                         headers={"X-ForgeCTM-Serial": "EOS-3333"})
        check("expired token refused 410", code == 410)
        code, lst, _ = req(PORT, "GET", "/api/ztp/enrollments?state=expired", token=op)
        check("enrollment marked expired", any(e["id"] == id3 for e in lst["enrollments"]))
        req(PORT, "PUT", "/api/settings", {"ztp_token_ttl_secs": 900}, admin)

        # DB byte-scan: no plaintext token/receipt/callback at rest
        blob = b""
        for f in os.listdir(f"{td}/data"):
            if f.startswith("forgectm.db"):
                blob += open(f"{td}/data/{f}", "rb").read()
        check("DB has no plaintext token/receipt/callback",
              token.encode() not in blob and receipt.encode() not in blob
              and cb.encode() not in blob and tok3.encode() not in blob)

        # rate limit 429 (window already busy; low limit trips fast)
        req(PORT, "PUT", "/api/settings", {"ztp_rate_limit_per_ip_per_min": 3}, admin)
        codes = [req(PORT, "POST", "/ztp/v1/claim", {"serial": f"RL-{i:04d}"})[0] for i in range(4)]
        check("rate limit 429 loud", 429 in codes, str(codes))
        srv.terminate(); procs.remove(srv)

        # --no-ui + HTTPS bootstrap listener, HTTP refused without ack
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", f"{td}/key.pem", "-out", f"{td}/cert.pem",
                        "-days", "1", "-subj", "/CN=localhost"],
                       check=True, capture_output=True)
        srv2 = boot(PORT + 1, True, f"{td}/data2", {
            "FORGECTM_ZTP_ENABLED": "1",
            "FORGECTM_ZTP_TLS_CERT": f"{td}/cert.pem",
            "FORGECTM_ZTP_TLS_KEY": f"{td}/key.pem",
            "FORGECTM_ZTP_TLS_PORT": str(PORT + 2)})
        procs.append(srv2)
        code, _, _ = req(PORT + 1, "GET", "/")
        check("--no-ui GUI 404", code == 404)
        admin2 = login(PORT + 1, "admin", "e2e-admin-password")
        code, h, _ = req(PORT + 1, "GET", "/api/health", token=admin2)
        check("--no-ui health M5 ztp env-enabled", h["mode"] == "api-only"
              and h["milestone"] in ("M5","M5+forgewitness-adapter") and h["ztp_enabled"] is True, str(h)[:200])
        code, tmpl2, _ = req(PORT + 1, "POST", "/api/templates",
            {"name": "boot", "vendor": "Arista", "os_family": "EOS",
             "body": "hostname {{ device.name }}\n"}, admin2)
        req(PORT + 1, "POST", "/api/ztp/enrollments",
            {"serial": "EOS-7777", "device_name": "spine-77",
             "template_id": tmpl2["id"]}, admin2)
        code, j, _ = req(PORT + 1, "POST", "/ztp/v1/claim", {"serial": "EOS-7777"})
        check("http claim refused, https available", code == 403, str(j))
        code, claim3, _ = req(PORT + 2, "POST", "/ztp/v1/claim",
                              {"serial": "EOS-7777"}, https=True)
        check("https claim pending confirm", code == 202
              and claim3["state"] == "claimed_pending_confirm", str(claim3))
        code, lst, _ = req(PORT + 1, "GET", "/api/ztp/enrollments", token=admin2)
        eid3 = lst["enrollments"][0]["id"]
        req(PORT + 1, "POST", f"/api/ztp/enrollments/{eid3}/confirm", {}, admin2)
        code, st3, _ = req(PORT + 2, "POST", "/ztp/v1/claim/status",
                           {"serial": "EOS-7777", "claim_receipt": claim3["claim_receipt"]},
                           https=True)
        code2, cfg3, hdrs3 = req(PORT + 2, "GET", "/ztp/v1/config", token=st3["token"],
                                 headers={"X-ForgeCTM-Serial": "EOS-7777"}, https=True)
        check("--no-ui https full flow config", code2 == 200 and "hostname spine-77" in cfg3)
    finally:
        for p in procs:
            p.terminate()
print(f"\nE2E M5: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
