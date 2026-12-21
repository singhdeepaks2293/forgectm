#!/usr/bin/env python3
"""ForgeCTM M3 E2E: compliance rules/waivers/advisory remediation with
fake SSH device, both serve modes. No real device, no execution route.
Usage: python3 scripts/e2e_m3.py [path-to-binary]"""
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
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.startswith(("{", "[")) else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw

# telnet on, wrong NTP, banner+snmp present (masked), ssh present
EOS_BAD = """hostname leaf-01
!
username admin secret sha512 $6$saltsalt$TopSecretHashValue
snmp-server community S3cretCommunity ro
banner motd ^Authorized only^
!
interface Management1
   ip address 10.20.4.21/24
!
line vty 0 4
   transport input telnet ssh
!
ntp server 10.20.0.99
"""

def start_fake(port, config_text, td, tag):
    cfg = f"{td}/fake-{tag}.cfg"
    open(cfg, "w").write(config_text)
    env = {**os.environ, "FORGECTM_FAKE_PASSWORD": "example-lab-password"}
    p = subprocess.Popen([BIN, "fake-device", "--port", str(port),
                          "--username", "readonly", "--config-file", cfg],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = p.stdout.readline()
    assert "fake-device listening" in line, line
    return p

def boot(port, no_ui, data):
    env = {**os.environ, "FORGECTM_ADMIN_PASSWORD": "e2e-admin-password",
           "FORGECTM_BACKUP_PASSPHRASE": "e2e-backup-passphrase",
           "DEVICE_PW": "example-lab-password"}
    args = [BIN, "serve", "--port", str(port), "--data-dir", data] + (["--no-ui"] if no_ui else [])
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            req(port, "GET", "/api/health"); return p
        except Exception: time.sleep(0.2)
    p.kill(); raise RuntimeError("server did not start")

def login(port):
    _, j = req(port, "POST", "/api/auth/login",
               {"username": "admin", "password": "e2e-admin-password"})
    return j["token"]

with tempfile.TemporaryDirectory() as td:
    fake = start_fake(12241, EOS_BAD, td, "bad")
    p = boot(18661, False, f"{td}/gui")
    try:
        code, html = req(18661, "GET", "/")
        check("GUI 200 M3 compliance", code == 200 and "Compliance" in html and "Remediation" in html)
        code, _ = req(18661, "GET", "/api/compliance/rules")
        check("unauthenticated 401", code == 401)
        tok = login(18661)
        code, h = req(18661, "GET", "/api/health", token=tok)
        check("health M3", h["milestone"] in ("M3","M4","M5","M5+forgewitness-adapter") and h["compliance_rules"] >= 8, str(h)[:200])
        code, spec = req(18661, "GET", "/api/openapi.json", token=tok)
        check("openapi M3 paths", "/api/compliance/rules" in spec["paths"]
              and "/api/remediation-plans" in spec["paths"], str(len(spec["paths"])))
        # starter pack seeded, labelled examples
        code, rj = req(18661, "GET", "/api/compliance/rules", token=tok)
        names = {r["name"]: r for r in rj["rules"]}
        check("starter rules seeded", "example-no-telnet-eos-ios" in names
              and names["example-no-telnet-eos-ios"]["builtin"] is True)
        # rule validation loud + secret refusal
        code, j = req(18661, "POST", "/api/compliance/rules",
                      {"name": "bad", "rule_type": "bogus"}, tok)
        check("invalid rule 422", code == 422)
        code, j = req(18661, "POST", "/api/compliance/rules",
                      {"name": "leak", "rule_type": "required",
                       "pattern": "snmp-server community MySecretValue ro"}, tok)
        check("secret in rule refused 422", code == 422)
        # custom rules: masked value UNKNOWN, section rule
        code, masked_rule = req(18661, "POST", "/api/compliance/rules",
            {"name": "snmp-value", "severity": "high", "rule_type": "value_equals",
             "value_key": "snmp-server community", "expected_value": "whatever"}, tok)
        check("create masked-value rule", code == 201)
        code, sec_rule = req(18661, "POST", "/api/compliance/rules",
            {"name": "vty-ssh", "severity": "high", "rule_type": "section_required",
             "section": "line vty", "pattern": "transport input *ssh*"}, tok)
        check("create section rule", code == 201)
        # device, uncollected -> UNKNOWN (never PASS)
        code, dev = req(18661, "POST", "/api/devices",
            {"name": "leaf-01", "site": "Pune", "role": "leaf", "vendor": "Arista",
             "os_family": "EOS", "mgmt_ip": "10.20.4.21/24"}, tok)
        did = dev["id"]
        code, run = req(18661, "POST", "/api/compliance/evaluate", {"device_id": did}, tok)
        states = {r["rule_name"]: r["effective_state"] for r in run["results"]}
        check("uncollected UNKNOWN", states.get("example-no-telnet-eos-ios") == "UNKNOWN"
              and "PASS" not in states.values(), str(states))
        # collect -> after-collection hook evaluates
        req(18661, "PUT", f"/api/devices/{did}/collection",
            {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": 12241,
             "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW"}, tok)
        code, j = req(18661, "POST", f"/api/devices/{did}/collect", {}, tok)
        check("collect ok + compliance hook", code == 200 and "compliance" in j, str(j)[:300])
        code, res = req(18661, "GET", f"/api/compliance/results?device_id={did}", token=tok)
        by_name = {r["rule_name"]: r for r in res["results"]}
        check("telnet FAIL", by_name["example-no-telnet-eos-ios"]["effective_state"] == "FAIL")
        check("ntp value FAIL", by_name["example-ntp-server-eos-ios"]["effective_state"] == "FAIL")
        check("ssh PASS", by_name["example-ssh-only-eos-ios"]["effective_state"] == "PASS")
        check("banner presence PASS", by_name["example-banner-present"]["effective_state"] == "PASS")
        check("snmp presence PASS", by_name["example-snmp-community-present"]["effective_state"] == "PASS")
        check("masked value UNKNOWN", by_name["snmp-value"]["effective_state"] == "UNKNOWN")
        check("section PASS", by_name["vty-ssh"]["effective_state"] == "PASS")
        check("evidence redacted", "S3cretCommunity" not in json.dumps(res)
              and "TopSecretHashValue" not in json.dumps(res))
        check("evidence pins backup", by_name["example-no-telnet-eos-ios"]["evidence"]["backup_hash"])
        # unsupported device
        code, dev2 = req(18661, "POST", "/api/devices",
            {"name": "nx-01", "vendor": "Cisco", "os_family": "NX-OS"}, tok)
        code, run = req(18661, "POST", "/api/compliance/evaluate",
                        {"device_id": dev2["id"]}, tok)
        check("unsupported UNSUPPORTED",
              all(r["effective_state"] == "UNSUPPORTED" for r in run["results"])
              and len(run["results"]) >= 1, str(run)[:200])
        # waiver: telnet FAIL -> WAIVED (never PASS), then expiry returns FAIL
        telnet_id = names["example-no-telnet-eos-ios"]["id"]
        code, w = req(18661, "POST", "/api/compliance/waivers",
                      {"rule_id": telnet_id, "device_id": did,
                       "reason": "migration window", "expires_in_secs": 3600}, tok)
        check("waiver created", code == 201, str(w)[:200])
        code, res = req(18661, "GET", f"/api/compliance/results?device_id={did}", token=tok)
        by_name = {r["rule_name"]: r for r in res["results"]}
        check("waived distinct from PASS",
              by_name["example-no-telnet-eos-ios"]["effective_state"] == "WAIVED"
              and by_name["example-no-telnet-eos-ios"]["state"] == "FAIL")
        code, j = req(18661, "POST", "/api/compliance/waivers",
                      {"rule_id": telnet_id, "device_id": did, "reason": "x"}, tok)
        check("waiver without expiry refused", code == 400)
        code, w2 = req(18661, "POST", "/api/compliance/waivers",
                       {"rule_id": names["example-ntp-server-eos-ios"]["id"],
                        "device_id": did, "reason": "short", "expires_in_secs": 1}, tok)
        time.sleep(1.3)
        code, res = req(18661, "GET", f"/api/compliance/results?device_id={did}", token=tok)
        by_name = {r["rule_name"]: r for r in res["results"]}
        check("expired waiver returns FAIL",
              by_name["example-ntp-server-eos-ios"]["effective_state"] == "FAIL")
        code, wl = req(18661, "GET", "/api/compliance/waivers", token=tok)
        check("waiver states listed",
              {x["state"] for x in wl["waivers"]} >= {"ACTIVE", "EXPIRED"})
        # remediation plan: advisory, safe lines, no secrets, waived noted
        code, plan = req(18661, "POST", "/api/remediation-plans",
                         {"device_id": did, "include_drift": True}, tok)
        check("plan generated advisory", code == 201 and plan["advisory"] is True
              and plan["executable"] is False and plan["hash"], str(plan)[:300])
        check("plan pins inputs", plan["inputs"]["backup_hash"]
              and plan["inputs"]["rule_versions"])
        check("plan has ntp fix line", "ntp server 10.20.0.10" in plan["diff_text"])
        check("plan no secret lines", "S3cretCommunity" not in json.dumps(plan)
              and "TopSecretHashValue" not in json.dumps(plan))
        check("waived failure noted, no telnet removal line",
              "active waiver" in plan["diff_text"]
              and "no transport input" not in plan["diff_text"])
        code, exp = req(18661, "GET", f"/api/remediation-plans/{plan['id']}/export", token=tok)
        check("export redacted advisory", code == 200 and "ADVISORY ONLY" in exp
              and "S3cretCommunity" not in exp)
        # no execution route exists in M3
        for path in [f"/api/remediation-plans/{plan['id']}/execute",
                     f"/api/remediation-plans/{plan['id']}/apply",
                     "/api/push"]:  # ZTP enrollments exist from M5
            code, _ = req(18661, "POST", path, {}, tok)
            check(f"no execution route {path}", code in (404, 405), str(code))
        # rule update bumps version
        code, rj2 = req(18661, "PUT", f"/api/compliance/rules/{sec_rule['id']}",
                        {"severity": "critical"}, tok)
        check("rule update version bump", code == 200 and rj2["version"] == 2)
        # stale: TTL 0 -> STALE
        req(18661, "PUT", "/api/settings", {"staleness_ttl_secs": 0}, tok)
        time.sleep(1.2)
        code, run = req(18661, "POST", "/api/compliance/evaluate", {"device_id": did}, tok)
        check("stale STALE", all(r["state"] == "STALE" for r in run["results"]),
              str([r["state"] for r in run["results"]]))
        req(18661, "PUT", "/api/settings", {"staleness_ttl_secs": 86400}, tok)
        # viewer RBAC
        req(18661, "POST", "/api/users",
            {"username": "viewer1", "password": "viewer-password", "role": "viewer"}, tok)
        _, vj = req(18661, "POST", "/api/auth/login",
                    {"username": "viewer1", "password": "viewer-password"})
        vtok = vj["token"]
        code, _ = req(18661, "GET", "/api/compliance/results", token=vtok)
        check("viewer results read ok", code == 200)
        code, _ = req(18661, "POST", "/api/compliance/rules",
                      {"name": "v", "rule_type": "required", "pattern": "x"}, vtok)
        check("viewer rule create 403", code == 403)
        code, _ = req(18661, "POST", "/api/compliance/waivers",
                      {"rule_id": telnet_id, "reason": "x", "expires_in_secs": 60}, vtok)
        check("viewer waiver 403", code == 403)
        code, _ = req(18661, "POST", "/api/remediation-plans", {"device_id": did}, vtok)
        check("viewer plan generate 403", code == 403)
        code, _ = req(18661, "POST", "/api/compliance/evaluate", {"device_id": did}, vtok)
        check("viewer evaluate 403", code == 403)
        # audit
        code, au = req(18661, "GET", "/api/audit?limit=200", token=tok)
        actions = {(a["actor"], a["action"]) for a in au["audit"]}
        check("audit compliance actions",
              ("admin", "compliance.evaluate") in actions
              and ("admin", "compliance.waiver.create") in actions
              and ("admin", "remediation.plan.generate") in actions, str(actions)[:300])
        # health counts
        code, h = req(18661, "GET", "/api/health", token=tok)
        check("health compliance counts",
              "compliance_latest_by_effective_state" in h and h["remediation_plans"] >= 1)
    finally:
        p.terminate(); p.wait()
    # API-only mode
    p = boot(18662, True, f"{td}/api")
    try:
        code, _ = req(18662, "GET", "/")
        check("--no-ui GUI 404", code == 404)
        tok = login(18662)
        code, dev = req(18662, "POST", "/api/devices",
            {"name": "leaf-01", "site": "Pune", "role": "leaf", "vendor": "Arista",
             "os_family": "EOS", "mgmt_ip": "10.20.4.21/24"}, tok)
        req(18662, "PUT", f"/api/devices/{dev['id']}/collection",
            {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": 12241,
             "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW"}, tok)
        code, j = req(18662, "POST", f"/api/devices/{dev['id']}/collect", {}, tok)
        check("--no-ui collect+evaluate", code == 200 and j["compliance"])
        code, plan = req(18662, "POST", "/api/remediation-plans",
                         {"device_id": dev["id"]}, tok)
        check("--no-ui advisory plan", code == 201 and plan["executable"] is False
              and "no transport input telnet" in plan["diff_text"], str(plan)[:300])
        code, h = req(18662, "GET", "/api/health", token=tok)
        check("--no-ui health M3", h["mode"] == "api-only" and h["milestone"] in ("M3","M4","M5","M5+forgewitness-adapter"))
    finally:
        p.terminate(); p.wait()
        fake.terminate(); fake.wait()

print(f"\nE2E M3: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
