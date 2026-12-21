#!/usr/bin/env python3
"""ForgeCTM M2 E2E: fake SSH device + collection/backup/drift/search,
both serve modes, wrong-key reboot. No real device.
Usage: python3 scripts/e2e_m2.py [path-to-binary]"""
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

EOS_V1 = """hostname leaf-01
!
username admin secret sha512 $6$saltsalt$TopSecretHashValue
snmp-server community S3cretCommunity ro
!
interface Management1
   ip address 10.20.4.21/24
!
interface Ethernet1
   description spine-01
!
ntp server 10.20.0.10
"""
EOS_V2 = EOS_V1.replace("description spine-01", "description spine-02")
EOS_V3 = EOS_V2.replace("ntp server 10.20.0.10", "ntp server 10.20.0.11")
EOS_CLEAN = "hostname clean-01\n!\ninterface Management1\n   ip address 10.20.4.31/24\nntp server 10.20.0.10\n"

def start_fake(port, config_text, td, tag, mode="ok"):
    cfg = f"{td}/fake-{tag}.cfg"
    open(cfg, "w").write(config_text)
    env = {**os.environ, "FORGECTM_FAKE_PASSWORD": "example-lab-password"}
    p = subprocess.Popen([BIN, "fake-device", "--port", str(port),
                          "--username", "readonly", "--config-file", cfg,
                          "--mode", mode],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = p.stdout.readline()
    assert "fake-device listening" in line, line
    return p, line.strip()

def boot(port, no_ui, data, passphrase="e2e-backup-passphrase"):
    env = {**os.environ, "FORGECTM_ADMIN_PASSWORD": "e2e-admin-password",
           "FORGECTM_BACKUP_PASSPHRASE": passphrase,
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
    fake, line = start_fake(12231, EOS_V1, td, "v1")
    p = boot(18651, False, f"{td}/gui")
    try:
        code, html = req(18651, "GET", "/")
        check("GUI 200", code == 200 and "ForgeCTM" in html and "Drift" in html)
        code, _ = req(18651, "GET", "/api/backups")
        check("unauthenticated 401", code == 401)
        tok = login(18651)
        code, h = req(18651, "GET", "/api/health", token=tok)
        check("health milestone + backup key", h["milestone"] in ("M2","M3","M4","M5","M5+forgewitness-adapter") and h["backup_key_configured"] is True)
        code, spec = req(18651, "GET", "/api/openapi.json", token=tok)
        check("openapi M2 paths", len(spec["paths"]) >= 38, str(len(spec["paths"])))

        # device + template (intended) first
        req(18651, "PUT", "/api/variables/site/Pune", {"vars": {"ntp_server": "10.20.0.10"}}, tok)
        code, dev = req(18651, "POST", "/api/devices",
            {"name": "leaf-01", "site": "Pune", "role": "leaf", "vendor": "Arista",
             "os_family": "EOS", "mgmt_ip": "10.20.4.21/24"}, tok)
        did = dev["id"]
        check("collection default-off", dev.get("collection_enabled", 0) == 0)
        code, j = req(18651, "POST", f"/api/devices/{did}/collect", {}, tok)
        check("collect while disabled 409", code == 409 and j["kind"] == "collection_disabled")
        # plaintext credential refused
        code, j = req(18651, "PUT", f"/api/devices/{did}/collection",
                      {"enabled": True, "password": "hunter2"}, tok)
        check("plaintext credential refused", code == 400)
        # enable with env credential ref, TOFU
        code, j = req(18651, "PUT", f"/api/devices/{did}/collection",
            {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": 12231,
             "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW",
             "host_key_policy": "tofu", "interval_secs": 0, "timeout_secs": 10}, tok)
        check("enable collection", code == 200 and j["collection"]["enabled"] is True, str(j)[:200])
        code, j = req(18651, "POST", f"/api/devices/{did}/collect", {}, tok)
        check("collect ok v1", code == 200 and j["version"] == 1 and j["unchanged"] is False, str(j)[:300])
        check("host key TOFU pinned", j["host_key_newly_pinned"] is True
              and j["host_key_fingerprint"].startswith("SHA256:"))
        check("masked regions counted", j["masked_regions"] >= 2)
        backup1 = j["backup_id"]
        # unchanged collect: no new version (dedup)
        code, j = req(18651, "POST", f"/api/devices/{did}/collect", {}, tok)
        check("unchanged collect dedup", code == 200 and j["unchanged"] is True and j["version"] == 1)
        # DB file must not contain plaintext secrets/config secret lines
        db_bytes = open(f"{td}/gui/forgectm.db", "rb").read()
        wal = f"{td}/gui/forgectm.db-wal"
        if os.path.exists(wal): db_bytes += open(wal, "rb").read()
        check("DB has no plaintext community", b"S3cretCommunity" not in db_bytes)
        check("DB has no plaintext password hash", b"TopSecretHashValue" not in db_bytes)
        check("DB has no credential password", b"example-lab-password" not in db_bytes)
        # backups metadata + redacted read + verify-restore
        code, bl = req(18651, "GET", f"/api/backups?device_id={did}", token=tok)
        check("backup list", code == 200 and len(bl["backups"]) == 1)
        code, bj = req(18651, "GET", f"/api/backups/{backup1}", token=tok)
        check("backup redacted read", code == 200
              and "S3cretCommunity" not in bj["redacted_normalized_text"]
              and "hostname leaf-01" in bj["redacted_normalized_text"])
        code, vj = req(18651, "POST", f"/api/backups/{backup1}/verify-restore", {}, tok)
        check("verify-restore ready", code == 200 and vj["restore_ready"] is True)
        # search redacted index
        code, sj = req(18651, "GET", "/api/search?q=ntp", token=tok)
        check("search finds redacted", code == 200 and len(sj["results"]) >= 1)
        code, sj = req(18651, "GET", "/api/search?q=S3cretCommunity", token=tok)
        check("search cannot find secret", code == 200 and len(sj["results"]) == 0)
        # intended render + drift: masked secrets => UNKNOWN (never PASS)
        code, tpl = req(18651, "POST", "/api/templates",
            {"name": "eos-base", "vendor": "Arista", "os_family": "EOS",
             "selector": {"role": "leaf"}, "features": ["interfaces"],
             "body": "hostname {{ device.name }}\ninterface Management1\n   ip address {{ device.mgmt_ip }}\ninterface Ethernet1\n   description spine-01\nntp server {{ ntp_server }}"}, tok)
        code, r = req(18651, "POST", "/api/render",
                      {"template_id": tpl["id"], "device_id": did}, tok)
        check("render intended", code == 200)
        code, dj = req(18651, "POST", "/api/drift", {"device_id": did}, tok)
        check("drift masked-only UNKNOWN", code == 200 and dj["state"] == "UNKNOWN"
              and dj["added"] == 0 and dj["removed"] == 0, str(dj)[:300])
        # change device config -> v2 -> DRIFT (host key changes on fake restart:
        # pinned TOFU must refuse first, then operator clears pin)
        fake.terminate(); fake.wait()
        fake, _ = start_fake(12231, EOS_V2, td, "v2")
        code, j = req(18651, "POST", f"/api/devices/{did}/collect", {}, tok)
        check("host-key mismatch loud 502", code == 502 and j["kind"] == "host_key_mismatch", str(j)[:200])
        code, bl = req(18651, "GET", f"/api/backups?device_id={did}", token=tok)
        check("previous backup untouched after failure", len(bl["backups"]) == 1)
        req(18651, "PUT", f"/api/devices/{did}/collection",
            {"host_key_fingerprint": ""}, tok)
        code, j = req(18651, "POST", f"/api/devices/{did}/collect", {}, tok)
        check("collect v2 after pin reset", code == 200 and j["version"] == 2, str(j)[:200])
        backup2 = j["backup_id"]
        code, dj = req(18651, "POST", "/api/drift", {"device_id": did}, tok)
        check("drift DRIFT", code == 200 and dj["state"] == "DRIFT" and dj["added"] >= 1, str(dj)[:300])
        code, df = req(18651, "GET", f"/api/backups/{backup2}/diff", token=tok)
        check("backup diff redacted", code == 200 and "S3cretCommunity" not in json.dumps(df))
        # clean device -> PASS
        fake2, _ = start_fake(12232, EOS_CLEAN, td, "clean")
        code, dev2 = req(18651, "POST", "/api/devices",
            {"name": "clean-01", "site": "Pune", "role": "leaf", "vendor": "Arista",
             "os_family": "EOS", "mgmt_ip": "10.20.4.31/24"}, tok)
        did2 = dev2["id"]
        req(18651, "PUT", f"/api/devices/{did2}/collection",
            {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": 12232,
             "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW"}, tok)
        code, tpl2 = req(18651, "POST", "/api/templates",
            {"name": "eos-clean", "vendor": "Arista", "os_family": "EOS",
             "body": "hostname {{ device.name }}\ninterface Management1\n   ip address {{ device.mgmt_ip }}\nntp server {{ ntp_server }}"}, tok)
        req(18651, "POST", "/api/render", {"template_id": tpl2["id"], "device_id": did2}, tok)
        code, j = req(18651, "POST", f"/api/devices/{did2}/collect", {}, tok)
        check("collect clean", code == 200)
        code, dj = req(18651, "POST", "/api/drift", {"device_id": did2}, tok)
        check("drift PASS clean", code == 200 and dj["state"] == "PASS", str(dj)[:300])
        fake2.terminate(); fake2.wait()
        # unsupported vendor
        code, dev3 = req(18651, "POST", "/api/devices",
            {"name": "nx-01", "vendor": "Cisco", "os_family": "NX-OS"}, tok)
        code, j = req(18651, "PUT", f"/api/devices/{dev3['id']}/collection",
                      {"enabled": True, "credential_ref": "env:DEVICE_PW"}, tok)
        check("unsupported vendor enable 422", code == 422)
        code, dl = req(18651, "GET", "/api/drift", token=tok)
        states = {d["device"]: d["state"] for d in dl["drift"]}
        check("drift list states", states.get("leaf-01") == "DRIFT"
              and states.get("clean-01") == "PASS"
              and states.get("nx-01") == "UNSUPPORTED", str(states))
        # staleness: TTL 0 + wait -> STALE
        req(18651, "PUT", "/api/settings", {"staleness_ttl_secs": 0}, tok)
        time.sleep(1.2)
        code, dj = req(18651, "POST", "/api/drift", {"device_id": did2}, tok)
        check("drift STALE past TTL", code == 200 and dj["state"] == "STALE", str(dj)[:200])
        req(18651, "PUT", "/api/settings", {"staleness_ttl_secs": 86400}, tok)
        # retention: keep_n=2, collect v3 -> v1 pruned
        req(18651, "PUT", "/api/settings", {"retention_keep_n": 2}, tok)
        fake.terminate(); fake.wait()
        fake, _ = start_fake(12231, EOS_V3, td, "v3")
        req(18651, "PUT", f"/api/devices/{did}/collection", {"host_key_fingerprint": ""}, tok)
        code, j = req(18651, "POST", f"/api/devices/{did}/collect", {}, tok)
        check("collect v3", code == 200 and j["version"] == 3, str(j)[:200])
        code, bl = req(18651, "GET", f"/api/backups?device_id={did}", token=tok)
        versions = sorted(b["version"] for b in bl["backups"])
        check("retention pruned to keep_n=2", versions == [2, 3], str(versions))
        # scheduled collection: interval 10s, wait for scheduler row
        req(18651, "PUT", f"/api/devices/{did}/collection", {"interval_secs": 10}, tok)
        scheduled = False
        for _ in range(30):
            time.sleep(1)
            code, cl = req(18651, "GET", f"/api/collections?device_id={did}", token=tok)
            if any(c["trigger"] == "schedule" for c in cl["collections"]):
                scheduled = True; break
        check("scheduled collection ran", scheduled)
        req(18651, "PUT", f"/api/devices/{did}/collection", {"interval_secs": 0}, tok)
        # viewer RBAC
        req(18651, "POST", "/api/users",
            {"username": "viewer1", "password": "viewer-password", "role": "viewer"}, tok)
        _, vj = req(18651, "POST", "/api/auth/login",
                    {"username": "viewer1", "password": "viewer-password"})
        vtok = vj["token"]
        code, _ = req(18651, "GET", "/api/backups", token=vtok)
        check("viewer backup metadata ok", code == 200)
        code, _ = req(18651, "GET", f"/api/backups/{backup2}", token=vtok)
        check("viewer backup content 403", code == 403)
        code, _ = req(18651, "POST", f"/api/devices/{did}/collect", {}, vtok)
        check("viewer collect 403", code == 403)
        code, _ = req(18651, "PUT", f"/api/devices/{did}/collection", {"enabled": False}, vtok)
        check("viewer collection config 403", code == 403)
        # audit trail
        code, au = req(18651, "GET", "/api/audit?limit=100", token=tok)
        actions = {(a["actor"], a["action"]) for a in au["audit"]}
        check("audit collection/drift/backup",
              ("admin", "collection.ok") in actions
              and ("admin", "collection.failed") in actions
              and ("admin", "drift.compute") in actions
              and ("admin", "backup.read") in actions, str(actions)[:300])
    finally:
        p.terminate(); p.wait()
    # wrong backup key on same data dir: loud refusal
    p = boot(18651, False, f"{td}/gui", passphrase="wrong-passphrase-123")
    try:
        tok = login(18651)
        code, h = req(18651, "GET", "/api/health", token=tok)
        check("wrong key health loud", h["backup_key_configured"] is False
              and "WRONG" in (h["backup_key_error"] or ""))
        code, j = req(18651, "GET", f"/api/backups/{backup2}", token=tok)
        check("wrong key backup read 503", code == 503)
    finally:
        p.terminate(); p.wait()
    # API-only mode: collect works, GUI 404
    p = boot(18652, True, f"{td}/api")
    try:
        code, _ = req(18652, "GET", "/")
        check("--no-ui GUI 404", code == 404)
        tok = login(18652)
        code, dev = req(18652, "POST", "/api/devices",
            {"name": "leaf-01", "site": "Pune", "role": "leaf", "vendor": "Arista",
             "os_family": "EOS", "mgmt_ip": "10.20.4.21/24"}, tok)
        req(18652, "PUT", f"/api/devices/{dev['id']}/collection",
            {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": 12231,
             "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW"}, tok)
        code, j = req(18652, "POST", f"/api/devices/{dev['id']}/collect", {}, tok)
        check("--no-ui collect works", code == 200 and j["version"] == 1, str(j)[:200])
        code, h = req(18652, "GET", "/api/health", token=tok)
        check("--no-ui health M2", h["mode"] == "api-only" and h["backups"] == 1)
    finally:
        p.terminate(); p.wait()
        fake.terminate(); fake.wait()

print(f"\nE2E M2: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
