# ForgeCTM — Configuration Template Management

Owner: Deepak Singh · Contributor: Muse (agent)
License: Apache-2.0 · Status: **M2 built** (plan v2, 3/3 agreed
Muse + Qwen4-Max + ChatGPT; POC approved as final UI direction)

ForgeCTM is the missing middle layer between a Source of Truth and
an automation runner:

```
ForgeSoT (data) ──► ForgeCTM (templates, intended config,
                      backup, drift, compliance, ZTP)
                          │
                          ▼
                    RunForge (approval, push, rollback)
                          │
                          ▼
                       Devices
```

It does not replace NetBox/Nautobot (data) or Semaphore/AWX
(execution). Like the rest of the family: **one Rust binary +
SQLite, with GUI or without GUI, full API either way.**

## What M1+M2 do (this release)

- Templates: create/edit with **versioning**, Jinja2-compatible
  rendering (minijinja, documented subset — see
  [docs/TEMPLATE-SUBSET.md](docs/TEMPLATE-SUBSET.md)), native
  `ipaddr`-family filters, unsupported syntax fails loudly.
- Variables layered **global → site → role → device**, selectors by
  site/country/tag/role/device. Device records are standalone in
  M1, plus a ForgeSoT-shaped JSON import (no live connection yet).
- **Secrets by reference only**: `secret("vault://path", version=N)`.
  Stored intended config is the redacted render + refs. Plaintext
  secrets are rejected. M1 has no real vault — refs render as
  redacted placeholders, labelled as such.
- Render preview + **diff** against a supplied baseline (secret
  lines redacted and non-diffable).
- **Read-only collection (M2)**: SSH (pure-Rust russh), **default-off
  per device**, explicit enablement, exactly one allowlisted
  show/display command per vendor family (EOS/IOS-XE
  `show running-config`, Junos `show configuration | display set`) —
  no user-supplied command exists, so config-changing commands are
  impossible by construction. Manual + scheduled (interval) collect,
  per-device lock, bounded timeouts, every attempt audited, failure
  never becomes empty config (previous backup untouched).
  Credentials are references only: `env:NAME`, `file:/path`,
  `keyfile:/path` (`vault://` recognized, not resolvable until a live
  vault exists — fails loudly). Host keys: `pinned` fingerprint or
  TOFU first-seen pin stored + audited; mismatch refuses before auth;
  no accept-all mode.
- **Encrypted backup (M2)**: SQLite content-addressed store (dedup by
  hash), per-object **AES-256-GCM**, key from `FORGECTM_BACKUP_KEY`
  (64 hex) or `FORGECTM_BACKUP_PASSPHRASE` (Argon2id + stored salt).
  Wrong/missing key = loud 503, detected at startup via key-check.
  Raw config is never returned by the API and never logged; GUI/API
  show redacted normalized text (operator+; viewer metadata only),
  retrieval audited, retention keep-N/keep-days (pinned + latest
  never pruned), restore-readiness (decrypt+integrity) shown
  separately from backup existence.
- **Drift (M2)**: normalization pipeline (secret/volatile masking —
  hashes, banners, certificates, ACL resequencing, generated ids —
  then section-aware diff) of intended render vs latest backup.
  States **PASS / DRIFT / UNKNOWN / STALE / UNSUPPORTED**; masked
  regions are counted and a masked verdict is **UNKNOWN, never
  PASS**; staleness TTL configurable (default 24h).
- **Config search (M2)**: SQLite FTS5 over **redacted normalized
  text only** — raw config is never indexed.
- Template validation: syntax vs capability-validated reported
  distinctly. Capability matrix migrated from intent-to-config
  (single authoritative source, labels/provenance preserved;
  `generated` ≠ device-verified).
- Full API + OpenAPI; GUI is only an API client. Auth on every API
  route; audit log with actor; roles admin/operator/viewer.

## What M1 does NOT do (owner-gated milestones)

| Milestone | Scope | State |
|---|---|---|
| M1 | Templates, variables, render, diff | built |
| M2 | Read-only collection, encrypted backup, drift | **this release** |
| M3 | Compliance rules, advisory remediation | not built |
| M4 | Push via RunForge, approval, rollback | not built |
| M5 | Day-0 ZTP | not built |

GUI nav items for M3–M5 show honest placeholders, never fake data.
Compliance is **UNKNOWN** until M3 — never shown compliant.

## Run it (simple steps)

1. Build: `cargo build --release` (binary: `target/release/forgectm`)
2. With GUI + API:
   `./forgectm serve` → open http://127.0.0.1:8640
3. Without GUI (API only):
   `./forgectm serve --no-ui` → UI returns 404, API fully works
4. First login: `admin` / `admin` — **change it immediately**
   (Settings & Auth), or set it before first start:
   `FORGECTM_ADMIN_PASSWORD='…' ./forgectm serve`
5. **Backup key (needed for collection/backup):** set one before
   enabling collection, and keep it safe — losing it makes backups
   unrecoverable, by design:
   `FORGECTM_BACKUP_PASSPHRASE='a long passphrase' ./forgectm serve`
   or `FORGECTM_BACKUP_KEY=<64 hex chars>` (e.g. from your vault).
6. Enable collection per device (Devices → click device): SSH
   host/port, read-only username, credential **reference**
   (`env:DEVICE_PW` with the password in the server environment,
   `file:/path`, or `keyfile:/path`), host-key policy, then
   **Collect now**. Collection is off until you do this.
7. Try it without a device: `./forgectm fake-device --port 12222`
   runs a loopback-only test fixture (user `readonly`, password
   `fake-password` unless `FORGECTM_FAKE_PASSWORD` set) answering
   the allowlisted show commands.
5. Options: `--bind 127.0.0.1` (default, loopback only),
   `--port 8640`, `--data-dir ./forgectm-data`.
   Create users: `./forgectm admin create-user --username U --password P --role operator`

## API examples (both modes identical)

```bash
# login -> token
TOKEN=$(curl -s -X POST localhost:8640/api/auth/login \
  -d '{"username":"admin","password":"…"}' | jq -r .token)

curl -H "Authorization: Bearer $TOKEN" localhost:8640/api/health
curl -H "Authorization: Bearer $TOKEN" localhost:8640/api/openapi.json

# variables, device, template, render
curl -H "Authorization: Bearer $TOKEN" -X PUT localhost:8640/api/variables/site/Pune \
  -d '{"vars":{"ntp_server":"10.20.0.10"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST localhost:8640/api/devices \
  -d '{"name":"leaf-01","site":"Pune","role":"leaf","vendor":"Arista","os_family":"EOS","mgmt_ip":"10.20.4.21/24"}'
curl -H "Authorization: Bearer $TOKEN" -X POST localhost:8640/api/templates \
  -d '{"name":"eos-base","vendor":"Arista","os_family":"EOS","features":["interfaces"],
       "body":"hostname {{ device.name }}\nntp server {{ ntp_server }}"}'
curl -H "Authorization: Bearer $TOKEN" -X POST localhost:8640/api/render \
  -d '{"template_id":1,"device_id":1}'
```

53 API routes (see `/api/docs`). Unauthenticated API = 401.

```bash
# enable + collect (M2)
curl -H "Authorization: Bearer $TOKEN" -X PUT localhost:8640/api/devices/1/collection \
  -d '{"enabled":true,"ssh_host":"10.20.4.21","ssh_username":"readonly",
       "credential_ref":"env:DEVICE_PW","host_key_policy":"tofu","interval_secs":3600}'
curl -H "Authorization: Bearer $TOKEN" -X POST localhost:8640/api/devices/1/collect -d '{}'
curl -H "Authorization: Bearer $TOKEN" -X POST localhost:8640/api/drift -d '{"device_id":1}'
curl -H "Authorization: Bearer $TOKEN" "localhost:8640/api/search?q=ntp"
```

## Honest labels

- **Implemented + tested (M1+M2):** both serve modes, auth/RBAC,
  template CRUD+versioning, layered variables, selectors,
  minijinja render + ipaddr filters, secret-ref redaction/rejection,
  validation, capability matrix + loud check, diff redaction,
  ForgeSoT-shaped import, audit, OpenAPI; M2 read-only SSH
  collection vs the fake-device fixture (TOFU/pinned host keys,
  auth failure, timeout, mismatch), AES-256-GCM backup store +
  wrong-key refusal + DB plaintext scan, normalization/masking
  fixtures (EOS/IOS-XE/Junos), drift PASS/DRIFT/UNKNOWN/STALE/
  UNSUPPORTED, retention pruning, scheduled collection, FTS5
  redacted search. Evidence: corpus parity + M2 tests + both E2E
  scripts (below).
- **Simulated / reference-only:** secret resolution (no live vault;
  `vault://` refs fail loudly), ForgeSoT/RunForge integration
  (import JSON only), vendor parsers are **fixture-tested only**
  (`simulated_fixture_tested`), capability states migrated
  `generated`/`partial`/`unsupported` — **none device-verified**.
- **Untested:** real/lab devices (no device access in build env —
  lab packet-capture verification owed before claiming device
  support; EOS/IOS paging behaviour on exec channels, Junos
  display-set completeness, key-auth against real devices),
  Dockerfile (not build-verified), IPv6 ipaddr filters, load/scale,
  TLS termination (reverse proxy in front; loopback default).

## Test it yourself

```bash
cargo test                      # corpus parity gate + M2 unit/fake-SSH tests
cargo build --release
python3 scripts/e2e.py          # M1: boots GUI + --no-ui, full API flow
python3 scripts/e2e_m2.py       # M2: fake device, collect/backup/drift/search
python3 scripts/hooks/check.py --staged   # credential/include audit
```

## Layout

`src/main.rs` server+API+scheduler · `src/render.rs` engine/secrets/diff ·
`src/collect.rs` SSH collection + fake-device fixture ·
`src/crypto.rs` AES-256-GCM backup encryption ·
`src/normalize.rs` masking/normalization/drift ·
`src/capability.rs` + `data/capability-matrix.json` migrated matrix ·
`src/ui.rs` embedded GUI (no CDN) · `src/db.rs` SQLite ·
`tests/corpus_parity.rs` M1 corpus · `tests/m2.rs` M2 tests ·
`scripts/e2e.py` + `scripts/e2e_m2.py` · `CHANGELOG.md`
