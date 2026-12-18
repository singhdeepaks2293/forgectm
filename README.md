# ForgeCTM — Configuration Template Management

Owner: Deepak Singh · Contributor: Muse (agent)
License: Apache-2.0 · Status: **M1 built** (plan v2, 3/3 agreed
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

## What M1 does (this release)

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
  lines redacted and non-diffable). **No device contact in M1.**
- Template validation: syntax vs capability-validated reported
  distinctly. Capability matrix migrated from intent-to-config
  (single authoritative source, labels/provenance preserved;
  `generated` ≠ device-verified).
- Full API + OpenAPI; GUI is only an API client. Auth on every API
  route; audit log with actor; roles admin/operator/viewer.

## What M1 does NOT do (owner-gated milestones)

| Milestone | Scope | State |
|---|---|---|
| M1 | Templates, variables, render, diff | **this release** |
| M2 | Read-only collection, encrypted backup, drift | not built |
| M3 | Compliance rules, advisory remediation | not built |
| M4 | Push via RunForge, approval, rollback | not built |
| M5 | Day-0 ZTP | not built |

GUI nav items for M2–M5 show honest placeholders, never fake data.
Compliance is **UNKNOWN** in M1 — never shown compliant.

## Run it (simple steps)

1. Build: `cargo build --release` (binary: `target/release/forgectm`)
2. With GUI + API:
   `./forgectm serve` → open http://127.0.0.1:8640
3. Without GUI (API only):
   `./forgectm serve --no-ui` → UI returns 404, API fully works
4. First login: `admin` / `admin` — **change it immediately**
   (Settings & Auth), or set it before first start:
   `FORGECTM_ADMIN_PASSWORD='…' ./forgectm serve`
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

38 API routes (see `/api/docs`). Unauthenticated API = 401.

## Honest labels

- **Implemented + tested (M1):** both serve modes, auth/RBAC,
  template CRUD+versioning, layered variables, selectors,
  minijinja render + ipaddr filters, secret-ref redaction/rejection,
  validation, capability matrix + loud check, diff redaction,
  ForgeSoT-shaped import, audit, OpenAPI. Evidence: corpus parity
  tests + E2E script (below).
- **Simulated / reference-only:** secret resolution (no vault in
  M1), ForgeSoT/RunForge integration (import JSON only, no live
  connection), vendor capability states are migrated
  `generated`/`partial`/`unsupported` — **none device-verified**.
- **Untested:** Dockerfile (not build-verified, no Docker in build
  env), real devices (no contact in M1 by design), IPv6 ipaddr
  filters, load/scale, TLS termination (put a reverse proxy in
  front; bind is loopback by default).

## Test it yourself

```bash
cargo test                      # corpus parity gate + unit tests
cargo build --release
python3 scripts/e2e.py          # boots GUI + --no-ui, full API flow
python3 scripts/hooks/check.py --staged   # credential/include audit
```

## Layout

`src/main.rs` server+API · `src/render.rs` engine/secrets/diff ·
`src/capability.rs` + `data/capability-matrix.json` migrated matrix ·
`src/ui.rs` embedded GUI (no CDN) · `src/db.rs` SQLite ·
`tests/corpus_parity.rs` M1 sign-off corpus · `scripts/e2e.py`
