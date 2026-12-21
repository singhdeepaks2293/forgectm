# Changelog

## 0.6.0 — ForgeWitness adapter (2026-12-21)

- Thin optional adapter: attach ForgeWitness check pack to a push
  plan (pack id/version/hash + intent snapshot/hash pinned and
  verified live; approval binds pin + pre_run_id + freshness into
  manifests; pack/intent change after approval invalidates plan).
- Pre-check gates submit, post-check gates complete (E1 PASS or
  PASS_WITH_WARNINGS with audited approver/admin ack + SoD;
  FAIL/UNKNOWN/stale/adapter-down/timeout blocks, no silent
  fallback). Idempotent pre/post submission (retry replays, no
  duplicate device hit). Evidence by reference only, raw evidence
  never cached. Service token by env reference only, never
  stored/logged. Explicit detach + re-approval escape labelled
  built-in-gates-only; built-in gates intact; no
  auto-rollback/ticket/apply. GUI panel + Settings; 100 API routes.
- Mock/fixture-tested only: scripts/fake_forgewitness.py +
  scripts/e2e_witness_adapter.py (42 checks) + witness unit/
  contract tests. Not tested against real ForgeWitness/device.
  Docs: docs/FORGEWITNESS-ADAPTER.md.

## 0.5.0 — M5: Day-0 ZTP (2026-12-19)

- ZTP endpoint default-OFF (Settings or FORGECTM_ZTP_ENABLED),
  rate-limited per-IP + global (429 loud), every claim attempt
  audited, security-relevant attempts alert in GUI/API.
- Serial allowlist pre-registration + owner-confirm on first claim
  (non-allowlisted claims pending + alert, reject path); states
  expected/claimed_pending_confirm/confirmed/token_issued/
  config_delivered/enrolled/rejected/expired/revoked, illegal
  transitions rejected.
- Single-use short-TTL serial-bound token, stored hashed only
  (constant-time verify), shown once via claim-status poll or
  operator issue-token; replay/expired/wrong-serial refused loudly.
  Re-delivery requires re-confirm + new token.
- Bootstrap config rendered at confirm (M1 engine, layered vars),
  hash-pinned, secret refs only — no long-lived secrets; redacted
  operator preview; delivered once; enrolled callback single-use;
  rotation_state=pending_rotation (rotate via M4 push plan, not
  automatic); collection remains off until explicitly enabled.
- Transport: optional HTTPS bootstrap listener (rustls,
  FORGECTM_ZTP_TLS_CERT/KEY/PORT, device routes only) or plain
  HTTP only with explicit isolated-provisioning-network
  acknowledgement — HTTP never called secure. DHCP out of scope;
  docs/ZTP.md has threat model + DHCP guidance + lab steps.
- Device routes /ztp/v1/* separate namespace, token/receipt auth
  only; operator tokens refused there and device tokens refused on
  operator API (tested). 94 API routes, GUI ZTP screen + status
  strip pending claims, device detail enrollment link.
- Honest labels: simulated_fixture_tested (fake-device HTTP/HTTPS
  flow in scripts/e2e_m5.py); no real device/DHCP tested, lab
  packet capture owed. Agreed plan v2 M1–M5 now complete.

## 0.4.0 — M4: push plans via RunForge (2026-12-19)

- Hash-pinned push plans from stored renders or advisory
  remediation plans (round-trip-safe lines only): template/version,
  variable snapshot (secret refs+versions), device + SoT revision,
  pre-push backup hash, capability + execution/rollback method
  pinned per target in a versioned manifest
  (docs/RUNFORGE-HANDOFF.md + docs/push-manifest.schema.json).
- Encrypted immutable artifacts (per-object AES-256-GCM DEK wrapped
  by backup key), TTL expiry invalidates + crypto-shreds, no
  re-render after approval. Push artifacts carry secret refs only
  (executor resolves); rollback artifacts are raw backup = secret
  material, explicit acknowledgement required.
- Lifecycle draft/simulation/awaiting_approval/approved/submitted/
  executing/verifying/completed/failed/verification_required/
  invalidated/expired/rolled_back; illegal transitions rejected.
  Approver/admin approves, SoD default on, simulated-capability
  acknowledgement required (nothing device-verified yet).
- RunForge handoff on its real routes
  (POST /api/projects/{pid}/templates/{tid}/run, GET /api/runs/{id},
  Bearer token by env:/file: ref, idempotency key = manifest hash).
  Pre-submit read-only re-collection must match pinned backup hash
  or plan invalidates. Unconfigured/unreachable RunForge = loud,
  approved-not-submitted, never fake execution. http only in M4.
- Waves gated on post-check verification, abort count/percent
  thresholds, per-device push-window collection suspension,
  post-check drift/compliance/hash verification (ack != verified),
  execution history + audit correlation (plan/approval/RunForge
  execution/device/post-check).
- Rollback as a new hash-pinned plan via RunForge, capability-gated
  method stated pre-approval; parent marked rolled_back on verified
  completion. Auto-rollback flag recorded, default off.
- GUI Push Plans approval workspace + Executions history + RunForge
  settings; 81 API routes. fake-device fixture re-reads config file
  per exec so executor-applied changes are collectable.
- Honest labels: simulated_fixture_tested (fake-device +
  scripts/fake_runforge.py); real RunForge/device + lab capture
  still owed. No direct SSH push route exists; ZTP is M5.

## 0.3.0 — M3: compliance rules + advisory remediation (2026-12-18)

- Compliance rules: typed schema (required / forbidden /
  section_required / section_forbidden / value_equals; substring or
  glob patterns), severity, applicability selector
  (vendor/family/site/country/tag/role/device), versioned CRUD,
  enable/disable, starter example pack (NTP value, no-telnet,
  SSH-only, banner presence, SNMP presence — editable/disableable).
  Plaintext secret values in rules are refused.
- Evaluation over latest normalized backup, on demand + automatic
  after collection, history stored. States PASS / FAIL / UNKNOWN /
  STALE / UNSUPPORTED with redacted evidence pinned to rule
  version + backup hash + collection time. Masked value regions,
  uncollected, empty and stale configs are UNKNOWN/STALE, never
  PASS. Section names in evidence are redacted (secret top-level
  lines cannot leak via section).
- Waivers per rule+device/selector: reason + expiry required,
  owner/actor audited, WAIVED shown distinctly (never PASS),
  expired/revoked waivers stop applying.
- Advisory remediation plans from FAIL results + drift: versioned,
  hash-pinned inputs (rule versions, backup hash, render, drift),
  diff preview, redacted export. Advisory only — no execution
  endpoint; secret/masked lines never emitted; only round-trip-safe
  lines generated, rest is guidance; not-executable label while
  parsers are fixture-tested/simulated.
- GUI: Compliance (matrix, rules CRUD, waivers), Remediation Plans,
  real compliance counts in status strip/overview/device detail.
  68 API routes, OpenAPI updated; both serve modes unchanged.
- Honest labels: simulated_fixture_tested, lab packet-capture
  verification still owed; no push (M4) or ZTP (M5).

## 0.2.0 — M2: read-only collection, encrypted backup, drift (2026-12-18)

- SSH collection (pure-Rust russh): default-off per device, explicit
  enablement, one allowlisted show/display command per vendor family
  (EOS/IOS-XE `show running-config`, Junos
  `show configuration | display set`), no user-supplied command
  anywhere. Manual + scheduled collection, per-device lock, bounded
  timeouts, full audit, failure never becomes empty config.
- Credentials by reference only (`env:` / `file:` / `keyfile:`;
  `vault://` loud-fails until a live vault exists). Host keys pinned
  or TOFU-pinned with audit; mismatch refuses before auth; no
  accept-all mode.
- Backup store: SQLite content-addressed dedup, per-object
  AES-256-GCM, key via `FORGECTM_BACKUP_KEY` (hex) or
  `FORGECTM_BACKUP_PASSPHRASE` (Argon2id + stored salt), startup
  key-check (wrong key = loud refusal). Raw config never returned
  by API or logged; redacted normalized reads are operator+ and
  audited; viewer metadata only. Retention keep-N/keep-days, pinned
  and latest never pruned, orphan blobs deleted. Restore-readiness
  (decrypt + integrity) reported separately from existence.
- Normalization + drift: secret/volatile masking (hashes, banners,
  certificates, ACL resequencing, generated ids), section-aware
  diff, states PASS/DRIFT/UNKNOWN/STALE/UNSUPPORTED, masked-region
  verdict UNKNOWN never PASS, configurable staleness TTL.
- Config search: FTS5 over redacted normalized text only.
- GUI: Devices + device detail with collection config, Drift,
  Backups + search, real status-strip counts, collection settings.
  53 API routes, OpenAPI updated; both serve modes unchanged.
- `forgectm fake-device` loopback test fixture (not part of serve).
- Honest labels: parsers fixture-tested/simulated, no device
  verification yet (lab capture owed); no compliance (M3), push
  (M4), or ZTP (M5).

## 0.1.0 — M1: templates + render (2026-12-18)

- Templates with versioning, minijinja rendering (documented
  subset, ipaddr filters, loud failure), layered variables
  global→site→role→device, selectors, secret references with
  redacted stored renders, render preview + diff vs supplied
  baseline, capability matrix migrated from intent-to-config with
  labels/provenance preserved, corpus parity gate, full API +
  OpenAPI, GUI/API-only modes, auth/RBAC/audit.
