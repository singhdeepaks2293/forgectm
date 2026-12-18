# Changelog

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
