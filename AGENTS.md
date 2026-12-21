# AGENTS.md — ForgeCTM

Project rules for anyone (human or agent) working in this repo.
Plan of record: ForgeCTM plan v2 (3/3 agreed Muse+Qwen+ChatGPT);
POC approved as final UI direction. Milestones are owner-gated.

## What this is
- Single Rust binary `forgectm`: `serve` (GUI+API), `serve --no-ui`
  (API only), `admin create-user`, `version`. SQLite (WAL), loopback
  bind default `127.0.0.1:8640`, data `./forgectm-data`.
- Middle layer only: ForgeSoT = data, RunForge = execution,
  ForgeCTM = templates/intended config/backup/drift/compliance/ZTP.
  No new SoT, no second runner, no direct SSH push ever.
- M1 = templates + layered variables + render preview + diff (built).
  M2 = read-only collection + encrypted backup + drift (built).
  M3 = compliance rules + advisory remediation (built).
  M4 = push plans via RunForge (built). M5 = Day-0 ZTP (built).
  Agreed plan M1–M5 complete; further scope needs owner + reviewers.

## Hard rules
1. **API-first, with/without GUI.** Every GUI capability exists in
   `/api/...` first (OpenAPI at `/api/openapi.json`); `--no-ui` must
   never lose functionality. Auth on every API route except login —
   open ≠ unauthenticated. Actor identity in audit.
2. **Secrets by reference only.** `secret("vault://…", version=N)` /
   `{"$secret_ref":…,"version":N}`. Plaintext secret keys/values
   rejected actively. Stored intended config = redacted render +
   refs. Resolved secrets never in DB/logs/diffs/exports/audit.
3. **Loud failure.** Unsupported syntax/filter/feature/vendor,
   missing variables, malformed/unversioned secret refs refuse with
   structured issues. Never silent misrender or downgrade.
4. **UNKNOWN never compliant.** Unverified parser / unsupported /
   stale / masked region = UNKNOWN. Capability labels preserved
   from intent-to-config migration; `generated` ≠ device-verified;
   never promote a label without the evidence that earns it.
5. **One capability matrix.** `data/capability-matrix.json` is the
   single authoritative versioned source (migrated, provenance in
   file). No second matrix or secrets scheme.
6. **Single writer.** One server process per data dir (SQLite WAL,
   busy_timeout, short transactions). No multi-writer HA claims.
7. **Collection safety (M2).** Read-only, default-off per device,
   only the allowlisted show/display command per vendor family —
   never add a user-supplied command path. Credentials by reference
   (`env:`/`file:`/`keyfile:`; `vault://` loud-fails until live
   vault). Host-key pinned/TOFU, mismatch refuses pre-auth, no
   accept-all. Failure never becomes empty config.
8. **Backups are secret material (M2).** AES-256-GCM per object,
   key from env/passphrase only, wrong key loud. Raw config never
   in API responses, logs, FTS index, or audit; redacted normalized
   derivatives only, operator+ for content. Retention never prunes
   pinned/latest.
9. **Tests before done.** `cargo test` (corpus parity gate +
   `tests/m2.rs` + `tests/m3.rs` + `tests/m4.rs` + `tests/m5.rs`) + `python3 scripts/e2e.py` +
   `python3 scripts/e2e_m2.py` + `python3 scripts/e2e_m3.py` +
   `python3 scripts/e2e_m4.py` + `python3 scripts/e2e_m5.py` +
   `python3 scripts/e2e_witness_adapter.py` both
   modes before calling anything complete. Honest verified/simulated labels in README. Real-device
   claims need lab packet capture first.
10. **Embedded files in Docker COPY set.** `include_str!` files
   (data/capability-matrix.json) must be in every Dockerfile COPY.
11. **Compliance/remediation (M3).** UNKNOWN/STALE/UNSUPPORTED/WAIVED
    are never PASS. Masked value regions cannot be judged (presence-
    only is the explicit exception). Waivers always expire.
    Remediation is advisory-only: no execution endpoint, secret/
    masked lines never emitted, only round-trip-safe lines generated.
12. **Push (M4).** RunForge is the only executor; never add a
    direct device-write path. Approval binds to plan/manifest hash;
    artifact byte-identical, TTL + crypto-shred; pre-push device
    hash re-verify; SoD + simulated-capability ack; completed only
    after post-check verification. Handoff contract:
    docs/RUNFORGE-HANDOFF.md.
13. **ZTP (M5).** Endpoint default-off, rate-limited, owner-confirm
    first claim, single-use serial-bound token hashed only,
    bootstrap secret refs only, enroll-then-rotate, collection
    never auto-enabled. HTTP bootstrap only with explicit
    isolated-network acknowledgement; never call HTTP secure.
    Device routes /ztp/v1/* token/receipt auth only, separate
    from operator auth. Threat model: docs/ZTP.md.
14. **ForgeWitness adapter (0.6.0).** Optional thin adapter:
    pack id/version/hash + intent snapshot/hash pinned into
    approval, pre gates submit / post gates complete (E1),
    UNKNOWN/down/timeout/stale blocks with no silent fallback,
    PWW needs audited approver/admin ack (SoD), evidence by
    reference only (never cache raw), service token env-ref only
    (never stored/logged), detach+re-approval escape labelled
    built-in-gates-only, pack change after approval invalidates.
    Built-in gates remain intact; no auto-rollback/ticket/apply.
    Mock/fixture-tested only (fake_forgewitness.py); real
    ForgeWitness/device verification owed. Docs:
    docs/FORGEWITNESS-ADAPTER.md. Tests: tests/witness_adapter.rs
    + scripts/e2e_witness_adapter.py.
15. **Hooks.** `python3 scripts/hooks/check.py --staged` before
   committing (`git config core.hooksPath scripts/hooks`). Never
   bypass it to land a secret — remove the secret.

## Conventions
- Docs are part of the feature: README (simple step-by-step),
  docs/TEMPLATE-SUBSET.md when rendering semantics change.
- Prefer explicit failure over silent fallback (auth, secrets,
  capability, redaction).
