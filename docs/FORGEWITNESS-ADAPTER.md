# ForgeWitness adapter (thin, optional, fail-closed)

Status: **built, mock/fixture-tested only** (`scripts/fake_forgewitness.py`
+ `scripts/e2e_witness_adapter.py`). Not yet tested against a real
ForgeWitness or a real device. Contract: `forgecheck/1` (additive only).

ForgeCTM built-in gates remain intact. The adapter is optional:
no pack attached = built-in gates only, labelled `built-in-gates-only`
in plan detail/GUI. A pack attached = `forgewitness-attached`.

## Configure (admin, Settings & Auth or env)

- `forgewitness_base_url` / `FORGECTM_FORGEWITNESS_URL` — `http://…`
  (https client not built; use a TLS-terminating local proxy, loud
  failure, no silent downgrade — same as RunForge).
- `forgewitness_token_ref` / `FORGECTM_FORGEWITNESS_TOKEN_REF` —
  **`env:NAME` only**. The service token value is resolved from the
  server environment at call time and is never stored in the DB,
  settings, audit, or logs. Plaintext and `file:` refs are refused.
  The ForgeWitness-side user must have role `adapter` (create/read
  own runs, evaluate gates, evidence refs; cannot publish packs,
  read raw evidence, enroll host keys, or ack warnings).
- `forgewitness_timeout_secs` / `FORGECTM_FORGEWITNESS_TIMEOUT_SECS`
  — 1–60, default 10.

## Flow

1. **Attach** `POST /api/push-plans/{id}/witness/attach`
   `{pack_id, intent, freshness_ttl_secs?, device_map?}` — the pack
   is verified live against ForgeWitness; pack id/version/hash +
   intent snapshot/hash are pinned. Secret-looking intent keys are
   refused (intent is stored). `device_map` optionally maps a
   ForgeCTM device id/name to a ForgeWitness device id, in which
   case runs use collection-runs (real SSH collection); otherwise
   check-runs by device name. Adapter down/unconfigured = no attach
   (503, UNKNOWN).
2. **Pre-check** `POST …/witness/pre-check` — one run per target,
   deterministic idempotency key (retry replays, no duplicate
   device hit). Verdict + run id + evidence reference stored;
   raw evidence is never cached in ForgeCTM.
3. **Approve** — approval re-verifies the pack live and binds pack
   id/version/hash + intent snapshot/hash + `pre_run_id` +
   freshness TTL into every manifest (hash-pinned). Adapter down
   blocks approval. **Pack/intent change after approval invalidates
   the plan** (attach returns 409, plan `invalidated`).
4. **Submit** — gated: fresh PASS, or PASS_WITH_WARNINGS with a
   recorded audited ack, re-verified live against ForgeWitness.
   FAIL / UNKNOWN / stale / adapter down / timeout = submit refused
   (409, plan stays approved). No silent fallback to built-in-only.
5. **Poll / complete** — built-in post-check must verify **and**,
   with a pack attached, the ForgeWitness post-check must PASS
   (or PASS_WITH_WARNINGS + ack) before a target completes.
   FAIL/UNKNOWN = `verification_required`, rollback **offered,
   never auto**. Post submission is idempotent per RunForge
   execution, so ack + re-poll completes without a duplicate hit.
6. **Ack** `POST …/witness/ack` `{stage, ack_reason}` — approver/
   admin only, SoD vs plan creator, reason required, audited.
   PASS_WITH_WARNINGS is never silently PASS.
7. **Detach escape** `POST …/witness/detach`
   `{reason, acknowledge_built_in_gates_only: true}` — approver/
   admin only, explicit and audited, labelled `built-in-gates-only`.
   An approved plan returns to `awaiting_approval` for re-approval
   under SoD; a witness-blocked `verification_required` target whose
   built-in post-check verified completes on next poll.

`GET /api/push-plans/{id}/witness` and the plan detail `witness`
block expose pin, verdicts, freshness, ack, and evidence links
(reference only; operators authenticate to ForgeWitness).

No auto-rollback, auto-ticket, or auto-apply anywhere in the adapter.
