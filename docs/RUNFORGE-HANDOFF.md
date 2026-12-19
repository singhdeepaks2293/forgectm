# ForgeCTM → RunForge push handoff (M4)

How ForgeCTM pushes config **without ever pushing itself**: ForgeCTM
plans, renders, approves and verifies; RunForge executes. There is no
direct SSH push from ForgeCTM, ever (AGENTS.md hard rule: middle layer
only — ForgeSoT = data, RunForge = execution, ForgeCTM =
templates/intended config/backup/drift/compliance/ZTP).

Manifest schema: `docs/push-manifest.schema.json`
(`schema_version: "forgectm-push-manifest/1"`).
Test fixture: `scripts/fake_runforge.py` (see "Fake fixture" below).

> **Honest label:** this contract is **untested against a real
> RunForge**. The routes/auth below were inspected in the RunForge
> source (`~/workspace/runforge`), and ForgeCTM's client is exercised
> against the fake fixture, which simulates the device as a local
> file. No real RunForge template executor for ForgeCTM manifests
> exists yet, no real device has been pushed through this path, and
> nothing here is device-verified. Capability labels in the manifest
> must keep saying so (`generated`/`simulated` ≠ device-verified).

## Roles

**ForgeCTM (planner/verifier, never executor)**

- Builds the push/rollback plan: target devices, waves, artifact per
  device (render / remediation patch / rollback backup), pre-push
  backup + pinned device-config hash, post-check.
- Records approval (`approval_id`, `approved_by`) before anything is
  submitted. Approval is where the secret-material and
  simulated-capability acknowledgements live (see warnings below).
- Submits one RunForge run per device, polls it, orchestrates waves
  and abort, then re-collects (read-only) and runs the post-check.
  A run reporting `success` is not by itself proof the intended
  config landed — the post-check is.
- Never opens a device session for push, never resolves secret refs
  into the manifest/DB/logs, never logs artifact content.

**RunForge template executor (the only thing that touches the device)**

The RunForge project/template ForgeCTM submits to must implement an
executor that, for every run, in this order:

1. **Re-verify the manifest.** Recompute `manifest_hash` (below);
   refuse on mismatch. Check `schema_version`, `artifact.expires_at`
   (refuse if expired), and that the secret-material flags do not
   understate the artifact (a rollback artifact is always
   `secret_material: true` and `contains_resolved_secrets: true` —
   refuse if it claims otherwise).
2. **Re-verify the artifact.** `sha256(base64decode(artifact_b64))`
   must equal `inputs.artifact_hash` and `manifest.artifact.hash`,
   and the byte length must equal `manifest.artifact.size`. Refuse
   on any mismatch; never apply a partially verified artifact.
3. **Check capability honesty.** If `execution.capability_label` is
   a simulated/generated label and
   `execution.simulated_capability_acknowledged` is not `true`,
   refuse.
4. **Resolve secret refs executor-side.** `source.secret_refs[]`
   (`{ref, version}`, version mandatory) are resolved by the
   executor against the vault at apply time — ForgeCTM sends
   references, not values (the rollback exception is below). An
   unversioned or unresolvable ref is a loud refusal, never a
   placeholder pushed to a device.
5. **Pin check immediately pre-push.** Re-read the device's current
   config and refuse unless its hash equals
   `preconditions.device_config_hash_must_equal`. This check must be
   as close to the apply as the vendor method allows (it exists to
   catch "someone changed the device after approval"); a null pin on
   a push is a refusal, not a skip.
6. **Apply via the vendor method** named in `execution.method` for
   `target.vendor`/`target.os_family`, to `target.mgmt_ip` only.
   For rollback (`kind: "rollback"`), apply via `rollback.method`
   and only when `rollback.supported` is true.
7. **Report success only after apply.** The run status may become
   `success` only once the device has accepted the change; any
   refusal or device error is `failed` with a redacted reason.
8. **Never log the artifact or secrets.** Not in run logs, not in
   summaries, not in errors. Log hashes, IDs, device name, method,
   and outcome only. Purge the run inputs (which contain
   `artifact_b64`) as soon as the run finishes — see the storage
   warning below.

## Real RunForge routes used

Inspected in RunForge source; ForgeCTM uses exactly two routes:

```
POST /api/projects/{pid}/templates/{tid}/run
Authorization: Bearer <token>
{
  "inputs": {
    "forgectm_manifest": { ...manifest, see schema... },
    "artifact_b64": "<base64 artifact bytes>",
    "artifact_hash": "<sha256 hex of the artifact bytes>"
  },
  "idempotency_key": "<manifest_hash>:<device_id>"
}
→ 200 run object {id, status, ...}   (status starts "queued")

GET /api/runs/{id}
Authorization: Bearer <token>
→ 200 run object {id, status, project_id, template_id, created,
                  finished, summary, ...}
  status ∈ queued | running | waiting_approval | success |
           failed | cancelled | unknown
```

- **Auth:** Bearer token on both routes, scoped to the RunForge
  project/template. The token is a credential: vault/env reference
  only, never in the manifest, DB, or logs. Use TLS whenever RunForge is not on loopback (M4 client is http-only;
  terminate TLS at a local proxy until an https client lands) — the request body can carry
  secret material (below), and base64 is an encoding, not
  encryption.
- **Idempotency:** `idempotency_key = "<manifest_hash>:<device_id>"`
  per device per approved plan. Real RunForge returns the existing
  run for a repeated key instead of creating a second one, so a
  ForgeCTM retry after a network timeout re-attaches to the same run
  instead of double-pushing. ForgeCTM must therefore never reuse a
  plan hash for different artifact bytes, and must treat an
  ambiguous submission outcome as "poll the run", not "submit again
  under a new key".
- **Polling:** `queued`/`running`/`waiting_approval` are in-flight;
  `success`/`failed`/`cancelled` are terminal. `unknown` is **not**
  success and not safe to blind-retry: surface it to the operator,
  keep the wave halted, and reconcile by re-collecting the device.
- **Inputs echo warning:** real RunForge stores run inputs and
  returns them on `GET /api/runs/{id}`. ForgeCTM must not log or
  persist that response verbatim, and the executor/RunForge side
  must purge stored inputs after the run (storage warning below).

## Manifest

One manifest per device per run. Full field definitions, required
fields and enums are in `docs/push-manifest.schema.json`; in short:

| Field | Meaning |
|---|---|
| `schema_version` | Always `"forgectm-push-manifest/1"` |
| `manifest_hash` | sha256 of canonical JSON of the manifest without this field |
| `plan_id`, `plan_name` | Approved plan identity (plan hash is ForgeCTM-side; manifest hash is the binding) |
| `approval_id`, `approved_by` | Who approved, recorded before submission |
| `kind` | `push` \| `rollback` |
| `wave` | Wave index within the plan (ForgeCTM-side orchestration) |
| `target` | `device_id`, `device_name`, `vendor`, `os_family`, `mgmt_ip`, `sot_revision` |
| `source` | `type` (`render`\|`remediation`\|`rollback`), `template_id`/`template_version`, `render_id`, `remediation_plan_id`, `rule_versions`, redacted `variable_snapshot`, `secret_refs: [{ref, version}]` |
| `artifact` | `ref`, `hash` (sha256 hex), `size`, `expires_at`, `secret_material`, `contains_resolved_secrets` |
| `preconditions` | `pre_push_backup_id`, `pre_push_backup_hash`, `device_config_hash_must_equal` (pinned pre-push device config hash) |
| `execution` | `method`, `capability_label`, `simulated_capability_acknowledged` |
| `rollback` | `method`, `supported`, `backup_hash` |
| `post_check` | `collect: true`, `verify`: `drift_pass` \| `compliance_no_fail` \| `config_hash_equals_backup` |

**Manifest hash:** `sha256` hex of the canonical JSON encoding of
the manifest **without** the `manifest_hash` field — object keys
sorted, separators `,` and `:` (no spaces), UTF-8 with non-ASCII
unescaped. Both sides recompute it independently; any field changed
after approval (target, artifact, pins, flags) changes the hash and
must fail verification rather than silently ride along.

**Artifact by source type:**

- `render` — full intended config text (secret refs resolved
  executor-side; the stored render stays redacted).
- `remediation` — patch lines: `+ <line>` add if absent,
  `- <line>` remove the matching line, `!` lines are comments.
  Secret/masked lines are never emitted (M3 rule), so a remediation
  artifact should have `contains_resolved_secrets: false`.
- `rollback` — the raw pre-push backup config, restored wholesale.
  See the warning below.

## Lifecycle, waves, abort

1. ForgeCTM builds the plan and takes a pre-push backup per device,
   pinning `device_config_hash_must_equal` from that collection.
2. Operator approves the plan (including any acknowledgements).
   Only then are artifacts materialised and manifests hashed.
3. Waves run in order; devices within a wave may run in parallel.
   ForgeCTM submits one run per device and polls to a terminal
   status.
4. **Abort:** any `failed`/`cancelled`/`unknown` run, a post-check
   failure, or an operator abort halts the plan — no later wave is
   launched, and in-flight runs are left to reach a terminal state
   (never assumed). The plan records per-device outcome honestly:
   pushed+verified, pushed+unverified, failed, not attempted.
5. After each successful run, ForgeCTM re-collects the device
   (read-only M2 collection) and applies `post_check.verify`:
   `drift_pass` (render pushes), `compliance_no_fail` (remediation),
   or `config_hash_equals_backup` (rollback). Post-check failure is
   a plan failure even if the run said `success`, and is the trigger
   to offer rollback — rollback is its own approved plan
   (`kind: "rollback"`), never an automatic unapproved push.

## Expiry and crypto-shredding

- `artifact.expires_at` bounds the whole handoff: the executor
  refuses an expired artifact, and ForgeCTM refuses to submit one.
  Expiry is short (the approval-to-apply window), not a retention
  period.
- When a plan finishes, fails, or expires, ForgeCTM destroys the
  materialised artifact and any per-artifact key used to protect it
  (crypto-shredding): the encrypted backup at rest stays, but the
  plaintext handoff copy and its key do not. The redacted render,
  manifest, hashes and audit record are what remain.
- The same applies on the RunForge side: stored run inputs
  containing `artifact_b64` must be purged when the run reaches a
  terminal state. Until that purge is proven against a real
  RunForge, assume inputs persist in RunForge's database and treat
  that database as secret-bearing storage (access control, backups,
  retention) whenever rollback or resolved-secret artifacts are in
  play.

## ⚠ Rollback artifacts are secret material

A rollback artifact is the **raw pre-push backup**: real device
config, including any embedded passwords, keys and community
strings. `artifact_b64` therefore carries secret material in the
request body, and RunForge's input storage may retain it. The same
applies to any render artifact that contains resolved secrets
instead of refs. Rules:

- `artifact.secret_material` and `artifact.contains_resolved_secrets`
  must be `true` for rollback; the executor refuses a rollback whose
  flags understate this.
- **Explicit acknowledgement required:** the approval recorded for a
  rollback (or resolved-secret) plan must explicitly acknowledge
  that secret material transits RunForge and may be stored in its
  run inputs until purged. No acknowledgement, no submission.
- TLS to RunForge is mandatory off-loopback; a scoped, rotatable
  bearer token; RunForge input purge after terminal state;
  ForgeCTM never logs/persists the submission body or the run
  response verbatim.
- Prefer refs over resolved secrets everywhere else: render and
  remediation artifacts should carry `secret_refs` for the executor
  to resolve, keeping `contains_resolved_secrets: false`.

## Fake fixture (`scripts/fake_runforge.py`)

Stdlib-only **test fixture** — clearly labelled, never a real
executor, never point it at a real device. It simulates the device
as a local config file so ForgeCTM's client, waves, abort and
post-check can be tested end to end.

```sh
python3 scripts/fake_runforge.py --port 18080 --token test-token
# prints: fake_runforge TEST FIXTURE listening on http://127.0.0.1:18080
```

- `POST /api/projects/{pid}/templates/{tid}/run` — Bearer token
  required (401 otherwise). Verifies `manifest_hash` recomputes,
  `sha256(artifact_b64) == inputs.artifact_hash ==
  manifest.artifact.hash` (and `artifact.size`), and that every
  secret ref is versioned. Any mismatch → `422
  {"error": ..., "kind": "manifest_mismatch"}` and **no run is
  created**. A repeated `idempotency_key` returns the original run
  without re-applying.
- Simulated apply, per the control registry
  (`device_name → {config_file, mode}`): mode `fail` → run `failed`,
  file untouched. Mode `success` → `kind: rollback` or
  `source.type: render` replaces `config_file` with the artifact
  text; `source.type: remediation` applies the `+ `/`- ` patch
  lines (`!` comments ignored). Unregistered devices succeed with
  no file written. Runs finish immediately (`success`/`failed`) —
  no queued/running phase.
- `GET /api/runs/{id}` → `{id, status, project_id, template_id,
  created, finished, summary: {forgectm_plan_id, device_name,
  verified_hashes: true}}`; 404 for unknown IDs. The artifact
  content is never stored in or returned from the run record, and
  never logged.
- `POST /__control {"devices": {name: {"config_file": path,
  "mode": "success"|"fail"}}, "reset": bool}` — test-only registry
  control; `reset: true` clears devices, runs and idempotency keys
  before applying the payload. `GET /__control` returns a state
  summary. (Real RunForge has no such route; the fixture's `GET`
  routes also don't enforce the bearer token. Both are fixture-only
  simplifications — the client must still send the token as it
  would to real RunForge.)

Fixture simplifications vs. the executor duties above: it does not
check `expires_at`, the pre-push pin hash against the config file,
capability labels, or resolve secret refs — it verifies hashes and
versioned refs, then simulates the apply. Passing against the
fixture proves the ForgeCTM client contract, **not** real-RunForge
or real-device behaviour.
