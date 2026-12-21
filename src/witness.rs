//! ForgeWitness adapter (thin, optional): attach a check pack to a
//! push plan and gate submit/complete on its verdicts (plan v2.2
//! E1/A8). ForgeCTM built-in gates stay intact; no pack attached =
//! built-in-gates-only, labelled. Adapter down/timeout = UNKNOWN,
//! gate closed, no silent fallback. Evidence by reference only —
//! raw evidence is never cached in ForgeCTM. No auto-rollback,
//! auto-ticket, or auto-apply. Mock/fixture proven only; no real
//! ForgeWitness/device verified yet.

use crate::push;
use crate::render;
use serde_json::{json, Value};

pub const CONTRACT: &str = "forgecheck/1";
pub const GATE_LABEL_ATTACHED: &str = "forgewitness-attached";
pub const GATE_LABEL_BUILTIN: &str = "built-in-gates-only";
pub const DEFAULT_FRESHNESS_TTL_SECS: i64 = 3600;

/// E1 gate predicate, mirrored from ForgeWitness: PASS opens;
/// PASS_WITH_WARNINGS opens only with audited ack; FAIL/UNKNOWN
/// (incl. adapter down/timeout) never open.
pub fn gate_allows(overall: &str, ack: bool) -> bool {
    match overall {
        "PASS" => true,
        "PASS_WITH_WARNINGS" => ack,
        _ => false,
    }
}

/// Worst-of aggregate across target devices:
/// FAIL > UNKNOWN > PASS_WITH_WARNINGS > PASS. Empty = UNKNOWN
/// (zero applicable/targets never vacuously passes).
pub fn aggregate_verdict(verdicts: &[String]) -> String {
    if verdicts.is_empty() {
        return "UNKNOWN".into();
    }
    for want in ["FAIL", "UNKNOWN", "PASS_WITH_WARNINGS"] {
        if verdicts.iter().any(|v| v == want) {
            return want.into();
        }
    }
    if verdicts.iter().all(|v| v == "PASS") {
        "PASS".into()
    } else {
        "UNKNOWN".into()
    }
}

/// Service token by env reference ONLY (stricter than RunForge's
/// env:/file:): the value is resolved from the server environment
/// at call time, never stored in DB/settings/audit/logs.
pub fn validate_token_ref(token_ref: &str) -> Result<(), String> {
    let name = token_ref.strip_prefix("env:").ok_or_else(|| {
        "forgewitness_token_ref must be env:NAME (service token by env reference only, never a plaintext token)".to_string()
    })?;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        || name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true)
    {
        return Err("forgewitness_token_ref env name must be [A-Z_][A-Z0-9_]*".into());
    }
    Ok(())
}

pub fn validate_base_url(base_url: &str) -> Result<(), String> {
    if base_url.is_empty() {
        return Ok(()); // unconfigured is a loud state at use time
    }
    if !base_url.starts_with("http://") {
        return Err(
            "forgewitness_base_url must be http:// (https client not built; \
             use a TLS-terminating local proxy) — loud failure, no silent downgrade"
                .into(),
        );
    }
    Ok(())
}

/// Intent snapshot hash: canonical JSON sha256 (same form as
/// manifest hashing). Secret-looking keys are refused outright —
/// intent is pinned into approval and stored, so it must never
/// carry secret material.
pub fn intent_hash(intent: &Value) -> Result<String, String> {
    if !intent.is_object() {
        return Err("intent snapshot must be a JSON object".into());
    }
    fn scan(v: &Value) -> Result<(), String> {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    let lk = k.to_lowercase();
                    if ["password", "passwd", "secret", "token", "community", "private_key"]
                        .iter()
                        .any(|bad| lk.contains(bad))
                    {
                        return Err(format!(
                            "intent key '{k}' looks like secret material; intent is pinned/stored, secrets by reference only"
                        ));
                    }
                    scan(val)?;
                }
                Ok(())
            }
            Value::Array(items) => items.iter().try_for_each(scan),
            _ => Ok(()),
        }
    }
    scan(intent)?;
    Ok(render::sha256_hex(&push::canonical_json(intent)))
}

/// Deterministic idempotency key for pre/post submission: retrying
/// the same pinned plan/stage/device replays the ForgeWitness run
/// instead of re-hitting the device.
pub fn idempotency_key(
    plan_id: i64,
    stage: &str,
    device_name: &str,
    pack_hash: &str,
    intent_hash: &str,
    execution_id: &str,
) -> String {
    // No plan_hash: it changes when approval binds into manifests,
    // and a retry across approval must still replay, not re-hit.
    // Post keys include the RunForge execution id so a manual
    // pre-execution post-check can never replay as the real one.
    format!(
        "forgectm-{}",
        &render::sha256_hex(&format!(
            "push_plan:{plan_id}|{stage}|{device_name}|{pack_hash}|{intent_hash}|{execution_id}"
        ))[..32]
    )
}

pub fn is_fresh(checked_at: i64, ttl_secs: i64, now: i64) -> bool {
    checked_at > 0 && ttl_secs > 0 && now - checked_at <= ttl_secs
}

/// Evidence reference built from a ForgeWitness run doc: ids, URLs
/// and evidence hashes ONLY. Samples/results/raw fields in the run
/// doc are deliberately dropped — ForgeCTM never caches raw
/// evidence; ForgeWitness remains the evidence owner.
pub fn evidence_ref(base_url: &str, run: &Value) -> Value {
    let base = base_url.trim_end_matches('/');
    let run_id = run["id"].as_str().unwrap_or("");
    let hashes: Vec<Value> = run["results"]
        .as_array()
        .map(|rs| {
            rs.iter()
                .map(|r| {
                    json!({"check": r["name"], "verdict": r["verdict"],
                           "evidence_hash": r["evidence_hash"]})
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "run_id": run_id,
        "overall": run["overall"],
        "stage": run["stage"],
        "device": run["device"],
        "run_url": format!("{base}/api/check-runs/{run_id}"),
        "evidence_url": format!("{base}/api/check-runs/{run_id}/evidence"),
        "compare_url": format!("{base}/api/check-runs/{run_id}/compare"),
        "evidence_hashes": hashes,
        "raw_evidence_cached": false,
        "note": "reference only; authenticate to ForgeWitness to view redacted evidence",
    })
}

/// Warning-ack decision (E1): only approver/admin, reason required,
/// SoD vs plan creator when push SoD is on. The adapter machine
/// actor never acks — ack is a ForgeCTM human decision, audited.
pub fn ack_decision(
    actor: &str,
    actor_role: &str,
    creator: &str,
    sod_required: bool,
    verdict: &str,
    reason: &str,
) -> Result<(), String> {
    if !["admin", "approver"].contains(&actor_role) {
        return Err("warning acknowledgement requires approver or admin role (E1/SoD)".into());
    }
    if sod_required && actor == creator {
        return Err(
            "separation of duties: warning ack must differ from plan creator".into(),
        );
    }
    if verdict != "PASS_WITH_WARNINGS" {
        return Err(format!(
            "ack only applies to PASS_WITH_WARNINGS, verdict is {verdict}"
        ));
    }
    if reason.trim().is_empty() {
        return Err("ack_reason required: PASS_WITH_WARNINGS ack is audited, never silent".into());
    }
    Ok(())
}

/// Detach decision (A8 escape): explicit, reason + built-in-gates-
/// only acknowledgement required, approver/admin only.
pub fn detach_decision(
    actor_role: &str,
    reason: &str,
    acknowledge_builtin_only: bool,
) -> Result<(), String> {
    if !["admin", "approver"].contains(&actor_role) {
        return Err("detach requires approver or admin role".into());
    }
    if reason.trim().is_empty() {
        return Err("detach reason required (explicit audited escape)".into());
    }
    if !acknowledge_builtin_only {
        return Err(
            "acknowledge_built_in_gates_only=true required: after detach only ForgeCTM built-in gates apply, labelled built-in-gates-only"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_matrix_e1() {
        assert!(gate_allows("PASS", false));
        assert!(!gate_allows("PASS_WITH_WARNINGS", false));
        assert!(gate_allows("PASS_WITH_WARNINGS", true));
        for v in ["FAIL", "UNKNOWN", "NOT_APPLICABLE", ""] {
            assert!(!gate_allows(v, true), "{v}");
        }
    }

    #[test]
    fn aggregate_worst_of() {
        assert_eq!(aggregate_verdict(&[]), "UNKNOWN");
        assert_eq!(aggregate_verdict(&["PASS".into(), "PASS".into()]), "PASS");
        assert_eq!(
            aggregate_verdict(&["PASS".into(), "PASS_WITH_WARNINGS".into()]),
            "PASS_WITH_WARNINGS"
        );
        assert_eq!(
            aggregate_verdict(&["PASS_WITH_WARNINGS".into(), "UNKNOWN".into()]),
            "UNKNOWN"
        );
        assert_eq!(
            aggregate_verdict(&["UNKNOWN".into(), "FAIL".into()]),
            "FAIL"
        );
    }

    #[test]
    fn token_ref_env_only() {
        assert!(validate_token_ref("env:FORGEWITNESS_TOKEN").is_ok());
        for bad in ["plaintext", "file:/tmp/t", "vault://x", "env:", "env:lower", "env:9X"] {
            assert!(validate_token_ref(bad).is_err(), "{bad}");
        }
        assert!(validate_base_url("http://127.0.0.1:8791").is_ok());
        assert!(validate_base_url("https://example").is_err());
        assert!(validate_base_url("").is_ok());
    }

    #[test]
    fn intent_hash_and_secret_refusal() {
        let a = json!({"peer": "10.0.0.1", "vlan": 15});
        let b = json!({"vlan": 15, "peer": "10.0.0.1"});
        assert_eq!(intent_hash(&a).unwrap(), intent_hash(&b).unwrap());
        assert!(intent_hash(&json!({"password": "x"})).is_err());
        assert!(intent_hash(&json!({"nested": {"api_token": "x"}})).is_err());
        assert!(intent_hash(&json!([1, 2])).is_err());
    }

    #[test]
    fn idempotency_deterministic() {
        let a = idempotency_key(7, "pre", "leaf-01", "packh", "ih", "");
        assert_eq!(a, idempotency_key(7, "pre", "leaf-01", "packh", "ih", ""));
        assert_ne!(a, idempotency_key(7, "post", "leaf-01", "packh", "ih", ""));
        assert_ne!(a, idempotency_key(7, "pre", "leaf-01", "packh", "ih", "exec-1"));
    }

    #[test]
    fn evidence_ref_drops_raw() {
        let run = json!({"id": "run-1", "overall": "PASS", "stage": "pre",
            "device": "leaf-01",
            "results": [{"name": "c", "verdict": "PASS", "evidence_hash": "abc",
                         "redacted_sample": "RAW-SAMPLE", "actual": "x"}]});
        let r = evidence_ref("http://127.0.0.1:8791/", &run);
        assert_eq!(r["evidence_url"], json!("http://127.0.0.1:8791/api/check-runs/run-1/evidence"));
        assert_eq!(r["raw_evidence_cached"], json!(false));
        assert!(!r.to_string().contains("RAW-SAMPLE"));
    }

    #[test]
    fn ack_and_detach_decisions() {
        assert!(ack_decision("boss", "approver", "op", true, "PASS_WITH_WARNINGS", "ok").is_ok());
        assert!(ack_decision("op", "operator", "x", true, "PASS_WITH_WARNINGS", "ok").is_err());
        assert!(ack_decision("boss", "approver", "boss", true, "PASS_WITH_WARNINGS", "ok").is_err());
        assert!(ack_decision("boss", "approver", "op", true, "PASS", "ok").is_err());
        assert!(ack_decision("boss", "approver", "op", true, "PASS_WITH_WARNINGS", "").is_err());
        assert!(detach_decision("approver", "witness down", true).is_ok());
        assert!(detach_decision("operator", "x", true).is_err());
        assert!(detach_decision("approver", "", true).is_err());
        assert!(detach_decision("approver", "x", false).is_err());
        assert!(is_fresh(100, 3600, 200));
        assert!(!is_fresh(100, 60, 200));
        assert!(!is_fresh(0, 3600, 200));
    }
}
