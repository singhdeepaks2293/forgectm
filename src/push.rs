//! M4 push-plan logic (plan v2 P0-4 immutable plan binding).
//! ForgeCTM never sends config to a device: it builds hash-pinned
//! plans + encrypted artifacts and hands them to RunForge, the only
//! executor. Its own SSH stays M2 read-only collection/post-check.
//! All vendor capability is simulated_fixture_tested until lab proof.

use crate::normalize::Family;
use crate::render;
use serde_json::{json, Value};

pub const MANIFEST_SCHEMA: &str = "forgectm-push-manifest/1";
pub const CAPABILITY_LABEL: &str = "simulated_fixture_tested";

/// Lifecycle states (distinct; approval != execution != verified).
pub const STATES: &[&str] = &[
    "draft",
    "simulation",
    "awaiting_approval",
    "approved",
    "submitted",
    "executing",
    "verifying",
    "completed",
    "failed",
    "verification_required",
    "invalidated",
    "expired",
    "rolled_back",
];

/// Legal plan transitions. Anything else is rejected loudly (409).
pub fn can_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("draft", "simulation")
            | ("draft", "invalidated")
            | ("draft", "expired")
            | ("simulation", "simulation")
            | ("simulation", "awaiting_approval")
            | ("simulation", "draft")
            | ("simulation", "invalidated")
            | ("simulation", "expired")
            | ("awaiting_approval", "approved")
            | ("awaiting_approval", "draft") // rejected
            | ("awaiting_approval", "invalidated")
            | ("awaiting_approval", "expired")
            | ("approved", "submitted")
            | ("approved", "awaiting_approval") // witness detach escape: explicit re-approval (audited, built-in-gates-only)
            | ("approved", "invalidated")
            | ("approved", "expired")
            | ("submitted", "executing")
            | ("submitted", "completed")
            | ("submitted", "verifying")
            | ("submitted", "failed")
            | ("submitted", "verification_required")
            | ("submitted", "invalidated")
            | ("executing", "executing")
            | ("executing", "verifying")
            | ("executing", "submitted") // next wave submitted
            | ("executing", "completed")
            | ("executing", "failed")
            | ("executing", "verification_required")
            | ("verifying", "verifying")
            | ("verifying", "submitted") // next wave
            | ("verifying", "executing")
            | ("verifying", "completed")
            | ("verifying", "failed")
            | ("verifying", "verification_required")
            | ("verification_required", "verifying")
            | ("verification_required", "completed")
            | ("verification_required", "failed")
            | ("verification_required", "rolled_back")
            | ("completed", "rolled_back")
            | ("failed", "rolled_back")
    )
}

/// Rollback method per family. Supported = method exists in vendor
/// docs; label stays simulated until lab/device proof. Unsupported
/// family: no method, stated before approval, approval blocked.
pub fn rollback_method(family: Option<Family>) -> (Option<&'static str>, bool) {
    match family {
        Some(Family::Eos) => (Some("eos_config_session_replace"), true),
        Some(Family::IosXe) => (Some("iosxe_archive_configure_replace"), true),
        Some(Family::Junos) => (Some("junos_commit_confirmed"), true),
        None => (None, false),
    }
}

pub fn execution_method(family: Option<Family>, kind: &str) -> Option<&'static str> {
    if kind == "rollback" {
        return rollback_method(family).0;
    }
    match family {
        Some(Family::Eos) => Some("eos_config_session_replace"),
        Some(Family::IosXe) => Some("iosxe_configure_replace_or_merge"),
        Some(Family::Junos) => Some("junos_commit_confirmed"),
        None => None,
    }
}

/// Canonical JSON: sorted keys, compact separators. Manifest hash is
/// sha256 of this form without the manifest_hash field itself.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        canonical_json(&map[*k])
                    )
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

pub fn manifest_hash(manifest: &Value) -> String {
    let mut m = manifest.clone();
    if let Value::Object(ref mut map) = m {
        map.remove("manifest_hash");
    }
    render::sha256_hex(&canonical_json(&m))
}

/// Plan hash pins every target manifest hash + plan-level inputs.
pub fn plan_hash(name: &str, source_type: &str, manifest_hashes: &[String]) -> String {
    let mut sorted = manifest_hashes.to_vec();
    sorted.sort();
    render::sha256_hex(&canonical_json(&json!({
        "name": name, "source_type": source_type, "manifest_hashes": sorted,
        "schema": MANIFEST_SCHEMA,
    })))
}

/// Abort decision: failures beyond count threshold (if >0) or beyond
/// percent of total targets (if >0) stop later waves.
pub fn abort_triggered(failures: usize, total: usize, max_count: i64, max_percent: i64) -> bool {
    if max_count > 0 && failures as i64 > max_count {
        return true;
    }
    if max_percent > 0 && total > 0 && (failures as i64 * 100) > max_percent * total as i64 {
        return true;
    }
    false
}

/// Wave assignment: explicit wave per target wins; else chunk by size.
pub fn assign_waves(count: usize, wave_size: i64) -> Vec<i64> {
    let size = if wave_size < 1 { 1 } else { wave_size } as usize;
    (0..count).map(|i| (i / size + 1) as i64).collect()
}

/// SoD + role decision for approval. Returns Err(reason) if refused.
pub fn approve_decision(
    actor: &str,
    actor_role: &str,
    creator: &str,
    sod_required: bool,
    simulated: bool,
    simulated_ack: bool,
) -> Result<(), String> {
    if !["admin", "approver"].contains(&actor_role) {
        return Err("approve requires approver or admin role".into());
    }
    if sod_required && actor == creator {
        return Err(
            "separation of duties: approver must differ from plan creator \
             (push_sod_required is on; admin can change it in settings)"
                .into(),
        );
    }
    if simulated && !simulated_ack {
        return Err(
            "capability is simulated_fixture_tested (not device-verified): \
             explicit acknowledge_simulated_capability=true required, \
             never silently executable"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_legal_and_illegal() {
        assert!(can_transition("draft", "simulation"));
        assert!(can_transition("approved", "submitted"));
        assert!(can_transition("verifying", "completed"));
        assert!(!can_transition("draft", "approved"));
        assert!(!can_transition("draft", "submitted"));
        assert!(!can_transition("completed", "executing"));
        assert!(!can_transition("approved", "completed"));
        assert!(!can_transition("expired", "approved"));
    }

    #[test]
    fn manifest_hash_canonical_stable() {
        let a = json!({"b": 1, "a": {"y": [1, 2], "x": "s"}});
        let b = json!({"a": {"x": "s", "y": [1, 2]}, "b": 1});
        assert_eq!(manifest_hash(&a), manifest_hash(&b));
        let mut c = a.clone();
        c["manifest_hash"] = json!("ignored");
        assert_eq!(manifest_hash(&a), manifest_hash(&c));
        let d = json!({"b": 2, "a": {"y": [1, 2], "x": "s"}});
        assert_ne!(manifest_hash(&a), manifest_hash(&d));
    }

    #[test]
    fn waves_and_abort() {
        assert_eq!(assign_waves(5, 2), vec![1, 1, 2, 2, 3]);
        assert_eq!(assign_waves(3, 0), vec![1, 2, 3]);
        assert!(!abort_triggered(1, 4, 1, 0));
        assert!(abort_triggered(2, 4, 1, 0));
        assert!(!abort_triggered(1, 4, 0, 25));
        assert!(abort_triggered(2, 4, 0, 25));
        assert!(!abort_triggered(0, 4, 0, 0));
    }

    #[test]
    fn sod_and_simulated_ack() {
        assert!(approve_decision("op", "operator", "other", true, true, true).is_err());
        assert!(approve_decision("boss", "approver", "boss", true, true, true).is_err());
        assert!(approve_decision("boss", "approver", "op", true, true, false).is_err());
        assert!(approve_decision("boss", "approver", "op", true, true, true).is_ok());
        assert!(approve_decision("boss", "admin", "boss", false, false, false).is_ok());
    }

    #[test]
    fn rollback_methods_gated() {
        assert_eq!(
            rollback_method(Some(Family::Junos)).0,
            Some("junos_commit_confirmed")
        );
        assert!(rollback_method(Some(Family::Eos)).1);
        assert_eq!(rollback_method(None), (None, false));
        assert_eq!(execution_method(None, "push"), None);
    }
}
