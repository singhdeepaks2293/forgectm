//! Capability matrix: migrated from intent-to-config (plan v2 section 7).
//! Single authoritative, versioned data in data/capability-matrix.json,
//! embedded in the binary. States/notes/evidence/safe_modes preserved
//! verbatim from the source; no label was promoted during migration.
//! Loud failure: unsupported feature/vendor never silently downgrades.

use serde_json::{json, Value};
use std::sync::OnceLock;

pub const MATRIX_JSON: &str = include_str!("../data/capability-matrix.json");

pub fn matrix() -> &'static Value {
    static M: OnceLock<Value> = OnceLock::new();
    M.get_or_init(|| serde_json::from_str(MATRIX_JSON).expect("embedded capability matrix parses"))
}

/// Map a device vendor/os to a matrix plugin key. None = unknown vendor.
pub fn plugin_for(vendor: &str, os_family: &str) -> Option<&'static str> {
    let v = vendor.to_lowercase();
    let os = os_family.to_lowercase();
    if v.contains("arista") || os == "eos" || os.starts_with("eos ") || os.starts_with("eos-") {
        Some("arista-eos")
    } else if v.contains("cisco") || os.starts_with("ios") {
        Some("cisco-iosxe")
    } else if v.contains("juniper") || os.starts_with("junos") {
        Some("juniper-junos")
    } else {
        None
    }
}

pub fn label_for_state(state: &str) -> &'static str {
    match state {
        "device_verified" => "verified",
        "generated" => "generated-not-device-verified",
        "partial" => "partial",
        "unsupported" => "unsupported",
        _ => "unknown",
    }
}

/// Check one feature. Returns a JSON verdict; `loud_failure` is true when
/// the caller must refuse (unsupported or unknown vendor/feature).
pub fn check(plugin: Option<&str>, feature: &str) -> Value {
    let Some(plugin) = plugin else {
        return json!({"feature": feature, "state": "unknown", "label": "unknown",
            "loud_failure": true,
            "message": "unknown vendor/os: capability UNKNOWN, never assumed supported"});
    };
    let Some(p) = matrix()["plugins"].get(plugin) else {
        return json!({"plugin": plugin, "feature": feature, "state": "unknown",
            "label": "unknown", "loud_failure": true,
            "message": "plugin not in capability matrix"});
    };
    for f in p["features"].as_array().cloned().unwrap_or_default() {
        if f["feature"].as_str() == Some(feature) {
            let state = f["state"].as_str().unwrap_or("unsupported");
            return json!({"plugin": plugin, "feature": feature, "state": state,
                "label": label_for_state(state),
                "loud_failure": state == "unsupported",
                "notes": f["notes"], "evidence_fixtures": f["evidence_fixtures"],
                "non_diffable_fields": f["non_diffable_fields"],
                "message": if state == "unsupported" {
                    "unsupported feature: refused loudly, never downgraded"
                } else { "declared in migrated capability matrix" }});
        }
    }
    json!({"plugin": plugin, "feature": feature, "state": "unsupported",
        "label": "unsupported", "loud_failure": true,
        "message": "feature absent from matrix = unsupported (intent-to-config contract)"})
}

pub fn check_features(vendor: &str, os_family: &str, features: &[String]) -> Value {
    let plugin = plugin_for(vendor, os_family);
    let checks: Vec<Value> = features.iter().map(|f| check(plugin, f)).collect();
    let any_loud = checks
        .iter()
        .any(|c| c["loud_failure"].as_bool().unwrap_or(false));
    let any_partial = checks
        .iter()
        .any(|c| c["state"].as_str() == Some("partial"));
    json!({"plugin": plugin, "vendor": vendor, "os_family": os_family,
        "capability_validated": !any_loud && plugin.is_some(),
        "has_partial": any_partial, "checks": checks,
        "matrix_version": matrix()["matrix_version"]})
}
