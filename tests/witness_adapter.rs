//! ForgeWitness adapter contract tests (mock/fixture labelled):
//! E1 gate matrix, aggregate verdicts, env-ref-only token, intent
//! pin hashing + secret refusal, idempotent submission keys,
//! evidence-by-reference stripping, ack/detach decisions.
use forgectm::witness::*;
use serde_json::json;

#[test]
fn contract_gate_matrix() {
    assert_eq!(CONTRACT, "forgecheck/1");
    assert!(gate_allows("PASS", false));
    assert!(!gate_allows("PASS_WITH_WARNINGS", false));
    assert!(gate_allows("PASS_WITH_WARNINGS", true));
    for v in ["FAIL", "UNKNOWN"] {
        assert!(!gate_allows(v, true));
    }
    assert_eq!(aggregate_verdict(&["PASS".into(), "UNKNOWN".into()]), "UNKNOWN");
    assert_eq!(aggregate_verdict(&[]), "UNKNOWN");
}

#[test]
fn contract_token_env_ref_only() {
    assert!(validate_token_ref("env:FORGEWITNESS_TOKEN").is_ok());
    assert!(validate_token_ref("file:/tmp/t").is_err());
    assert!(validate_token_ref("raw-token-value").is_err());
}

#[test]
fn contract_intent_pin_and_idempotency() {
    let intent = json!({"peer": "10.0.0.1"});
    let h = intent_hash(&intent).unwrap();
    assert_eq!(h.len(), 64);
    assert!(intent_hash(&json!({"community": "x"})).is_err());
    let k1 = idempotency_key(3, "pre", "leaf-01", "packh", &h, "");
    assert_eq!(k1, idempotency_key(3, "pre", "leaf-01", "packh", &h, ""));
    assert_ne!(k1, idempotency_key(3, "post", "leaf-01", "packh", &h, "exec-1"));
}

#[test]
fn contract_evidence_reference_only() {
    let run = json!({"id": "run-9", "overall": "FAIL", "stage": "post",
        "device": "leaf-01",
        "results": [{"name": "c", "verdict": "FAIL", "evidence_hash": "abc",
                     "redacted_sample": "RAW"}]});
    let r = evidence_ref("http://127.0.0.1:8791", &run);
    assert_eq!(r["raw_evidence_cached"], json!(false));
    assert!(!r.to_string().contains("RAW"));
    assert!(r["evidence_url"].as_str().unwrap().ends_with("/evidence"));
}

#[test]
fn contract_ack_detach_freshness() {
    assert!(ack_decision("boss", "approver", "op", true, "PASS_WITH_WARNINGS", "ok").is_ok());
    assert!(ack_decision("op", "operator", "x", true, "PASS_WITH_WARNINGS", "ok").is_err());
    assert!(detach_decision("approver", "reason", true).is_ok());
    assert!(detach_decision("approver", "reason", false).is_err());
    assert!(is_fresh(1000, 3600, 2000));
    assert!(!is_fresh(1000, 60, 2000));
    assert_eq!(GATE_LABEL_BUILTIN, "built-in-gates-only");
}
