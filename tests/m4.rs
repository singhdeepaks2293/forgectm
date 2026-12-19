//! M4 unit/integration tests: plan binding, lifecycle, waves/abort,
//! SoD, artifact crypto-shred. Live flow is scripts/e2e_m4.py with
//! fake-device + fake-RunForge fixtures (simulated, not real).

use forgectm::crypto::BackupKey;
use forgectm::normalize::Family;
use forgectm::push;
use serde_json::json;

#[test]
fn manifest_binding_detects_any_change() {
    let m = json!({
        "schema_version": push::MANIFEST_SCHEMA, "plan_id": 7,
        "target": {"device_name": "leaf-01", "sot_revision": 123},
        "artifact": {"hash": "abc", "expires_at": 999},
        "preconditions": {"pre_push_backup_hash": "def"},
        "approval_id": "appr-1", "approved_by": "boss",
    });
    let h = push::manifest_hash(&m);
    for mutated in [
        json!({"schema_version": push::MANIFEST_SCHEMA, "plan_id": 7,
               "target": {"device_name": "leaf-02", "sot_revision": 123},
               "artifact": {"hash": "abc", "expires_at": 999},
               "preconditions": {"pre_push_backup_hash": "def"},
               "approval_id": "appr-1", "approved_by": "boss"}),
        json!({"schema_version": push::MANIFEST_SCHEMA, "plan_id": 7,
               "target": {"device_name": "leaf-01", "sot_revision": 124},
               "artifact": {"hash": "abc", "expires_at": 999},
               "preconditions": {"pre_push_backup_hash": "def"},
               "approval_id": "appr-1", "approved_by": "boss"}),
        json!({"schema_version": push::MANIFEST_SCHEMA, "plan_id": 7,
               "target": {"device_name": "leaf-01", "sot_revision": 123},
               "artifact": {"hash": "xyz", "expires_at": 999},
               "preconditions": {"pre_push_backup_hash": "def"},
               "approval_id": "appr-1", "approved_by": "boss"}),
    ] {
        assert_ne!(push::manifest_hash(&mutated), h);
    }
}

#[test]
fn artifact_expiry_shred_semantics() {
    let key = BackupKey::from_hex(&"33".repeat(32)).unwrap();
    let c = key.encrypt_artifact(b"hostname leaf-01\n", b"deadbeef");
    assert!(key
        .decrypt_artifact(
            &c.nonce,
            &c.ciphertext,
            &c.wrapped_dek_nonce,
            &c.wrapped_dek,
            b"deadbeef"
        )
        .is_ok());
    // shredded = wrapped DEK + ciphertext destroyed (sweep does this)
    assert!(key
        .decrypt_artifact(&[], &[], &[], &[], b"deadbeef")
        .is_err());
}

#[test]
fn lifecycle_and_roles() {
    assert!(push::can_transition("awaiting_approval", "approved"));
    assert!(!push::can_transition("awaiting_approval", "submitted"));
    assert!(!push::can_transition("approved", "executing"));
    assert!(push::approve_decision("v", "viewer", "op", true, true, true).is_err());
    assert!(push::approve_decision("a", "approver", "op", true, true, true).is_ok());
}

#[test]
fn rollback_capability_labels() {
    for fam in [Family::Eos, Family::IosXe, Family::Junos] {
        let (method, supported) = push::rollback_method(Some(fam));
        assert!(supported && method.is_some());
        assert_eq!(push::CAPABILITY_LABEL, "simulated_fixture_tested");
    }
    assert_eq!(push::rollback_method(None), (None, false));
}
