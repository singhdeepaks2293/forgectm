//! M5 ZTP unit tests: state machine, token binding/hash, serial/MAC
//! validation, rate limiter, bootstrap cred refs. Fixture-tested only;
//! no real device/DHCP (lab capture owed).

use forgectm::ztp::*;

#[test]
fn state_machine_legal_and_illegal() {
    for (a, b) in [
        ("expected", "claimed_pending_confirm"),
        ("claimed_pending_confirm", "confirmed"),
        ("claimed_pending_confirm", "rejected"),
        ("confirmed", "token_issued"),
        ("token_issued", "config_delivered"),
        ("config_delivered", "enrolled"),
        ("config_delivered", "confirmed"), // re-delivery re-confirm
        ("enrolled", "confirmed"),
        ("rejected", "claimed_pending_confirm"),
        ("expired", "claimed_pending_confirm"),
        ("revoked", "claimed_pending_confirm"),
        ("token_issued", "expired"),
    ] {
        assert!(can_transition(a, b), "{a}->{b} should be legal");
    }
    for (a, b) in [
        ("expected", "confirmed"), // no skipping owner confirm
        ("expected", "token_issued"),
        ("expected", "enrolled"),
        ("claimed_pending_confirm", "token_issued"),
        ("claimed_pending_confirm", "config_delivered"),
        ("confirmed", "config_delivered"), // token first
        ("confirmed", "enrolled"),
        ("token_issued", "enrolled"), // callback only after delivery
        ("enrolled", "token_issued"), // re-confirm first
        ("rejected", "confirmed"),
        ("revoked", "token_issued"),
    ] {
        assert!(!can_transition(a, b), "{a}->{b} should be illegal");
    }
}

#[test]
fn token_serial_binding_and_hash_only() {
    let tok = new_token();
    assert!(tok.starts_with("fctm_ztp_"));
    let stored = bound_token_hash("EOS-1234", &tok);
    assert_ne!(stored, tok);
    assert_eq!(stored.len(), 64);
    assert!(verify_bound_token("EOS-1234", &tok, &stored));
    // serial case-insensitive binding
    assert!(verify_bound_token("eos-1234", &tok, &stored));
    // wrong serial: token does not verify (serial-bound)
    assert!(!verify_bound_token("EOS-9999", &tok, &stored));
    // wrong token / empty
    assert!(!verify_bound_token("EOS-1234", &new_token(), &stored));
    assert!(!verify_bound_token("EOS-1234", "", &stored));
    assert!(!verify_bound_token("EOS-1234", &tok, ""));
    // distinct tokens each issue
    assert_ne!(new_token(), new_token());
}

#[test]
fn ct_eq_behaviour() {
    assert!(ct_eq("abc", "abc"));
    assert!(!ct_eq("abc", "abd"));
    assert!(!ct_eq("abc", "abcd"));
    assert!(!ct_eq("", "a"));
    assert!(ct_eq("", ""));
}

#[test]
fn serial_and_mac_validation() {
    assert!(valid_serial("EOS-8841-2210"));
    assert!(valid_serial(" abc123 "));
    assert!(!valid_serial("ab"));
    assert!(!valid_serial("bad serial!"));
    assert!(!valid_serial(""));
    assert_eq!(normalize_serial(" eos-1 "), "EOS-1");
    assert_eq!(
        normalize_mac("AA:BB:CC:DD:EE:FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac("aa-bb-cc-dd-ee-ff").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac("aabb.ccdd.eeff").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(normalize_mac(""), None);
    assert_eq!(normalize_mac("aa:bb:cc"), None);
    assert_eq!(normalize_mac("zz:bb:cc:dd:ee:ff"), None);
    assert!(valid_mac(""));
    assert!(!valid_mac("not-a-mac"));
}

#[test]
fn rate_limiter_window() {
    let now = 10_000;
    // 3 prior in window, limit 3 -> refused
    let (ok, kept) = rate_limit_check(&[now - 10, now - 5, now - 1], now, 60, 3);
    assert!(!ok);
    assert_eq!(kept.len(), 3);
    // old attempts pruned
    let (ok, kept) = rate_limit_check(&[now - 120, now - 61, now - 1], now, 60, 3);
    assert!(ok);
    assert_eq!(kept, vec![now - 1]);
    // limit 0 = disabled limiter
    assert!(rate_limit_check(&[now; 100], now, 60, 0).0);
}

#[test]
fn bootstrap_cred_refs_only() {
    assert!(valid_bootstrap_cred_ref(""));
    assert!(valid_bootstrap_cred_ref("env:BOOTSTRAP_PW"));
    assert!(valid_bootstrap_cred_ref("file:/run/secrets/bootstrap"));
    assert!(valid_bootstrap_cred_ref("vault://ztp/bootstrap"));
    assert!(!valid_bootstrap_cred_ref("hunter2"));
    assert!(!valid_bootstrap_cred_ref("env:"));
    assert!(!valid_bootstrap_cred_ref("file:relative/path"));
    assert!(!valid_bootstrap_cred_ref("https://example.com/secret"));
}
