//! M5 Day-0 ZTP pure logic: claim state machine, token hashing with
//! constant-time compare, serial/MAC validation, sliding-window rate
//! limiting. Transport/DB live in main.rs.
//!
//! Trust model (plan v2 P0-8): serial/MAC is enrollment-by-claim, not
//! cryptographic identity. The provisioning network (or HTTPS) is the
//! trust boundary. Tokens are single-use, short-TTL, serial-bound and
//! stored hashed only.

use crate::render::sha256_hex;

/// Enrollment states (agreed set).
pub const STATES: &[&str] = &[
    "expected",
    "claimed_pending_confirm",
    "confirmed",
    "token_issued",
    "config_delivered",
    "enrolled",
    "rejected",
    "expired",
    "revoked",
];

/// Legal transitions. Anything else is rejected loudly (409), never
/// silently coerced.
pub fn can_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("expected", "claimed_pending_confirm")
            | ("expected", "expired")
            | ("expected", "revoked")
            // owner confirm / reject of a pending claim
            | ("claimed_pending_confirm", "confirmed")
            | ("claimed_pending_confirm", "rejected")
            | ("claimed_pending_confirm", "expired")
            | ("claimed_pending_confirm", "revoked")
            // token issue after confirm; re-confirm renders again
            | ("confirmed", "token_issued")
            | ("confirmed", "confirmed")
            | ("confirmed", "expired")
            | ("confirmed", "revoked")
            // device polls claim status -> token issued; re-issue rotates
            | ("token_issued", "token_issued")
            | ("token_issued", "config_delivered")
            | ("token_issued", "expired")
            | ("token_issued", "revoked")
            // callback enrolled; re-delivery needs re-confirm + new token
            | ("config_delivered", "enrolled")
            | ("config_delivered", "confirmed")
            | ("config_delivered", "revoked")
            // enrolled device re-provisioning needs re-confirm too
            | ("enrolled", "confirmed")
            | ("enrolled", "revoked")
            // terminal-ish states can be revived only by a fresh claim
            | ("rejected", "claimed_pending_confirm")
            | ("expired", "claimed_pending_confirm")
            | ("revoked", "claimed_pending_confirm")
    )
}

/// Normalize a serial: trim + uppercase. Serials are case-insensitive
/// in the field; binding must not depend on the case the device sends.
pub fn normalize_serial(s: &str) -> String {
    s.trim().to_ascii_uppercase()
}

pub fn valid_serial(s: &str) -> bool {
    let n = normalize_serial(s);
    (4..=64).contains(&n.len())
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Normalize MAC to aa:bb:cc:dd:ee:ff lowercase; accepts :, -, . or
/// bare hex separators. Empty input -> None (MAC is optional).
pub fn normalize_mac(s: &str) -> Option<String> {
    let hex: String = s
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.is_empty() && s.trim().is_empty() {
        return None;
    }
    if hex.len() != 12 {
        return None;
    }
    // reject inputs that contained other junk characters
    if !s
        .trim()
        .chars()
        .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.'))
    {
        return None;
    }
    Some(
        (0..6)
            .map(|i| &hex[i * 2..i * 2 + 2])
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn valid_mac(s: &str) -> bool {
    s.trim().is_empty() || normalize_mac(s).is_some()
}

/// Token format: fctm_ztp_<64 hex>. Only the SHA-256 hash is stored.
pub fn new_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    format!("fctm_ztp_{}", hex::encode(b))
}

pub fn new_claim_receipt() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    format!("fctm_claim_{}", hex::encode(b))
}

pub fn token_hash(token: &str) -> String {
    sha256_hex(token)
}

/// Constant-time equality over the hex hash strings. Length is fixed
/// (64) for real hashes; unequal lengths still walk the longer input.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff: u8 = (a.len() != b.len()) as u8;
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify a presented token against the stored hash, serial-bound:
/// the hash input includes the serial, so a token issued for one
/// serial cannot verify for another even if hashes were swapped.
pub fn bound_token_hash(serial: &str, token: &str) -> String {
    sha256_hex(&format!("ztp:{}:{}", normalize_serial(serial), token))
}

pub fn verify_bound_token(serial: &str, token: &str, stored_hash: &str) -> bool {
    if stored_hash.is_empty() || token.is_empty() {
        return false;
    }
    ct_eq(&bound_token_hash(serial, token), stored_hash)
}

/// Sliding-window rate limiter decision (pure): given prior attempt
/// timestamps (epoch secs) in the window, decide and prune.
pub fn rate_limit_check(prior: &[i64], now: i64, window_secs: i64, limit: i64) -> (bool, Vec<i64>) {
    if limit <= 0 {
        return (true, prior.to_vec());
    }
    let kept: Vec<i64> = prior
        .iter()
        .copied()
        .filter(|t| now - *t < window_secs)
        .collect();
    (kept.len() < limit as usize, kept)
}

/// Bootstrap credential reference validation: references only, never a
/// plaintext credential. Short-lived bootstrap creds are referenced
/// (env:/file:/vault:// with version), resolved by the device-side
/// process or rotated immediately after enrollment.
pub fn valid_bootstrap_cred_ref(r: &str) -> bool {
    let r = r.trim();
    if r.is_empty() {
        return true; // optional
    }
    if let Some(rest) = r.strip_prefix("env:") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    }
    if let Some(rest) = r.strip_prefix("file:") {
        return rest.starts_with('/');
    }
    if r.starts_with("vault://") {
        return crate::render::valid_ref(r);
    }
    false
}
