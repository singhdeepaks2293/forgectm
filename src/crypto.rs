//! Backup encryption at rest (plan v2 P0 #5): per-object AES-256-GCM.
//! Key sources, in order:
//!   FORGECTM_BACKUP_KEY        64 hex chars (32 bytes), e.g. from a vault
//!   FORGECTM_BACKUP_PASSPHRASE passphrase; Argon2id-derived with a random
//!                              salt stored in the settings table (salt is
//!                              not secret; the passphrase never touches disk)
//! No key configured = collection/backup endpoints fail loudly (503).
//! A stored key-check value detects a wrong key before any backup is read
//! or written. Losing the key/passphrase = backups unrecoverable, by design.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use rand::RngCore;

pub const KEY_CHECK_PLAINTEXT: &[u8] = b"forgectm-backup-key-check-v1";

#[derive(Clone)]
pub struct BackupKey(pub [u8; 32]);

impl BackupKey {
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let bytes = hex::decode(s.trim())
            .map_err(|_| "FORGECTM_BACKUP_KEY must be 64 hex characters (32 bytes)".to_string())?;
        if bytes.len() != 32 {
            return Err(format!(
                "FORGECTM_BACKUP_KEY must decode to 32 bytes, got {}",
                bytes.len()
            ));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&bytes);
        Ok(BackupKey(k))
    }

    pub fn derive_passphrase(passphrase: &str, salt: &[u8]) -> Result<Self, String> {
        if passphrase.len() < 12 {
            return Err("FORGECTM_BACKUP_PASSPHRASE must be at least 12 characters".into());
        }
        let mut k = [0u8; 32];
        argon2::Argon2::default()
            .hash_password_into(passphrase.as_bytes(), salt, &mut k)
            .map_err(|e| format!("argon2 key derivation failed: {e}"))?;
        Ok(BackupKey(k))
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.0))
    }

    /// Returns (nonce, ciphertext). AAD binds ciphertext to its content hash.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("aes-gcm encrypt");
        (nonce.to_vec(), ct)
    }

    pub fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        if nonce.len() != 12 {
            return Err("stored nonce has wrong length (corrupt backup)".into());
        }
        self.cipher()
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                "decryption failed: wrong backup key or corrupt ciphertext (loud failure, \
                 no plaintext returned)"
                    .to_string()
            })
    }

    pub fn make_key_check(&self) -> (Vec<u8>, Vec<u8>) {
        self.encrypt(KEY_CHECK_PLAINTEXT, b"key-check")
    }

    pub fn verify_key_check(&self, nonce: &[u8], ct: &[u8]) -> bool {
        self.decrypt(nonce, ct, b"key-check")
            .map(|p| p == KEY_CHECK_PLAINTEXT)
            .unwrap_or(false)
    }
}

pub fn random_salt() -> Vec<u8> {
    let mut s = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut s);
    s.to_vec()
}
