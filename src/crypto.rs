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

/// Per-object data key for push artifacts (M4): random DEK encrypts the
/// artifact, DEK is wrapped by the backup key. Crypto-shred = destroy
/// wrapped DEK + ciphertext; plaintext is then unrecoverable even with
/// the backup key.
pub struct ArtifactCipher {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub wrapped_dek_nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
}

impl BackupKey {
    pub fn encrypt_artifact(&self, plaintext: &[u8], aad: &[u8]) -> ArtifactCipher {
        let mut dek = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut dek);
        let dek_key = BackupKey(dek);
        let (nonce, ciphertext) = dek_key.encrypt(plaintext, aad);
        let (wrapped_dek_nonce, wrapped_dek) = self.encrypt(&dek, b"push-artifact-dek");
        ArtifactCipher {
            nonce,
            ciphertext,
            wrapped_dek_nonce,
            wrapped_dek,
        }
    }

    pub fn decrypt_artifact(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
        wrapped_dek_nonce: &[u8],
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        if wrapped_dek.is_empty() || ciphertext.is_empty() {
            return Err("artifact crypto-shredded or expired; key material destroyed".into());
        }
        let dek = self.decrypt(wrapped_dek_nonce, wrapped_dek, b"push-artifact-dek")?;
        if dek.len() != 32 {
            return Err("wrapped DEK corrupt".into());
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&dek);
        BackupKey(k).decrypt(nonce, ciphertext, aad)
    }
}

#[cfg(test)]
mod artifact_tests {
    use super::*;

    #[test]
    fn artifact_round_trip_and_shred() {
        let key = BackupKey::from_hex(&"11".repeat(32)).unwrap();
        let c = key.encrypt_artifact(b"ntp server 10.0.0.10\n", b"hash123");
        let pt = key
            .decrypt_artifact(
                &c.nonce,
                &c.ciphertext,
                &c.wrapped_dek_nonce,
                &c.wrapped_dek,
                b"hash123",
            )
            .unwrap();
        assert_eq!(pt, b"ntp server 10.0.0.10\n");
        // wrong AAD fails
        assert!(key
            .decrypt_artifact(
                &c.nonce,
                &c.ciphertext,
                &c.wrapped_dek_nonce,
                &c.wrapped_dek,
                b"other"
            )
            .is_err());
        // crypto-shredded: wrapped DEK destroyed
        assert!(key
            .decrypt_artifact(
                &c.nonce,
                &c.ciphertext,
                &c.wrapped_dek_nonce,
                &[],
                b"hash123"
            )
            .is_err());
        // wrong master key cannot unwrap
        let other = BackupKey::from_hex(&"22".repeat(32)).unwrap();
        assert!(other
            .decrypt_artifact(
                &c.nonce,
                &c.ciphertext,
                &c.wrapped_dek_nonce,
                &c.wrapped_dek,
                b"hash123"
            )
            .is_err());
    }
}
