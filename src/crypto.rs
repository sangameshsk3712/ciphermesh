use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Holds a 256-bit AES-GCM master key in memory and wipes bytes on drop.
pub struct MasterKey {
    bytes: [u8; 32],
    pub fingerprint: String,
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl MasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let fingerprint = sha256_hex(&bytes)[..16].to_ascii_uppercase();
        Self { bytes, fingerprint }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let fingerprint = sha256_hex(&bytes)[..16].to_ascii_uppercase();
        Self { bytes, fingerprint }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<EncryptedEnvelope, String> {
        let cipher = Aes256Gcm::new_from_slice(&self.bytes)
            .map_err(|e| format!("cipher init failed: {e}"))?;
        let mut iv = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut iv);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&iv), plaintext.as_bytes())
            .map_err(|e| format!("encryption failed: {e}"))?;

        Ok(EncryptedEnvelope {
            algorithm: "AES-256-GCM".to_string(),
            iv: B64.encode(iv),
            ciphertext: B64.encode(ciphertext),
            key_fingerprint: self.fingerprint.clone(),
        })
    }

    pub fn decrypt(&self, env: &EncryptedEnvelope) -> Result<String, String> {
        let cipher = Aes256Gcm::new_from_slice(&self.bytes)
            .map_err(|e| format!("cipher init failed: {e}"))?;
        let iv = B64
            .decode(&env.iv)
            .map_err(|e| format!("invalid iv base64: {e}"))?;
        if iv.len() != 12 {
            return Err("invalid AES-GCM nonce length".to_string());
        }
        let ciphertext = B64
            .decode(&env.ciphertext)
            .map_err(|e| format!("invalid ciphertext base64: {e}"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&iv), ciphertext.as_ref())
            .map_err(|_| "decryption authentication failed".to_string())?;
        String::from_utf8(plaintext).map_err(|e| format!("invalid utf8 plaintext: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub algorithm: String,
    pub iv: String,
    pub ciphertext: String,
    pub key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub id: String,
    pub timestamp_ms: i64,
    pub actor: String,
    pub action: String,
    pub category: Option<String>,
    pub decision: String,
    pub details: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditVerification {
    pub valid: bool,
    pub checked_count: usize,
    pub broken_at_seq: Option<u64>,
    pub reason: Option<String>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn compute_audit_hash(entry: &AuditEntry) -> String {
    let canonical = serde_json::json!({
        "seq": entry.seq,
        "id": entry.id,
        "timestamp_ms": entry.timestamp_ms,
        "actor": entry.actor,
        "action": entry.action,
        "category": entry.category,
        "decision": entry.decision,
        "details": entry.details,
        "prev_hash": entry.prev_hash,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

pub fn make_audit_entry(
    prev: Option<&AuditEntry>,
    actor: &str,
    action: &str,
    category: Option<String>,
    decision: &str,
    details: &str,
) -> AuditEntry {
    let seq = prev.map_or(1, |p| p.seq + 1);
    let prev_hash = prev.map_or_else(|| GENESIS_HASH.to_string(), |p| p.hash.clone());
    let mut entry = AuditEntry {
        seq,
        id: format!("aud_{}_{}", seq, &uuid::Uuid::new_v4().to_string()[..8]),
        timestamp_ms: chrono::Utc::now().timestamp_millis(),
        actor: actor.to_string(),
        action: action.to_string(),
        category,
        decision: decision.to_string(),
        details: details.to_string(),
        prev_hash,
        hash: String::new(),
    };
    entry.hash = compute_audit_hash(&entry);
    entry
}

pub fn verify_audit_chain(entries: &[AuditEntry]) -> AuditVerification {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.prev_hash != expected_prev {
            return AuditVerification {
                valid: false,
                checked_count: idx + 1,
                broken_at_seq: Some(entry.seq),
                reason: Some(format!("prev_hash mismatch at sequence #{}", entry.seq)),
            };
        }
        let recomputed = compute_audit_hash(entry);
        if recomputed != entry.hash {
            return AuditVerification {
                valid: false,
                checked_count: idx + 1,
                broken_at_seq: Some(entry.seq),
                reason: Some(format!(
                    "SHA-256 payload mismatch at sequence #{}",
                    entry.seq
                )),
            };
        }
        expected_prev = entry.hash.clone();
    }
    AuditVerification {
        valid: true,
        checked_count: entries.len(),
        broken_at_seq: None,
        reason: None,
    }
}
