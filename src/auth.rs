use crate::crypto::sha256_hex;
use rand::RngCore;
use std::collections::HashMap;

/// Constant-time byte slice equality to prevent timing side-channels on token checks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Default)]
pub struct TokenRegistry {
    /// Maps client_id -> lowercase hex SHA-256 digest of its scoped Bearer token.
    digests: HashMap<String, String>,
}

impl TokenRegistry {
    pub fn new() -> Self {
        Self {
            digests: HashMap::new(),
        }
    }

    pub fn issue_token(&mut self, client_id: &str) -> String {
        let mut raw = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = format!("cm_{}_{}", client_id, hex::encode(raw));
        self.register_token(client_id, &token);
        token
    }

    pub fn register_token(&mut self, client_id: &str, token: &str) {
        self.digests
            .insert(client_id.to_string(), sha256_hex(token.as_bytes()));
    }

    pub fn revoke_client(&mut self, client_id: &str) {
        self.digests.remove(client_id);
    }

    /// Fails closed if client has no registered token or header digest does not match.
    pub fn verify_bearer(&self, client_id: &str, auth_header: Option<&str>) -> bool {
        let Some(expected_hex) = self.digests.get(client_id) else {
            return false;
        };
        let Some(header) = auth_header else {
            return false;
        };
        let Some(token) = header.strip_prefix("Bearer ").map(str::trim) else {
            return false;
        };
        if token.is_empty() {
            return false;
        }
        let provided_hex = sha256_hex(token.as_bytes());
        constant_time_eq(expected_hex.as_bytes(), provided_hex.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::TokenRegistry;

    #[test]
    fn bearer_auth_fails_closed_for_missing_mismatched_and_malformed_headers() {
        let mut registry = TokenRegistry::new();
        registry.register_token("claude_desktop", "synthetic-claude-token");
        registry.register_token("cursor_ide", "synthetic-cursor-token");
        registry.register_token("local_ollama", "synthetic-ollama-token");

        assert!(registry.verify_bearer("claude_desktop", Some("Bearer synthetic-claude-token")));
        assert!(!registry.verify_bearer("claude_desktop", None));
        assert!(!registry.verify_bearer("claude_desktop", Some("Bearer synthetic-cursor-token")));
        assert!(!registry.verify_bearer("claude_desktop", Some("synthetic-claude-token")));
        assert!(!registry.verify_bearer("claude_desktop", Some("Bearer ")));
        assert!(!registry.verify_bearer("unknown_client", Some("Bearer synthetic-claude-token")));

        registry.revoke_client("cursor_ide");
        assert!(!registry.verify_bearer("cursor_ide", Some("Bearer synthetic-cursor-token")));
    }
}
