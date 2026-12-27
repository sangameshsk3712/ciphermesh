use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessLevel {
    Allow,
    Summary,
    Block,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallPolicy {
    pub rules: HashMap<String, HashMap<String, AccessLevel>>,
    pub disabled_clients: Vec<String>,
}

impl FirewallPolicy {
    pub fn default_least_privilege() -> Self {
        let mut rules = HashMap::new();

        let mut claude = HashMap::new();
        claude.insert("coding".into(), AccessLevel::Allow);
        claude.insert("research".into(), AccessLevel::Allow);
        claude.insert("calendar".into(), AccessLevel::Summary);
        claude.insert("messages".into(), AccessLevel::Block);
        claude.insert("finance".into(), AccessLevel::Block);
        claude.insert("medical".into(), AccessLevel::Block);
        rules.insert("claude_desktop".into(), claude);

        let mut cursor = HashMap::new();
        cursor.insert("coding".into(), AccessLevel::Allow);
        cursor.insert("research".into(), AccessLevel::Summary);
        cursor.insert("calendar".into(), AccessLevel::Block);
        cursor.insert("messages".into(), AccessLevel::Block);
        cursor.insert("finance".into(), AccessLevel::Block);
        cursor.insert("medical".into(), AccessLevel::Block);
        rules.insert("cursor_ide".into(), cursor);

        let mut ollama = HashMap::new();
        ollama.insert("coding".into(), AccessLevel::Allow);
        ollama.insert("research".into(), AccessLevel::Allow);
        ollama.insert("calendar".into(), AccessLevel::Allow);
        ollama.insert("messages".into(), AccessLevel::Summary);
        ollama.insert("finance".into(), AccessLevel::Summary);
        ollama.insert("medical".into(), AccessLevel::Summary);
        rules.insert("local_ollama".into(), ollama);

        Self {
            rules,
            disabled_clients: Vec::new(),
        }
    }

    pub fn is_client_enabled(&self, client_id: &str) -> bool {
        !self.disabled_clients.iter().any(|c| c == client_id)
    }

    /// Fails closed (Block) for unknown clients or categories.
    pub fn check(&self, client_id: &str, category: &str) -> AccessLevel {
        if !self.is_client_enabled(client_id) {
            return AccessLevel::Block;
        }
        self.rules
            .get(client_id)
            .and_then(|cats| cats.get(category))
            .copied()
            .unwrap_or(AccessLevel::Block)
    }

    pub fn set_rule(&mut self, client_id: &str, category: &str, level: AccessLevel) {
        self.rules
            .entry(client_id.to_string())
            .or_default()
            .insert(category.to_string(), level);
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessLevel, FirewallPolicy};

    #[test]
    fn least_privilege_policy_has_expected_allow_summary_and_block_matrix() {
        let policy = FirewallPolicy::default_least_privilege();

        assert_eq!(policy.check("claude_desktop", "coding"), AccessLevel::Allow);
        assert_eq!(
            policy.check("claude_desktop", "research"),
            AccessLevel::Allow
        );
        assert_eq!(
            policy.check("claude_desktop", "calendar"),
            AccessLevel::Summary
        );
        assert_eq!(
            policy.check("claude_desktop", "messages"),
            AccessLevel::Block
        );

        assert_eq!(policy.check("cursor_ide", "coding"), AccessLevel::Allow);
        assert_eq!(policy.check("cursor_ide", "research"), AccessLevel::Summary);
        assert_eq!(policy.check("cursor_ide", "calendar"), AccessLevel::Block);
        assert_eq!(policy.check("cursor_ide", "messages"), AccessLevel::Block);

        assert_eq!(policy.check("local_ollama", "coding"), AccessLevel::Allow);
        assert_eq!(policy.check("local_ollama", "research"), AccessLevel::Allow);
        assert_eq!(policy.check("local_ollama", "calendar"), AccessLevel::Allow);
        assert_eq!(
            policy.check("local_ollama", "messages"),
            AccessLevel::Summary
        );
    }

    #[test]
    fn unknown_or_disabled_clients_and_categories_fail_closed() {
        let mut policy = FirewallPolicy::default_least_privilege();

        assert_eq!(policy.check("unknown_client", "coding"), AccessLevel::Block);
        assert_eq!(
            policy.check("claude_desktop", "unknown_category"),
            AccessLevel::Block
        );

        policy.disabled_clients.push("local_ollama".into());
        assert_eq!(policy.check("local_ollama", "coding"), AccessLevel::Block);
    }
}
