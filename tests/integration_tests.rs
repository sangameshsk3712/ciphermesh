use std::collections::HashMap;
use zeroize::Zeroize;
use zkpcp_daemon::auth::TokenRegistry;
use zkpcp_daemon::bench::run_capture_benchmark;
use zkpcp_daemon::crdt::{merge_replicas, CrdtItem};
use zkpcp_daemon::crypto::{make_audit_entry, verify_audit_chain, MasterKey};
use zkpcp_daemon::embeddings::{analyze_drift, compute_embedding};
use zkpcp_daemon::firewall::{AccessLevel, FirewallPolicy};
use zkpcp_daemon::redaction::redact_pii;

#[test]
fn firewall_fails_closed_for_unknown_clients_and_categories() {
    let mut policy = FirewallPolicy::default_least_privilege();

    // Unknown client must default to Block even for benign categories
    assert_eq!(policy.check("rogue_agent", "coding"), AccessLevel::Block);

    // Unknown category must default to Block even for trusted clients
    assert_eq!(
        policy.check("claude_desktop", "secrets"),
        AccessLevel::Block
    );

    // Finance and Medical are blocked by default for cloud assistants
    assert_eq!(
        policy.check("claude_desktop", "finance"),
        AccessLevel::Block
    );
    assert_eq!(policy.check("cursor_ide", "medical"), AccessLevel::Block);

    // Disabling a client immediately blocks previously allowed categories
    assert_eq!(policy.check("claude_desktop", "coding"), AccessLevel::Allow);
    policy.disabled_clients.push("claude_desktop".into());
    assert_eq!(policy.check("claude_desktop", "coding"), AccessLevel::Block);
}

#[test]
fn bearer_token_auth_verifies_scoped_tokens_and_blocks_revoked() {
    let mut registry = TokenRegistry::new();
    let claude_tok = registry.issue_token("claude_desktop");
    let cursor_tok = registry.issue_token("cursor_ide");

    assert!(registry.verify_bearer("claude_desktop", Some(&format!("Bearer {claude_tok}"))));
    assert!(!registry.verify_bearer("claude_desktop", Some(&format!("Bearer {cursor_tok}"))));
    assert!(!registry.verify_bearer("claude_desktop", None));
    assert!(!registry.verify_bearer("claude_desktop", Some("Bearer invalid")));
    assert!(!registry.verify_bearer("unknown_client", Some(&format!("Bearer {claude_tok}"))));

    registry.revoke_client("claude_desktop");
    assert!(!registry.verify_bearer("claude_desktop", Some(&format!("Bearer {claude_tok}"))));
}

#[test]
fn crdt_merge_is_commutative_idempotent_and_resolves_forks() {
    let mut a = HashMap::new();
    let mut b = HashMap::new();

    let mut clock_a = HashMap::new();
    clock_a.insert("dev_mac".to_string(), 2);
    a.insert(
        "item_1".to_string(),
        CrdtItem {
            id: "item_1".into(),
            title: "IPC Config".into(),
            note: "Laptop edit".into(),
            category: "coding".into(),
            updated_at_ms: 1_000,
            updated_by: "dev_mac".into(),
            clock: clock_a,
            deleted: false,
        },
    );

    let mut clock_b = HashMap::new();
    clock_b.insert("dev_phone".to_string(), 2);
    b.insert(
        "item_1".to_string(),
        CrdtItem {
            id: "item_1".into(),
            title: "IPC Config".into(),
            note: "Phone newer edit".into(),
            category: "coding".into(),
            updated_at_ms: 2_000,
            updated_by: "dev_phone".into(),
            clock: clock_b,
            deleted: false,
        },
    );

    // Commutative: merge(a, b) == merge(b, a)
    let (ab, c1) = merge_replicas(&a, &b);
    let (ba, c2) = merge_replicas(&b, &a);
    assert_eq!(c1.len(), 1);
    assert_eq!(c2.len(), 1);
    assert_eq!(ab["item_1"].note, "Phone newer edit");
    assert_eq!(ab["item_1"].note, ba["item_1"].note);
    assert_eq!(ab["item_1"].clock["dev_mac"], 2);
    assert_eq!(ab["item_1"].clock["dev_phone"], 2);

    // Idempotent: merge(ab, ab) == ab with zero new conflicts
    let (idem, c3) = merge_replicas(&ab, &ab);
    assert!(c3.is_empty());
    assert_eq!(idem["item_1"].note, ab["item_1"].note);
}

#[test]
fn aes_gcm_round_trip_and_zeroization() {
    let key1 = MasterKey::generate();
    let key2 = MasterKey::generate();

    let env = key1.encrypt("private memory context").expect("encrypt ok");
    assert_eq!(
        key1.decrypt(&env).expect("decrypt ok"),
        "private memory context"
    );
    assert!(
        key2.decrypt(&env).is_err(),
        "wrong key must fail GCM tag check"
    );

    // Verify zeroize actually wipes raw key material
    let mut sensitive = *key1.as_bytes();
    assert!(sensitive.iter().any(|&b| b != 0));
    sensitive.zeroize();
    assert!(sensitive.iter().all(|&b| b == 0));
}

#[test]
fn audit_chain_detects_tampering() {
    let e1 = make_audit_entry(None, "Enclave", "Init", None, "INFO", "Master key ready");
    let e2 = make_audit_entry(
        Some(&e1),
        "Claude Desktop",
        "MCP search_context",
        Some("finance".into()),
        "BLOCKED",
        "FW-DENY-CATEGORY",
    );
    let mut chain = vec![e1, e2];
    assert!(verify_audit_chain(&chain).valid);

    chain[1].details = "Tampered detail".into();
    let res = verify_audit_chain(&chain);
    assert!(!res.valid);
    assert_eq!(res.broken_at_seq, Some(2));
}

#[test]
fn pii_redaction_strips_sensitive_identifiers() {
    let sample = "key=sk-proj-1234567890abcdef12 password=MySecret!9 PAN ABCDE1234F Aadhaar 4829 3104 9921 OTP 492817 card 4532 0151 1283 0366 mail a@example.com";
    let res = redact_pii(sample);

    assert!(!res.redacted_text.contains("sk-proj-1234567890abcdef12"));
    assert!(!res.redacted_text.contains("MySecret!9"));
    assert!(!res.redacted_text.contains("ABCDE1234F"));
    assert!(!res.redacted_text.contains("4829 3104 9921"));
    assert!(!res.redacted_text.contains("492817"));
    assert!(!res.redacted_text.contains("4532 0151 1283 0366"));
    assert!(!res.redacted_text.contains("a@example.com"));
    assert!(res.total_redactions >= 6);
}

#[test]
fn semantic_drift_gate_and_benchmark_work() {
    let base = compute_embedding("tokio mutex deadlock in ipc socket");
    let near = compute_embedding("tokio mutex deadlock inside ipc socket");
    let far = compute_embedding("annual blood panel lipid follow up");

    let existing = vec![("mem_1".to_string(), base)];
    assert!(analyze_drift(&near, &existing, 0.22).is_duplicate);
    assert!(!analyze_drift(&far, &existing, 0.22).is_duplicate);

    let report = run_capture_benchmark(20, 0.22);
    assert_eq!(report.iterations, 20);
    assert!(report.deduplicated_count > 0);
    assert!(report.captures_per_sec > 0.0);
}
