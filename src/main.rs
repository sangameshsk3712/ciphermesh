use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::Mutex;
use zkpcp_daemon::{
    auth::TokenRegistry,
    bench::run_capture_benchmark,
    crypto::{make_audit_entry, verify_audit_chain, MasterKey},
    embeddings::{analyze_drift, compute_embedding, create_summary, hybrid_score, tokenize},
    firewall::{AccessLevel, FirewallPolicy},
    redaction::redact_pii,
    store::{StoredMemory, VaultStore},
};

struct AppState {
    key: MasterKey,
    store: VaultStore,
    firewall: FirewallPolicy,
    tokens: TokenRegistry,
    drift_threshold: f32,
}

type SharedState = Arc<Mutex<AppState>>;

#[derive(Debug, Deserialize)]
struct CaptureRequest {
    title: String,
    category: String,
    source: Option<String>,
    app_name: Option<String>,
    raw_text: String,
}

#[derive(Debug, Deserialize)]
struct FirewallRuleRequest {
    client_id: String,
    category: String,
    level: AccessLevel,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct CaptureResponse {
    status: String,
    id: Option<String>,
    drift_score: f32,
    redactions_stripped: usize,
    triggered_rules: Vec<String>,
    key_fingerprint: String,
}

async fn health(State(state): State<SharedState>) -> Json<Value> {
    let guard = state.lock().await;
    let count = guard.store.list_memories().map(|v| v.len()).unwrap_or(0);
    Json(json!({
        "status": "ok",
        "engine": "ciphermesh-daemon (Rust + Axum + SQLite + AES-256-GCM)",
        "protocol": "Model Context Protocol 2024-11-05",
        "auth": "Scoped per-client Bearer tokens (SHA-256 constant-time verify)",
        "key_fingerprint": guard.key.fingerprint,
        "indexed_memories": count,
    }))
}

async fn capture(
    State(state): State<SharedState>,
    Json(req): Json<CaptureRequest>,
) -> Result<Json<CaptureResponse>, (StatusCode, String)> {
    if req.title.trim().is_empty() || req.raw_text.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "title and raw_text are required".into(),
        ));
    }

    let guard = state.lock().await;
    let red = redact_pii(&req.raw_text);
    let mut triggered_rules: Vec<String> = red
        .hits
        .iter()
        .map(|h| format!("REDACT-{}", h.kind))
        .collect();
    let emb = compute_embedding(&format!("{} {}", req.title, red.redacted_text));

    let existing = guard
        .store
        .list_memories()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let pairs: Vec<(String, Vec<f32>)> = existing
        .iter()
        .map(|m| (m.id.clone(), m.embedding.clone()))
        .collect();
    let drift = analyze_drift(&emb, &pairs, guard.drift_threshold);

    let last_audit = guard.store.list_audit().ok().and_then(|mut v| v.pop());

    if drift.is_duplicate {
        triggered_rules.push("DRIFT-SKIP".into());
        let entry = make_audit_entry(
            last_audit.as_ref(),
            "Drift Gate",
            "Skipped redundant capture",
            Some(req.category),
            "INFO",
            &format!(
                "[DRIFT-SKIP] drift {:.3} < threshold {:.2}",
                drift.drift_score, guard.drift_threshold
            ),
        );
        let _ = guard.store.append_audit(&entry);
        return Ok(Json(CaptureResponse {
            status: "deduplicated".into(),
            id: None,
            drift_score: drift.drift_score,
            redactions_stripped: red.total_redactions,
            triggered_rules,
            key_fingerprint: guard.key.fingerprint.clone(),
        }));
    }

    let envelope = guard
        .key
        .encrypt(&red.redacted_text)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let id = format!("mem_{}", &uuid::Uuid::new_v4().to_string()[..8]);

    let record = StoredMemory {
        id: id.clone(),
        title: req.title.trim().to_string(),
        category: req.category.trim().to_lowercase(),
        source: req.source.unwrap_or_else(|| "active_window".into()),
        app_name: req.app_name.unwrap_or_else(|| "local".into()),
        summary: create_summary(&red.redacted_text, 140),
        envelope,
        embedding: emb,
        tags: tokenize(&req.title).into_iter().take(5).collect(),
        redaction_count: red.total_redactions,
        created_at_ms: chrono::Utc::now().timestamp_millis(),
        compressed: false,
    };

    guard
        .store
        .insert_memory(&record)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let rule_tag = if triggered_rules.is_empty() {
        "INDEX-CLEAN".to_string()
    } else {
        triggered_rules.join(", ")
    };
    let entry = make_audit_entry(
        last_audit.as_ref(),
        "Local Indexer",
        "Encrypted & indexed capture",
        Some(record.category),
        "INFO",
        &format!(
            "[{}] \"{}\", {} PII stripped, drift {:.3}",
            rule_tag, record.title, red.total_redactions, drift.drift_score
        ),
    );
    let _ = guard.store.append_audit(&entry);

    Ok(Json(CaptureResponse {
        status: "indexed".into(),
        id: Some(id),
        drift_score: drift.drift_score,
        redactions_stripped: red.total_redactions,
        triggered_rules,
        key_fingerprint: guard.key.fingerprint.clone(),
    }))
}

async fn update_firewall(
    State(state): State<SharedState>,
    Json(req): Json<FirewallRuleRequest>,
) -> Json<Value> {
    let mut guard = state.lock().await;
    guard
        .firewall
        .set_rule(&req.client_id, &req.category.to_lowercase(), req.level);
    let last_audit = guard.store.list_audit().ok().and_then(|mut v| v.pop());
    let decision = match req.level {
        AccessLevel::Allow => "ALLOWED",
        AccessLevel::Summary => "SUMMARY",
        AccessLevel::Block => "BLOCKED",
    };
    let entry = make_audit_entry(
        last_audit.as_ref(),
        "User",
        &format!("Updated firewall rule for {}", req.client_id),
        Some(req.category.clone()),
        decision,
        &format!("[FW-RULE-UPDATE] Set {} -> {:?}", req.category, req.level),
    );
    let _ = guard.store.append_audit(&entry);
    Json(json!({ "ok": true }))
}

async fn list_audit(State(state): State<SharedState>) -> Result<Json<Value>, (StatusCode, String)> {
    let guard = state.lock().await;
    let entries = guard
        .store
        .list_audit()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "entries": entries })))
}

async fn verify_audit(
    State(state): State<SharedState>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let guard = state.lock().await;
    let entries = guard
        .store
        .list_audit()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let report = verify_audit_chain(&entries);
    Ok(Json(serde_json::to_value(report).unwrap_or(json!({}))))
}

async fn mcp_handler(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> (StatusCode, Json<Value>) {
    let id = req.id.unwrap_or(Value::Null);
    if req.jsonrpc != "2.0" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32600, "message": "Invalid JSON-RPC version" }
            })),
        );
    }

    let client_id = headers
        .get("x-mcp-client-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());

    let guard = state.lock().await;

    // Require valid scoped per-client Bearer token on every MCP request.
    if client_id.is_empty() || !guard.tokens.verify_bearer(&client_id, auth_header) {
        let last = guard.store.list_audit().ok().and_then(|mut v| v.pop());
        let entry = make_audit_entry(
            last.as_ref(),
            if client_id.is_empty() {
                "unknown"
            } else {
                &client_id
            },
            "MCP auth check",
            None,
            "BLOCKED",
            "[AUTH-INVALID-TOKEN] Rejected missing or invalid per-client Bearer token",
        );
        let _ = guard.store.append_audit(&entry);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32001,
                    "message": "Unauthorized: valid per-client Bearer token required",
                    "rule_id": "AUTH-INVALID-TOKEN"
                }
            })),
        );
    }

    if !guard.firewall.is_client_enabled(&client_id) {
        let last = guard.store.list_audit().ok().and_then(|mut v| v.pop());
        let entry = make_audit_entry(
            last.as_ref(),
            &client_id,
            "MCP client check",
            None,
            "BLOCKED",
            "[FW-DENY-CLIENT] Client is revoked or paused",
        );
        let _ = guard.store.append_audit(&entry);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32003,
                    "message": format!("Client {client_id} is disabled"),
                    "rule_id": "FW-DENY-CLIENT"
                }
            })),
        );
    }

    match req.method.as_str() {
        "initialize" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": "ciphermesh-daemon", "version": "0.1.0" },
                    "capabilities": { "tools": { "listChanged": false } }
                }
            })),
        ),
        "tools/list" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "search_context",
                        "description": "Hybrid vector + lexical search over your encrypted personal vault.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string" },
                                "category": { "type": "string" },
                                "limit": { "type": "number" }
                            },
                            "required": ["query"]
                        }
                    }]
                }
            })),
        ),
        "tools/call" => {
            let params = req.params.unwrap_or(json!({}));
            let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
            if tool != "search_context" {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("Unknown tool: {tool}") }
                    })),
                );
            }
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let filter_cat = args.get("category").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(5)
                .clamp(1, 10) as usize;

            if let Some(cat) = filter_cat {
                if guard.firewall.check(&client_id, cat) == AccessLevel::Block {
                    let last = guard.store.list_audit().ok().and_then(|mut v| v.pop());
                    let entry = make_audit_entry(
                        last.as_ref(),
                        &client_id,
                        "MCP search_context",
                        Some(cat.to_string()),
                        "BLOCKED",
                        &format!("[FW-DENY-CATEGORY:{cat}] Blocked query \"{query}\""),
                    );
                    let _ = guard.store.append_audit(&entry);
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "isError": true,
                                "rule_id": format!("FW-DENY-CATEGORY:{cat}"),
                                "content": [{ "type": "text", "text": format!("Firewall blocked {client_id} from {cat}") }]
                            }
                        })),
                    );
                }
            }

            let q_vec = compute_embedding(query);
            let records = guard.store.list_memories().unwrap_or_default();
            let mut scored: Vec<(f32, StoredMemory)> = records
                .into_iter()
                .filter(|r| filter_cat.is_none_or(|c| r.category == c))
                .map(|r| {
                    let hay = format!("{} {} {}", r.title, r.summary, r.tags.join(" "));
                    let s = hybrid_score(query, &q_vec, &hay, &r.embedding);
                    (s, r)
                })
                .collect();
            scored.sort_by(|a, b| b.0.total_cmp(&a.0));

            let mut results = Vec::new();
            let mut used_summary = false;
            for (score, rec) in scored {
                let level = guard.firewall.check(&client_id, &rec.category);
                if level == AccessLevel::Block {
                    continue;
                }
                if results.len() >= limit {
                    break;
                }
                let content = match level {
                    AccessLevel::Allow => guard
                        .key
                        .decrypt(&rec.envelope)
                        .unwrap_or_else(|_| rec.summary.clone()),
                    AccessLevel::Summary => {
                        used_summary = true;
                        rec.summary.clone()
                    }
                    AccessLevel::Block => continue,
                };
                results.push(json!({
                    "id": rec.id,
                    "title": rec.title,
                    "category": rec.category,
                    "relevance": score,
                    "access": level,
                    "content": content,
                }));
            }

            let (decision, rule_id) = if used_summary {
                ("SUMMARY", "FW-ALLOW-SUMMARY")
            } else {
                ("ALLOWED", "FW-ALLOW-FULL")
            };
            let last = guard.store.list_audit().ok().and_then(|mut v| v.pop());
            let entry = make_audit_entry(
                last.as_ref(),
                &client_id,
                "MCP search_context",
                filter_cat.map(String::from),
                decision,
                &format!(
                    "[{rule_id}] Query \"{query}\" returned {} results",
                    results.len()
                ),
            );
            let _ = guard.store.append_audit(&entry);

            (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "rule_id": rule_id,
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&results).unwrap_or_default() }]
                    }
                })),
            )
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {}", req.method) }
            })),
        ),
    }
}

#[tokio::main]
async fn main() -> Result<(), zkpcp_daemon::error::DaemonError> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--bench") {
        let report = run_capture_benchmark(500, 0.22);
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if args.iter().any(|a| a == "--search-bench") {
        let report = zkpcp_daemon::bench::run_vector_search_benchmark(100_000, 10);
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let db_path = std::env::var("ZKPCP_DB_PATH").unwrap_or_else(|_| "ciphermesh_vault.db".into());
    let store = VaultStore::open(&db_path)?;
    let key = MasterKey::generate();
    let fingerprint = key.fingerprint.clone();

    let mut tokens = TokenRegistry::new();
    let claude_tok = tokens.issue_token("claude_desktop");
    let cursor_tok = tokens.issue_token("cursor_ide");
    let ollama_tok = tokens.issue_token("local_ollama");

    println!("Issued ephemeral scoped MCP tokens for this session (store securely):");
    println!("  claude_desktop: {claude_tok}");
    println!("  cursor_ide:     {cursor_tok}");
    println!("  local_ollama:   {ollama_tok}");

    let state = Arc::new(Mutex::new(AppState {
        key,
        store,
        firewall: FirewallPolicy::default_least_privilege(),
        tokens,
        drift_threshold: 0.22,
    }));

    // Bind strictly to loopback so local IPC never exposes context to the public network.
    let addr: SocketAddr = "127.0.0.1:8765".parse()?;

    let app = Router::new()
        .route("/health", get(health))
        .route("/capture", post(capture))
        .route("/firewall", post(update_firewall))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(verify_audit))
        .route("/mcp", post(mcp_handler))
        .with_state(state);

    println!("ciphermesh-daemon listening on http://{addr} (AES-256-GCM key {fingerprint})");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}
