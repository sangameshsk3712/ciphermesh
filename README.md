# CipherMesh Daemon (Rust)

Native Rust implementation of the **CipherMesh** local privacy & personal context daemon.

## Included Modules

- `src/lib.rs` — Library crate root exposing all modules for integration tests
- `src/main.rs` — Loopback-only (`127.0.0.1:8765`) `axum` + `tokio` HTTP/MCP JSON-RPC 2.0 server with `--bench` mode
- `src/auth.rs` — Scoped per-client Bearer tokens with SHA-256 digests and constant-time equality checks
- `src/bench.rs` — Capture-pipeline overhead benchmark (`p50/p95/p99`, throughput, redaction/embedding/encryption split, drift skip ratio)
- `src/crypto.rs` — `AES-256-GCM` envelope encryption, `zeroize` key wiping on drop, and SHA-256 hash-chained tamper-proof audit ledger
- `src/redaction.rs` — Automatic local PII scrubbing (API keys, passwords, Luhn-verified cards, Aadhaar, PAN, SSN, OTPs, emails, phone numbers)
- `src/embeddings.rs` — Local 64-dim dense hashed n-gram vector embeddings, cosine similarity, semantic drift deduplication gate, and hybrid ranking
- `src/firewall.rs` — Fail-closed least-privilege permission matrix (`allow` / `summary` / `block`)
- `src/crdt.rs` — Deterministic Vector Clock + LWW-Element-Set merge engine for P2P mesh sync
- `src/store.rs` — Parameterized SQLite storage (`rusqlite` bundled) for sealed envelopes and audit blocks
- `tests/integration_tests.rs` — Real test suite for firewall denials, Bearer auth, CRDT convergence, AES-GCM & zeroize, tamper detection, PII redaction, and drift benchmark

## Build, Test & Benchmark Locally

```bash
cd rust-daemon
cargo build --release
cargo test -- --nocapture
cargo run --release -- --bench
```

## Example Authenticated MCP Call

```bash
# Copy the scoped token printed on daemon startup:
curl -X POST http://127.0.0.1:8765/mcp \
  -H 'Content-Type: application/json' \
  -H 'X-MCP-Client-Id: claude_desktop' \
  -H 'Authorization: Bearer cm_claude_desktop_<token>' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_context","arguments":{"query":"tokio deadlock"}}}'
```
