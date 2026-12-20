# CipherMesh Daemon (Rust)

[![Rust CI](https://github.com/sangameshsk3712/ciphermesh/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/sangameshsk3712/ciphermesh/actions/workflows/main.yml)

Native Rust implementation of the CipherMesh local privacy & personal context daemon.

## Included Modules

- `src/lib.rs` — Library crate root exposing all modules for integration tests
- `src/main.rs` — Loopback-only (`127.0.0.1:8765`) `axum` + `tokio` HTTP/MCP JSON-RPC 2.0 server with `--bench` and `--search-bench` modes
- `src/auth.rs` — Scoped per-client Bearer tokens with SHA-256 digests and constant-time equality checks
- `src/bench.rs` — Capture-pipeline overhead benchmark (`p50`/`p95`/`p99`, throughput, redaction/embedding/encryption split, drift skip ratio)
- `src/crypto.rs` — `AES-256-GCM` envelope encryption, `zeroize` key wiping on drop, and SHA-256 hash-chained tamper-proof audit ledger
- `src/redaction.rs` — Automatic local PII scrubbing (API keys, passwords, Luhn-verified cards, Aadhaar, PAN, SSN, OTPs, emails, phone numbers)
- `src/embeddings.rs` — Local 64-dim dense hashed n-gram vector embeddings, cosine similarity, semantic drift deduplication gate, and hybrid ranking
- `src/firewall.rs` — Fail-closed least-privilege permission matrix (`allow` / `summary` / `block`)
- `src/crdt.rs` — Deterministic Vector Clock + LWW-Element-Set merge engine for P2P mesh sync
- `src/store.rs` — Parameterized SQLite storage (`rusqlite` bundled) for sealed envelopes and audit blocks
- `tests/integration_tests.rs` — Integration tests for firewall denials, Bearer auth, CRDT convergence, AES-GCM & zeroize, tamper detection, PII redaction, and drift benchmark

## Build, Test & Benchmark Locally

```powershell
cd C:\ciphermesh
cargo build --release
cargo test -- --nocapture
cargo run --release -- --bench
cargo run --release -- --search-bench

Metric,Measured Value,Notes
Integration tests,7/7 passed,"0.04s (firewall, auth, crdt, aes_gcm, audit_chain, redaction, drift)"
Capture throughput,"24,807 caps/sec","p50: 0.028 ms, p95: 0.029 ms, p99: 0.033 ms, 99.4% dedup at 0.22"
100k-node search,p95: 9.27 ms,"p50: 8.16 ms, ~24.4 MB RAM, meets < 15 ms target"

Example Authenticated MCP Call
# Copy the scoped token printed on daemon startup:
curl -X POST [http://127.0.0.1:8765/mcp](http://127.0.0.1:8765/mcp) \
  -H 'Content-Type: application/json' \
  -H 'X-MCP-Client-Id: claude_desktop' \
  -H 'Authorization: Bearer cm_claude_desktop_<token>' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_context","arguments":{"query":"tokio deadlock"}}}'

  ### Quick steps in PowerShell
1. Overwrite `C:\ciphermesh\README.md` with the block above (e.g., open `notepad .\README.md`, press `Ctrl+A`, paste, `Ctrl+S`).
2. Push it to `main`:
   ```powershell
   cd C:\ciphermesh
   git add README.md
   git commit -m "docs: update README with CI badge, benchmarks, and MCP example"
   git push
