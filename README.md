# CipherMesh

<p align="center">
  <img src="assets/ciphermesh-demo.gif" alt="CipherMesh scrubbing Aadhaar, PAN, and API key secrets before an MCP AI tool receives them" width="100%">
</p>

**A local-first privacy firewall for AI context.**

CipherMesh captures personal context, removes sensitive identifiers before storage, encrypts the remaining text, and exposes retrieval to MCP clients through scoped authentication and category-level permissions.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE.txt)
[![Rust](https://img.shields.io/badge/rust-2021-orange.svg)](https://www.rust-lang.org/)
[![Tests](https://img.shields.io/badge/tests-7%20passing-brightgreen.svg)](#verification)

> **Local by design:** the HTTP server binds only to `127.0.0.1:8765`. No cloud service, account, API key, or internet connection is required for capture or retrieval.

---

## Why CipherMesh

AI tools work best with context, but context often contains API keys, passwords, identity numbers, financial records, and private conversations. CipherMesh sits between local context and AI clients:

```text
Apps / local files / capture source
               |
               v
      PII redaction engine
               |
               v
     AES-256-GCM encrypted vault
       + semantic embeddings
       + hash-chained audit log
               |
               v
   MCP JSON-RPC 2.0 privacy firewall
               |
               v
 Claude Desktop / Cursor / Local Ollama
```

## Verified Capabilities

| Capability | Implementation |
|---|---|
| PII redaction | API keys, passwords, Luhn-valid cards, Aadhaar, PAN, SSN, OTP, email, and phone patterns |
| Encryption | AES-256-GCM envelopes with nonce, ciphertext, and key fingerprint |
| Memory storage | Bundled SQLite database with encrypted payloads and local embeddings |
| Semantic search | 64-dimensional hashed n-gram vectors with hybrid lexical/vector ranking |
| Deduplication | Configurable cosine-distance drift gate |
| MCP protocol | JSON-RPC 2.0 `initialize`, `tools/list`, and `tools/call` |
| Authentication | Ephemeral per-client Bearer tokens stored as SHA-256 digests |
| Authorization | Fail-closed, category-based `allow`, `summary`, and `block` policy |
| Auditability | SHA-256 hash-chained audit entries with tamper verification |
| P2P primitives | Deterministic vector clocks and LWW CRDT merge engine |

## Quick Start

### Install for Claude Desktop or Cursor

Automated installation currently supports macOS and Linux only, with Rust/Cargo, Git, Python 3, and curl installed. Windows users can build the daemon manually using the instructions below; they must configure their MCP client and credential storage themselves.

```bash
curl -fsSL https://raw.githubusercontent.com/sangameshsk3712/ciphermesh/v0.2.0/install.sh | CIPHERMESH_SOURCE_REF=v0.2.0 bash
```

The installer detects existing Claude Desktop and Cursor configuration directories, builds CipherMesh, merges its MCP server entry into the detected client configuration, and starts the local daemon. Claude Desktop uses a bundled stdio-to-HTTP bridge; Cursor connects to the loopback HTTP endpoint. If neither client is installed yet, choose a target explicitly:

```bash
curl -fsSL https://raw.githubusercontent.com/sangameshsk3712/ciphermesh/v0.2.0/install.sh | CIPHERMESH_SOURCE_REF=v0.2.0 bash -s -- --client claude
# or: --client cursor / --client both
```

The installer URL and source checkout are pinned to `v0.2.0`. Verify the tagged release's published checksum before running it.

Restart the configured AI client and open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) for the local activity dashboard. The installer preserves other MCP server entries and stores client credentials in user-only config files. The daemon and dashboard bind only to loopback.

### Prerequisites

- Rust 1.70 or newer
- Cargo
- Linux, macOS, or Windows for manual builds (the installer supports Linux and macOS)

### Build and run

```bash
git clone https://github.com/sangameshsk3712/ciphermesh.git
cd ciphermesh
cargo build --release
cargo run --release
```

Without the installer, the daemon prints three ephemeral, scoped MCP tokens and starts at:

```text
http://127.0.0.1:8765
```

Use a token only for the matching client ID. Tokens are regenerated after every daemon restart unless `CIPHERMESH_TOKEN_FILE` is set to a JSON file mapping client IDs to persistent tokens.

### Local Dashboard

Open **http://127.0.0.1:8765/**. The dashboard summarizes redactions, requesting AI clients, allow/summary/block decisions, recent activity, and audit-log verification status. **It never displays raw context, search queries, or secret values.** Detection types are counted by capture event; total redactions include duplicate captures.

### Persistent client credentials

On macOS and Linux, the installer creates the persistent token map at `~/.config/ciphermesh/client_tokens.json`, or `$XDG_CONFIG_HOME/ciphermesh/client_tokens.json` when `XDG_CONFIG_HOME` is set. It also writes the same bearer token into the selected MCP client's configuration so that client can authenticate:

- Claude Desktop: macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Linux `~/.config/Claude/claude_desktop_config.json`, or `$XDG_CONFIG_HOME/Claude/claude_desktop_config.json` when set.
- Cursor: `~/.cursor/mcp.json`.

The installer sets the token directory to mode `700` and the token file and updated client configuration files to mode `600` (owner-only access) on macOS and Linux. It writes files via a temporary file with restrictive permissions before replacing the destination. Credentials are plaintext in these local files, not stored in the OS keychain; processes running as your user can read them. Windows automated installation and ACL setup are not currently supported.

To **revoke** a client, remove its entry from the matching client's `mcpServers` configuration and remove its client ID (`claude_desktop` or `cursor_ide`) from `client_tokens.json`, then restart the daemon; that token will no longer authenticate. To **regenerate** a credential, stop the daemon, remove that client's token-map entry, and rerun `install.sh --client claude` or `--client cursor`; the installer generates a replacement and updates the client's configuration, then starts the daemon with the new token. Restart the AI client to reconnect. Keep the token file and client config private; do not share them or commit them.

### Environment

| Variable | Default | Purpose |
|---|---|---|
| `ZKPCP_DB_PATH` | `ciphermesh_vault.db` | SQLite vault location |

```bash
ZKPCP_DB_PATH=/tmp/ciphermesh.db cargo run --release
```

## Core API

### Health

```bash
curl http://127.0.0.1:8765/health
```

### Capture and redact context

```bash
curl -X POST http://127.0.0.1:8765/capture \
  -H 'Content-Type: application/json' \
  -d '{
    "title": "Tokio deadlock",
    "category": "coding",
    "source": "terminal",
    "app_name": "bash",
    "raw_text": "The Tokio mutex caused an IPC deadlock."
  }'
```

PII is redacted before the vault write. A semantically duplicate capture is skipped by the drift gate.

### Verify the audit chain

```bash
curl http://127.0.0.1:8765/audit/verify
```

### Update a firewall rule

```bash
curl -X POST http://127.0.0.1:8765/firewall \
  -H 'Content-Type: application/json' \
  -d '{
    "client_id": "claude_desktop",
    "category": "finance",
    "level": "block"
  }'
```

Valid levels are `allow`, `summary`, and `block`.

## MCP JSON-RPC

Initialize the server:

```bash
curl -X POST http://127.0.0.1:8765/mcp \
  -H 'Content-Type: application/json' \
  -H 'X-MCP-Client-Id: claude_desktop' \
  -H 'Authorization: Bearer cm_claude_desktop_<token>' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
```

List tools:

```bash
curl -X POST http://127.0.0.1:8765/mcp \
  -H 'Content-Type: application/json' \
  -H 'X-MCP-Client-Id: claude_desktop' \
  -H 'Authorization: Bearer cm_claude_desktop_<token>' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

Search context:

```bash
curl -X POST http://127.0.0.1:8765/mcp \
  -H 'Content-Type: application/json' \
  -H 'X-MCP-Client-Id: claude_desktop' \
  -H 'Authorization: Bearer cm_claude_desktop_<token>' \
  -d '{
    "jsonrpc":"2.0",
    "id":3,
    "method":"tools/call",
    "params":{
      "name":"search_context",
      "arguments":{"query":"tokio deadlock","limit":5}
    }
  }'
```

The MCP server exposes a single tool: `search_context`.

## Privacy Firewall

Unknown clients and unknown categories fail closed.

| Category | Claude Desktop | Cursor IDE | Local Ollama |
|---|---|---|---|
| Coding | Allow | Allow | Allow |
| Research | Allow | Summary | Allow |
| Calendar | Summary | Block | Allow |
| Messages | Block | Block | Summary |
| Finance | Block | Block | Summary |
| Medical | Block | Block | Summary |

- **Allow** decrypts and returns full redacted context.
- **Summary** returns the locally generated summary only.
- **Block** excludes the category and records the denial.

## Security Model

CipherMesh provides defense in depth, not a hardware security boundary.

- PII detection uses local, best-effort pattern matching; it is not a legal or compliance guarantee.
- SQLite stores only redacted text in encrypted envelopes. It is not an encrypted database file.
- The AES-256-GCM master key is generated in memory for each daemon session.
- Ephemeral tokens are displayed on startup and should be treated as secrets.
- The loopback-only bind prevents public-network exposure, but local processes may still access the endpoint.
- Audit entries are hash-chained to detect modification; they are not tamper-proof against an attacker who controls the host.
- The CRDT module provides deterministic merge primitives; the current HTTP daemon is not a distributed sync service.

## Verification

Run the complete Rust test suite:

```bash
cargo test -- --nocapture
```

Run the built-in benchmarks:

```bash
cargo run --release -- --bench
cargo run --release -- --search-bench
```

The benchmark commands measure the local capture pipeline and a 100,000-node in-memory vector search workload. Results vary by CPU and operating system.

### Reference run

Recorded in release mode on Linux 6.12.121-adc.1 (x86_64), AMD EPYC 9V74 80-Core Processor, 2.9 GiB visible RAM, with Rust `rustc 1.100.1 (20ddd0171 2026-11-25)`. The run is local and single-node; benchmark methods, host load, CPU scheduling, and storage conditions can change results.

These numbers cover the local 500-capture pipeline/deduplication workload and a 100,000-node in-memory 64-dimensional vector search with 10 queries. They do not cover multi-host distributed CRDT synchronization, production database scaling, networked MCP clients, or a released hardware-security boundary; those remain local prototype boundaries.

| Workload | Result |
|---|---|
| Capture pipeline, 500 iterations | 52,501 captures/sec; p50 0.011 ms; p95 0.012 ms; p99 0.033 ms |
| Semantic drift | 497/500 captures deduplicated at threshold `0.22` |
| 100,000-node search, 10 queries | p50 5.221 ms; p95 5.658 ms; p99 5.658 ms |
| Approximate benchmark footprint | 24.4 MB |

## Architecture

| Module | Responsibility |
|---|---|
| `src/main.rs` | Axum/HTTP server and MCP JSON-RPC handlers |
| `src/auth.rs` | Ephemeral scoped tokens and constant-time verification |
| `src/firewall.rs` | Least-privilege client/category policy |
| `src/redaction.rs` | Pattern-based PII detection and masking |
| `src/crypto.rs` | AES-GCM envelopes and hash-chained audit entries |
| `src/embeddings.rs` | Local embeddings, drift detection, summaries, and ranking |
| `src/store.rs` | Parameterized SQLite persistence |
| `src/crdt.rs` | Vector clock and LWW-Element-Set merge logic |
| `src/bench.rs` | Capture and search benchmark reports |

## Documentation

- [90-second technical demo](docs/DEMO_SCRIPT.md)
- [v0.2.0 release checklist](docs/RELEASE_CHECKLIST.md)
- [Apache License 2.0](LICENSE.txt)

## Contributing

Contributions are welcome. Before submitting a change:

1. Keep sensitive values out of fixtures and logs.
2. Add a focused integration test for behavioral changes.
3. Run `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets --all-features -- -D warnings`.

## License

CipherMesh is available under the [Apache License 2.0](LICENSE.txt).
