# CipherMesh — 90-Second Technical Demo Script

## Objective
Prove three things in under 90 seconds with zero slides:
1. Automatic local PII redaction blocks banking/identity secrets before disk write.
2. Per-client scoped Bearer tokens + Permission Firewall enforce fail-closed zero disclosure.
3. Cross-app context retrieval works in milliseconds with Wi-Fi completely disabled.

## Timeline

- **0:00–0:15 — Problem & Setup**: Disconnect Wi-Fi on screen. Show `ciphermesh-daemon` running on `127.0.0.1:8765` with its key fingerprint and idle RAM (`ps`/`Activity Monitor`, target `< 25 MB`).
- **0:15–0:35 — PII Redaction Live**: Open a mock banking/KYC page containing a Luhn credit card, Aadhaar, PAN, OTP, and an API key. Capture it via **Local Indexer**. Point out the masked placeholders and the exact `REDACT-*` rules logged in the **Audit Ledger**.
- **0:35–0:55 — Fail-Closed Firewall & Auth**: Query `/mcp` as `claude_desktop` asking for `finance` → show `FW-DENY-CATEGORY:finance`. Replay with a tampered Bearer token → show HTTP `401` (`AUTH-INVALID-TOKEN`). Run **Verify Chain Integrity** in **Audit Ledger**.
- **0:55–1:20 — Offline Cross-App Magic**: Work across terminal (`tokio` bug fix), browser note (`sqlite-vec` benchmark), and local file. Ask an offline Ollama model or Claude Desktop via MCP what you fixed earlier → show instant `< 15 ms` retrieval without touching the internet.
- **1:20–1:30 — Benchmarks & Open-Core**: Show `cargo run --release -- --search-bench` output (100k nodes) and point viewers to the Apache-2.0 core repository.

## Plug-and-Play Packaging Targets

- **macOS**: Tauri universal `.dmg` + Developer ID signing + notarization (`applesign`/notarytool) + Secure Enclave KEK wrapper.
- **Windows**: Tauri `.msi` / WiX + Authenticode signing + TPM 2.0 sealing (`windows-rs`).
- **Linux**: `.deb` + `AppImage` + `systemd --user` unit + kernel keyring / Secret Service fallback.
