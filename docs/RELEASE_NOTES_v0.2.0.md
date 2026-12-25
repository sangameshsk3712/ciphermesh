## Highlights

- Install CipherMesh and configure Claude Desktop or Cursor with a single installer.
- Inspect local redaction summaries, AI client requests, policy decisions, and audit-chain health in the dashboard.
- Download release binaries for Linux x86_64, Windows x86_64, macOS Intel, and macOS Apple Silicon. Verify downloaded assets with `SHA256SUMS`.

## Platform support

**The automated installer supports macOS and Linux only. Windows users can download the Windows binary, but must configure the MCP client and credential storage manually; the installer does not support Windows.**

## Security

- The installer accepts `CIPHERMESH_SOURCE_REF` so it can build from the reviewed branch or release tag instead of an unpinned moving branch.
- Client tokens and configuration remain local. See the README for credential locations, permissions, revocation, and regeneration.
