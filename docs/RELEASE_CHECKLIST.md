# CipherMesh v0.2.0 Release Checklist

Use this checklist in the release pull request. Attach test evidence (OS version, client version, steps, and outcome) without including tokens, raw context, or real personal data.

## Pull request checks

- [ ] Run formatting, tests, Clippy, and a release build successfully.
- [ ] Review the tag-triggered release workflow: it should build all four platform binaries and publish them with `install.sh`, `client_bridge.py`, and a matching `SHA256SUMS`.
- [ ] Review all changed files for credentials and confirm no real personal data or secrets appear in fixtures, logs, or screenshots.

## Clean installation and client integrations

- [ ] **macOS clean install:** use a fresh user/config directory; run the installer with Claude Desktop, Cursor, and both-client modes as applicable. Confirm successful build/start, loopback-only binding, dashboard load, and owner-only token/config file permissions.
- [ ] **Linux clean install:** repeat the clean-install checks using default and custom `XDG_CONFIG_HOME` paths.
- [ ] **Claude Desktop:** restart Claude Desktop after configuration; verify MCP initialization, tool discovery, a context search, and that requests identify `claude_desktop`. Confirm the configured stdio bridge works after daemon restart.
- [ ] **Cursor:** restart Cursor after configuration; verify MCP initialization, tool discovery, a context search, and that requests identify `cursor_ide`.
- [ ] Confirm the installer preserves other MCP entries in both client configuration files.

## Privacy, policy, and audit

- [ ] **Redaction:** capture synthetic email, phone, and test credential values; verify they are redacted before storage and that the dashboard reports redaction totals/types. Do not use real personal or credential data.
- [ ] **Dashboard privacy:** send a unique synthetic context string and query sentinel; verify neither the dashboard page nor `/api/dashboard` displays raw context, queries, or secret values. Confirm activity shows only client, category, action, and decision summaries.
- [ ] **Policy:** verify an allowed request returns context, a summary-only policy returns a summary, and a blocked category returns no context.
- [ ] **Audit verification:** call `/audit/verify` and verify a valid chain after capture and each policy outcome. Confirm the dashboard reports the same status.
- [ ] **Revocation:** remove a client's MCP configuration entry and token-map entry, restart the daemon, and verify its old token is rejected while another configured client still works.

## Uninstall and cleanup

- [ ] Stop the daemon and disconnect CipherMesh from Claude Desktop and/or Cursor by removing its `mcpServers.ciphermesh` entry.
- [ ] Remove the client's token from `client_tokens.json`; remove that file only when no configured client still needs it.
- [ ] Review `~/.local/share/ciphermesh` (or `$XDG_DATA_HOME/ciphermesh`) before cleanup. Removing the vault database permanently deletes locally stored memories; verify whether it should be retained or erased.
- [ ] Remove downloaded source/build files and daemon logs if no longer needed. Confirm no CipherMesh process remains and `127.0.0.1:8765` is no longer listening.

## Release procedure (manual; do not perform from this PR)

1. Merge the installer/release-checklist branch to `main` only after the pull request is approved and all checks above pass.
2. Prepare the release on `main`: update `Cargo.toml` and MCP server info to `0.2.0`, review `docs/RELEASE_NOTES_v0.2.0.md`, and verify the final tree. Confirm the installer is invoked with `CIPHERMESH_SOURCE_REF=v0.2.0` so it builds the tagged source revision. Keep both README examples on `https://raw.githubusercontent.com/sangameshsk3712/ciphermesh/feature/local-dashboard-installer/install.sh` with the matching `CIPHERMESH_SOURCE_REF=feature/local-dashboard-installer` until the tag and assets are ready. Commit and push the release-preparation changes to `main`:

   ```bash
   git checkout main
   git pull --ff-only origin main
   # Make and review the release-preparation changes described above.
   git add Cargo.toml src/main.rs install.sh
   git commit -m "Prepare CipherMesh v0.2.0"
   git push origin main
   ```

3. Create and push a signed annotated tag from the verified release commit:

   ```bash
   git tag -s v0.2.0 -m "CipherMesh v0.2.0"
   git tag -v v0.2.0
   git push origin v0.2.0
   ```

   Configure a trusted signing key before tagging. Pushing `v0.2.0` starts `.github/workflows/release.yml`; it builds Linux x86_64, Windows x86_64, macOS Intel, and macOS Apple Silicon binaries, adds the installer and bridge scripts, generates `SHA256SUMS` for all assets, and uploads everything to a **draft** GitHub Release using `docs/RELEASE_NOTES_v0.2.0.md`.
4. Wait for the release workflow to succeed. Verify the tag signature, confirm all expected assets and `SHA256SUMS` are attached, and validate the downloaded checksums:

   ```bash
   mkdir -p /tmp/ciphermesh-v0.2.0
   gh release download v0.2.0 --repo sangameshsk3712/ciphermesh --dir /tmp/ciphermesh-v0.2.0
   (cd /tmp/ciphermesh-v0.2.0 && sha256sum -c SHA256SUMS)
   ```

   On macOS, use `shasum -a 256 -c SHA256SUMS` if `sha256sum` is unavailable. Run the downloaded installer only after its `SHA256SUMS` entry verifies. Review `docs/RELEASE_NOTES_v0.2.0.md` in the draft release and publish it in GitHub only after the assets and checksums pass.
5. After publishing and confirming the release assets, update both README installer examples from the feature-branch raw URL to the immutable tag URL, and update the project landing page's version badge, binary downloads, and release-notes link:

   ```text
   https://raw.githubusercontent.com/sangameshsk3712/ciphermesh/v0.2.0/install.sh
   ```

   Update both README commands to set `CIPHERMESH_SOURCE_REF=v0.2.0`, commit and merge/push that README-only change to `main`. Verify the tagged installer URL resolves to the reviewed script and the installed checkout is at tag `v0.2.0`. Do not replace the branch URL before the release tag exists.
