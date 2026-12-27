#!/usr/bin/env bash
set -euo pipefail

client="auto"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --client)
      [[ $# -ge 2 ]] || { echo "Usage: install.sh [--client auto|claude|cursor|both]" >&2; exit 2; }
      client="$2"
      shift 2
      ;;
    *)
      echo "Usage: install.sh [--client auto|claude|cursor|both]" >&2
      exit 2
      ;;
  esac
done

case "$client" in
  auto|claude|cursor|both) ;;
  *) echo "Invalid client: $client (choose auto, claude, cursor, or both)" >&2; exit 2 ;;
esac

case "$(uname -s)" in
  Darwin)
    claude_config="$HOME/Library/Application Support/Claude/claude_desktop_config.json"
    ;;
  Linux)
    claude_config="${XDG_CONFIG_HOME:-$HOME/.config}/Claude/claude_desktop_config.json"
    ;;
  *)
    echo "The installer supports macOS and Linux." >&2
    exit 1
    ;;
esac

command -v cargo >/dev/null || { echo "Install Rust and Cargo first: https://rustup.rs" >&2; exit 1; }
command -v git >/dev/null || { echo "Git is required." >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required to safely merge client configuration." >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required." >&2; exit 1; }

config_home="${XDG_CONFIG_HOME:-$HOME/.config}"
data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
source_dir="$data_home/ciphermesh/source"
data_dir="$data_home/ciphermesh"
binary="$source_dir/target/release/zkpcp-daemon"
token_file="$config_home/ciphermesh/client_tokens.json"
source_ref="${CIPHERMESH_SOURCE_REF:-v0.2.0}"

if [[ "$source_ref" == -* ]] || ! git check-ref-format "refs/ciphermesh/$source_ref"; then
  echo "Invalid CIPHERMESH_SOURCE_REF: $source_ref" >&2
  exit 2
fi

mkdir -p "$data_home" "$config_home/ciphermesh"

if [[ ! -d "$source_dir/.git" ]]; then
  mkdir -p "$source_dir"
  git clone --depth 1 --branch "$source_ref" https://github.com/sangameshsk3712/ciphermesh.git "$source_dir"
else
  if [[ -n "$(git -C "$source_dir" status --porcelain)" ]]; then
    echo "Source checkout has local modifications: $source_dir" >&2
    exit 1
  fi
  git -C "$source_dir" fetch --depth 1 origin "$source_ref"
  git -C "$source_dir" checkout --detach FETCH_HEAD
fi

echo "Building CipherMesh..."
cargo build --release --manifest-path "$source_dir/Cargo.toml"
chmod 700 "$config_home/ciphermesh"

python3 - "$client" "$token_file" "$claude_config" "$HOME/.cursor/mcp.json" "$source_dir/client_bridge.py" <<'PY'
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

mode, token_path, claude_path, cursor_path, bridge_path = sys.argv[1:]
paths = {"claude": Path(claude_path), "cursor": Path(cursor_path)}

if mode == "auto":
    selected = [name for name, path in paths.items() if path.parent.is_dir() or path.exists()]
    if not selected:
        raise SystemExit("No Claude Desktop or Cursor config directory found. Re-run with --client claude, --client cursor, or --client both.")
elif mode == "both":
    selected = list(paths)
else:
    selected = [mode]

token_file = Path(token_path)
try:
    tokens = json.loads(token_file.read_text())
except FileNotFoundError:
    tokens = {}
except (json.JSONDecodeError, OSError) as error:
    raise SystemExit(f"Cannot read {token_file}: {error}")
if not isinstance(tokens, dict):
    raise SystemExit(f"Invalid token file: {token_file}")

for client in selected:
    client_id = client + ("_desktop" if client == "claude" else "_ide")
    if not isinstance(tokens.get(client_id), str) or not tokens[client_id]:
        tokens[client_id] = "cm_" + secrets.token_urlsafe(32)

token_file.parent.mkdir(parents=True, exist_ok=True)
fd, temp_name = tempfile.mkstemp(prefix=".ciphermesh-tokens-", dir=token_file.parent)
try:
    with os.fdopen(fd, "w") as output:
        json.dump(tokens, output, indent=2)
        output.write("\n")
    os.chmod(temp_name, 0o600)
    os.replace(temp_name, token_file)
finally:
    if os.path.exists(temp_name):
        os.unlink(temp_name)

for client in selected:
    client_id = client + ("_desktop" if client == "claude" else "_ide")
    config_path = paths[client]
    try:
        config = json.loads(config_path.read_text()) if config_path.exists() else {}
    except (json.JSONDecodeError, OSError) as error:
        raise SystemExit(f"Cannot read {config_path}: {error}")
    if not isinstance(config, dict):
        raise SystemExit(f"Expected a JSON object in {config_path}")
    servers = config.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise SystemExit(f"Expected mcpServers to be a JSON object in {config_path}")
    if client == "claude":
        servers["ciphermesh"] = {
            "command": "python3",
            "args": [bridge_path, "--client-id", client_id],
            "env": {"CIPHERMESH_TOKEN": tokens[client_id]},
        }
    else:
        servers["ciphermesh"] = {
            "url": "http://127.0.0.1:8765/mcp",
            "headers": {
                "X-MCP-Client-Id": client_id,
                "Authorization": "Bearer " + tokens[client_id],
            },
        }
    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".ciphermesh-config-", dir=config_path.parent)
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(config, output, indent=2)
            output.write("\n")
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, config_path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    print(f"Configured {client.title()}: {config_path}")
PY

if curl --silent --fail http://127.0.0.1:8765/health >/dev/null; then
  echo "A CipherMesh daemon is already listening on port 8765; checking its client credentials..."
  python3 - "$token_file" "$client" "$claude_config" "$HOME/.cursor/mcp.json" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

token_path, mode, claude_path, cursor_path = sys.argv[1:]
tokens = json.loads(Path(token_path).read_text())
paths = {"claude": Path(claude_path), "cursor": Path(cursor_path)}
if mode == "auto":
    selected = [name for name, path in paths.items() if path.exists()]
elif mode == "both":
    selected = list(paths)
else:
    selected = [mode]
for name in selected:
    client_id = name + ("_desktop" if name == "claude" else "_ide")
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    result = subprocess.run([
        "curl", "--silent", "--show-error", "--fail", "-X", "POST",
        "http://127.0.0.1:8765/mcp", "-H", "Content-Type: application/json",
        "-H", "X-MCP-Client-Id: " + client_id,
        "-H", "Authorization: Bearer " + tokens[client_id], "-d", request,
    ], capture_output=True, text=True)
    if result.returncode:
        raise SystemExit("The running daemon has different client credentials. Stop it and rerun the installer.")
print("Existing daemon credentials are ready.")
PY
else
  echo "Starting the local daemon..."
  nohup env \
    ZKPCP_DB_PATH="$data_dir/ciphermesh_vault.db" \
    CIPHERMESH_TOKEN_FILE="$token_file" \
    "$binary" >"$data_dir/daemon.log" 2>&1 </dev/null &
  ready=0
  for _ in $(seq 1 30); do
    if curl --silent --fail http://127.0.0.1:8765/health >/dev/null; then
      ready=1
      break
    fi
    sleep 1
  done
  if [[ "$ready" != 1 ]]; then
    echo "CipherMesh did not start. Check $data_dir/daemon.log" >&2
    exit 1
  fi
fi

echo "CipherMesh is ready."
echo "Dashboard: http://127.0.0.1:8765/"
echo "Restart Claude Desktop or Cursor to connect."
