#!/usr/bin/env bash
# Builds the real binaries and passes traffic through them between two network
# namespaces. Building runs as the current user; only the test needs root.
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "the tunnel end-to-end test requires Linux" >&2
  exit 77
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

cargo build -p tunnel-core --bins
go test -c -tags=e2e -o target/tunnel-e2e.test ./internal/controller
sudo env \
  TUNNEL_CORE_BINARY="$repo_root/target/debug/tunnel-core" \
  TUNNEL_CLIENT_BINARY="$repo_root/target/debug/tunnel-client" \
  ./target/tunnel-e2e.test -test.run '^TestEncryptedTunnelBetweenNamespaces$' -test.v
