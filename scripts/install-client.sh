#!/usr/bin/env bash
set -euo pipefail

# Requires Bun (https://bun.sh). Install Bun first:
#   curl -fsSL https://bun.sh/install | bash

cd "$(dirname "$0")/.."
bun install
bun run build:bin
echo ""
echo "Binary built at ./lab"
echo "Move it onto your PATH, e.g.:"
echo "  sudo mv ./lab /usr/local/bin/lab"