#!/usr/bin/env bash
set -euo pipefail

echo "Installing lab client tools and mesh agent..."

# Check if running as root for system-wide install
if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo) for system-wide installation."
  echo "Alternatively, set MESH_USER_MODE=1 for user-mode install."
fi

# Install Go if not present
if ! command -v go >/dev/null 2>&1; then
  echo "Installing Go..."
  GO_VERSION="1.23.4"
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tar.gz
  tar -xzf /tmp/go.tar.gz -C /usr/local
  export PATH=$PATH:/usr/local/go/bin
fi

# Install common tools
echo "Installing system tools..."
apt-get update -qq
apt-get install -y --no-install-recommends \
  curl wget git jq tmux vim nano tree htop \
  net-tools iproute2 dnsutils whois \
  proxychains4 \
  2>/dev/null || true

# Build mesh agent
echo "Building lab-mesh agent..."
cd "$(dirname "$0")/.."
if [ -d "mesh" ]; then
  cd mesh
  go build -o /usr/local/bin/lab-mesh .
  cd ..
fi

# Install systemd unit
if [ -f "systemd/lab-mesh.service" ]; then
  cp systemd/lab-mesh.service /etc/systemd/system/
  systemctl daemon-reload
fi

echo ""
echo "Done. Run 'lab-mesh status' to verify installation."
echo "To start sharing: lab-mesh gateway (on a machine with internet)"
echo "To use a gateway: lab-mesh client (on a machine without internet)"