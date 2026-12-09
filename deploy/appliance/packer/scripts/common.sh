#!/usr/bin/env bash
# Base provisioning shared by the controller and node appliances.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg python3 python3-venv python3-pip \
  iproute2 iputils-ping tcpdump qemu-guest-agent chrony avahi-daemon

# uv for a fast, self-contained install of the otgen package
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"

cd /opt/otgen-src
uv pip install --system --no-cache .

systemctl enable qemu-guest-agent chrony avahi-daemon
