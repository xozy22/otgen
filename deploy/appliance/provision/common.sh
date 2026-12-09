#!/usr/bin/env bash
# Shared provisioning for otgen appliances (Debian 13 cloud image). Run as root inside the VM.
# Expects the otgen wheel at /tmp/otgen-<version>-py3-none-any.whl.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# on first boot cloud-init is still installing updates and holds the apt lock
if command -v cloud-init >/dev/null; then cloud-init status --wait >/dev/null || true; fi

apt-get update -q
apt-get install -y -q --no-install-recommends \
  python3 python3-venv iproute2 iputils-ping tcpdump qemu-guest-agent chrony ca-certificates curl
systemctl enable --now qemu-guest-agent chrony || true

python3 -m venv /opt/otgen
/opt/otgen/bin/pip install -q --upgrade pip
/opt/otgen/bin/pip install -q --upgrade /tmp/otgen-*-py3-none-any.whl
ln -sf /opt/otgen/bin/otgen /usr/local/bin/otgen
echo "otgen $(/opt/otgen/bin/python -c 'import otgen; print(otgen.__version__)') installed"
