#!/usr/bin/env bash
# Node appliance: install the agent as a systemd service and show the otgen console on tty1.
set -euo pipefail

install -d /var/lib/otgen-agent

cat >/etc/systemd/system/otgen-agent.service <<'EOF'
[Unit]
Description=otgen node agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=OTGEN_AGENT_DATA=/var/lib/otgen-agent
Environment=OTGEN_LOG_FORMAT=json
Environment=OTGEN_RUNTIME=netns
ExecStart=/usr/local/bin/otgen-agent serve
Restart=always
RestartSec=3
# Needs full privileges to create namespaces, macvlan interfaces and raw sockets.

[Install]
WantedBy=multi-user.target
EOF

# Replace the login prompt on tty1 with the otgen status console.
mkdir -p /etc/systemd/system/getty@tty1.service.d
cat >/etc/systemd/system/getty@tty1.service.d/otgen.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/usr/local/bin/otgen-agent console
StandardInput=tty
StandardOutput=tty
EOF

systemctl enable otgen-agent
echo "otgen node appliance ${OTGEN_VERSION}" >/etc/otgen-release
