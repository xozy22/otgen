#!/usr/bin/env bash
# otgen node appliance: agent service and the otgen status console on tty1.
# Optional: OTGEN_CONTROLLER_URL=https://<controller>:8443 (otherwise found automatically via mDNS).
set -euo pipefail
bash "$(dirname "$0")/common.sh"

install -d -m 700 /var/lib/otgen-agent
cat >/etc/systemd/system/otgen-agent.service <<EOF
[Unit]
Description=otgen node agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=OTGEN_AGENT_DATA=/var/lib/otgen-agent
Environment=OTGEN_LOG_FORMAT=json
Environment=OTGEN_RUNTIME=netns
${OTGEN_CONTROLLER_URL:+Environment=OTGEN_CONTROLLER_URL=$OTGEN_CONTROLLER_URL}
ExecStart=/opt/otgen/bin/otgen-agent serve
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# Show the otgen status console (pairing code, controller, status) instead of a login prompt on tty1.
mkdir -p /etc/systemd/system/getty@tty1.service.d
cat >/etc/systemd/system/getty@tty1.service.d/otgen.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/opt/otgen/bin/otgen-agent console
StandardInput=tty
StandardOutput=tty
Environment=OTGEN_AGENT_DATA=/var/lib/otgen-agent
EOF

# Clones must not share the node identity: remove it when the VM is turned into a template.
cat >/usr/local/bin/otgen-prepare-template <<'EOF'
#!/usr/bin/env bash
systemctl stop otgen-agent
rm -f /var/lib/otgen-agent/node.key /var/lib/otgen-agent/state.json /var/lib/otgen-agent/status.json
truncate -s 0 /etc/machine-id
cloud-init clean --logs --seed
echo "Ready to convert into a template."
EOF
chmod +x /usr/local/bin/otgen-prepare-template

systemctl daemon-reload
if [ -n "${OTGEN_TEMPLATE_BUILD:-}" ]; then
  # building a template: do not start the agent, or the build VM registers with the controller and lingers
  # there as a node waiting for adoption
  systemctl enable otgen-agent
else
  systemctl enable --now otgen-agent
  systemctl is-active otgen-agent
fi
