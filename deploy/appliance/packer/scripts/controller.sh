#!/usr/bin/env bash
# Controller appliance: run the controller as a systemd service and print the setup URL on the console.
set -euo pipefail

install -d /var/lib/otgen

cat >/etc/systemd/system/otgen-controller.service <<'EOF'
[Unit]
Description=otgen controller
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=OTGEN_DATA=/var/lib/otgen
Environment=OTGEN_LOG_FORMAT=json
Environment=OTGEN_PORT=8443
ExecStart=/usr/local/bin/otgen-controller
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# Show the setup URL on the VM console (issue banner updated at boot).
cat >/usr/local/bin/otgen-banner <<'EOF'
#!/usr/bin/env bash
ip=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)
cat >/etc/issue <<BANNER

  otgen controller ${OTGEN_VERSION:-}
  --------------------------------------------------
  Open  https://${ip:-<this-host>}:8443  to finish setup.

BANNER
EOF
chmod +x /usr/local/bin/otgen-banner

cat >/etc/systemd/system/otgen-banner.service <<'EOF'
[Unit]
Description=otgen console banner
After=network-online.target otgen-controller.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/otgen-banner
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl enable otgen-controller otgen-banner
echo "otgen controller appliance ${OTGEN_VERSION}" >/etc/otgen-release
