#!/usr/bin/env bash
# otgen controller appliance: systemd service and a console banner with the setup URL.
set -euo pipefail
bash "$(dirname "$0")/common.sh"

install -d -m 700 /var/lib/otgen
# node download (Nodes - Add node): setup media and VMware disks; this wheel is handed to new nodes so their
# agent always matches the controller version
apt-get install -y -q --no-install-recommends genisoimage qemu-utils
install -d -m 755 /var/lib/otgen/packages
install -m 644 /tmp/otgen-*-py3-none-any.whl /var/lib/otgen/packages/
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
ExecStart=/opt/otgen/bin/otgen-controller
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat >/usr/local/bin/otgen-banner <<'EOF'
#!/usr/bin/env bash
ip=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)
fp=""
crt=/var/lib/otgen/tls/ca.crt
[ -f "$crt" ] || crt=/var/lib/otgen/tls/controller.crt
[ -f "$crt" ] && fp=$(openssl x509 -noout -fingerprint -sha256 -in "$crt" 2>/dev/null | cut -d= -f2)
cat >/etc/issue <<BANNER

  otgen controller
  ------------------------------------------------------------
  Open  https://${ip:-<this-host>}:8443  in a browser to finish setup.
  Controller CA SHA-256: ${fp:-(created on first start)}

BANNER
EOF
chmod +x /usr/local/bin/otgen-banner
cat >/etc/systemd/system/otgen-banner.service <<'EOF'
[Unit]
Description=otgen console banner
After=network-online.target otgen-controller.service

[Service]
Type=oneshot
ExecStartPre=/bin/sleep 5
ExecStart=/usr/local/bin/otgen-banner
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now otgen-controller
systemctl enable otgen-banner
sleep 6
/usr/local/bin/otgen-banner
systemctl is-active otgen-controller
