#!/usr/bin/env bash
# Build the otgen controller VM and node template on a Proxmox VE host - from your workstation, over SSH.
#
# Uses the official Debian 13 cloud image (no Packer, nothing installed on the Proxmox host). Every VM is created
# in the VMID range you choose and tagged "otgen"; existing VMs are never touched.
#
# Prerequisites: SSH key login to root@<proxmox>, the otgen wheel in dist/ (uv build --wheel, with the web UI
# copied to src/otgen/controller/static first), and free IPs in the management network.
#
# Example:
#   PVE=192.168.10.20 STORAGE=main BRIDGE=vmbr0 GATEWAY=192.168.10.1 \
#   CONTROLLER_VMID=1200 CONTROLLER_IP=192.168.10.210 TEMPLATE_VMID=1209 BUILD_IP=192.168.10.212 \
#   deploy/appliance/proxmox-build.sh
#
# Afterwards clone the template for each node (Proxmox UI: right-click > Clone), give the clone an IP on the
# Cloud-Init tab and a second NIC (net1) on the bridge that carries your test VLANs, without a VLAN tag.
set -euo pipefail

: "${PVE:?Proxmox host}" "${STORAGE:?storage}" "${BRIDGE:?management bridge}" "${GATEWAY:?gateway}"
: "${CONTROLLER_VMID:=1200}" "${CONTROLLER_IP:?controller IP}" "${TEMPLATE_VMID:=1209}" "${BUILD_IP:?temporary IP}"
PREFIX="${PREFIX:-24}"
DNS="${DNS:-$GATEWAY}"
KEY="${KEY:-$HOME/.ssh/otgen_proxmox}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WHEEL="$(ls "$HERE"/../../dist/otgen-*-py3-none-any.whl | tail -n1)"
SSH=(ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new)
SCP=(scp -q -i "$KEY" -o StrictHostKeyChecking=accept-new)
IMAGE_URL=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2

pve() { "${SSH[@]}" "root@$PVE" "$@"; }

wait_ssh() {
  for _ in $(seq 1 60); do "${SSH[@]}" -o ConnectTimeout=3 "otgen@$1" true 2>/dev/null && return 0; sleep 5; done
  echo "VM at $1 did not come up" >&2; return 1
}

create_vm() {  # vmid name memory disk ip
  pve bash -s -- "$@" "$STORAGE" "$BRIDGE" "$GATEWAY" "$PREFIX" "$DNS" <<'EOF'
set -e
VMID=$1 NAME=$2 MEM=$3 DISK=$4 IP=$5 STORAGE=$6 BRIDGE=$7 GW=$8 PREFIX=$9 DNS=${10}
if qm status "$VMID" >/dev/null 2>&1; then echo "VMID $VMID exists - refusing to overwrite" >&2; exit 1; fi
qm create "$VMID" --name "$NAME" --memory "$MEM" --cores 2 --cpu host --net0 "virtio,bridge=$BRIDGE" \
  --agent enabled=1 --ostype l26 --scsihw virtio-scsi-single --serial0 socket --tags otgen
qm disk import "$VMID" /var/tmp/debian-13-genericcloud-amd64.qcow2 "$STORAGE" >/dev/null
qm set "$VMID" --scsi0 "$STORAGE:vm-$VMID-disk-0,discard=on" --boot order=scsi0 --ide2 "$STORAGE:cloudinit" \
  --ipconfig0 "ip=$IP/$PREFIX,gw=$GW" --nameserver "$DNS" --ciuser otgen --sshkeys /var/tmp/otgen_proxmox.pub >/dev/null
qm resize "$VMID" scsi0 "$DISK" >/dev/null
qm start "$VMID"
EOF
}

echo "==> Preparing the Proxmox host (image download, SSH key for the VMs)"
"${SCP[@]}" "$KEY.pub" "root@$PVE:/var/tmp/otgen_proxmox.pub"
pve "cd /var/tmp && [ -f debian-13-genericcloud-amd64.qcow2 ] || curl -fsSL -o debian-13-genericcloud-amd64.qcow2 $IMAGE_URL"

echo "==> Controller VM $CONTROLLER_VMID ($CONTROLLER_IP)"
create_vm "$CONTROLLER_VMID" otgen-controller 2048 20G "$CONTROLLER_IP"
pve qm set "$CONTROLLER_VMID" --vga serial0 >/dev/null
wait_ssh "$CONTROLLER_IP"
"${SCP[@]}" "$WHEEL" "$HERE/provision/common.sh" "$HERE/provision/controller.sh" "otgen@$CONTROLLER_IP:/tmp/"
"${SSH[@]}" "otgen@$CONTROLLER_IP" "sudo bash /tmp/controller.sh"

echo "==> Node template $TEMPLATE_VMID (built on $BUILD_IP)"
create_vm "$TEMPLATE_VMID" otgen-node-template 1536 8G "$BUILD_IP"
wait_ssh "$BUILD_IP"
"${SCP[@]}" "$WHEEL" "$HERE/provision/common.sh" "$HERE/provision/node.sh" "otgen@$BUILD_IP:/tmp/"
"${SSH[@]}" "otgen@$BUILD_IP" "sudo OTGEN_TEMPLATE_BUILD=1 bash /tmp/node.sh && sudo /usr/local/bin/otgen-prepare-template && sudo shutdown -h now" || true
pve bash -s -- "$TEMPLATE_VMID" <<'EOF'
for _ in $(seq 1 60); do qm status "$1" | grep -q stopped && break; sleep 2; done
qm set "$1" --delete ipconfig0 >/dev/null
qm template "$1"
EOF

echo "==> Offering the node image on the controller (Nodes - Add node)"
SRC=$(pve pvesm path "$STORAGE:base-$TEMPLATE_VMID-disk-0")
pve "[ -e $SRC ] || lvchange -ay -K ${SRC#/dev/}; qemu-img convert -c -O qcow2 $SRC /var/tmp/otgen-node.qcow2"
pve "cat /var/tmp/otgen-node.qcow2" | "${SSH[@]}" "otgen@$CONTROLLER_IP" "cat >/tmp/otgen-node.qcow2"
"${SSH[@]}" "otgen@$CONTROLLER_IP" "sudo /opt/otgen/bin/python -m otgen.controller.appliance /tmp/otgen-node.qcow2 --data-dir /var/lib/otgen && rm -f /tmp/otgen-node.qcow2"
pve rm -f /var/tmp/otgen-node.qcow2

echo
echo "Done. Open https://$CONTROLLER_IP:8443 to finish setup, then add nodes on the Nodes page (Add node)."
