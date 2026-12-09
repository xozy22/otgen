#!/usr/bin/env bash
# Create the otgen controller VM and node template on a Proxmox host from the qcow2 appliance images.
# This is the only shell step required to set up otgen.
set -euo pipefail

STORAGE="local-lvm"
BRIDGE="vmbr0"
CONTROLLER_IMAGE="otgen-controller.qcow2"
NODE_IMAGE="otgen-node.qcow2"
CONTROLLER_VMID="${CONTROLLER_VMID:-9000}"
NODE_TEMPLATE_VMID="${NODE_TEMPLATE_VMID:-9001}"

while [ $# -gt 0 ]; do
  case "$1" in
    --storage) STORAGE="$2"; shift 2;;
    --bridge) BRIDGE="$2"; shift 2;;
    --controller-image) CONTROLLER_IMAGE="$2"; shift 2;;
    --node-image) NODE_IMAGE="$2"; shift 2;;
    *) echo "Unknown option: $1"; exit 1;;
  esac
done

echo "Creating controller VM $CONTROLLER_VMID ..."
qm create "$CONTROLLER_VMID" --name otgen-controller --memory 4096 --cores 2 --cpu host \
  --net0 "virtio,bridge=$BRIDGE" --agent enabled=1 --ostype l26 --scsihw virtio-scsi-single
qm importdisk "$CONTROLLER_VMID" "$CONTROLLER_IMAGE" "$STORAGE"
qm set "$CONTROLLER_VMID" --scsi0 "$STORAGE:vm-$CONTROLLER_VMID-disk-0" --boot order=scsi0 \
  --ide2 "$STORAGE:cloudinit" --ipconfig0 ip=dhcp --serial0 socket --vga serial0
qm resize "$CONTROLLER_VMID" scsi0 40G

echo "Creating node template $NODE_TEMPLATE_VMID ..."
qm create "$NODE_TEMPLATE_VMID" --name otgen-node --memory 2048 --cores 2 --cpu host \
  --net0 "virtio,bridge=$BRIDGE" --agent enabled=1 --ostype l26 --scsihw virtio-scsi-single
qm importdisk "$NODE_TEMPLATE_VMID" "$NODE_IMAGE" "$STORAGE"
qm set "$NODE_TEMPLATE_VMID" --scsi0 "$STORAGE:vm-$NODE_TEMPLATE_VMID-disk-0" --boot order=scsi0 \
  --ide2 "$STORAGE:cloudinit" --ipconfig0 ip=dhcp --serial0 socket --vga serial0
qm resize "$NODE_TEMPLATE_VMID" scsi0 8G
qm template "$NODE_TEMPLATE_VMID"

echo
echo "Done. Start the controller:  qm start $CONTROLLER_VMID"
echo "Then clone the node template for each node (add a second NIC on your VLAN-aware test bridge)."
