# otgen appliances for Proxmox VE / KVM

Two VMs on Proxmox: the **otgen-controller** and an **otgen-node** template that you clone for every node.
Both are the official Debian 13 cloud image plus otgen (Python 3.13), the QEMU guest agent and cloud-init.
They need no configuration file — everything else is done in the web UI.

## Easiest: the guided installer

Run `deploy/proxmox/install.sh` in the Proxmox shell - see [docs/INSTALL_PROXMOX.md](../../docs/INSTALL_PROXMOX.md).
It does what is described below without a workstation, SSH keys or a local build. The rest of this page is for
building from a source checkout.

## From a source checkout: build on your Proxmox host over SSH (verified on PVE 9.1)

From your workstation, with an SSH key for `root@<proxmox>` and the wheel built (`uv build --wheel`, web UI copied
to `src/otgen/controller/static`):

```bash
PVE=192.168.10.20 STORAGE=main BRIDGE=vmbr0 GATEWAY=192.168.10.1 CONTROLLER_VMID=1200 CONTROLLER_IP=192.168.10.210 TEMPLATE_VMID=1209 BUILD_IP=192.168.10.212 deploy/appliance/proxmox-build.sh
```

Nothing is installed on the Proxmox host; only VMs in the given VMID range are created (tagged `otgen`).
The Packer templates in `packer/` are an alternative for building portable qcow2 files on a separate KVM host.

## One-time import on the Proxmox host

Copy `import.sh` to the Proxmox host and run it once. It creates the controller VM and a node template from
the qcow2 files. This is the only shell step in the whole setup.

```bash
./import.sh --storage local-lvm --bridge vmbr0 --controller-image otgen-controller.qcow2 --node-image otgen-node.qcow2
```

## Controller

1. Start the controller VM. Its console prints `Open https://<ip>:8443 to finish setup`.
2. Open that URL and complete the 4-step wizard.

## Nodes

Add nodes from the controller: **Nodes → Add node**.

* **Proxmox VE:** enter node name, VM ID, disk storage and bridges. otgen creates a command for the Proxmox shell that
  downloads the node image and a small per-node setup disk straight from the controller (pinned to the controller's
  key, link valid for two hours), creates the VM and starts it. No ISO storage is needed.
* **Other hypervisors:** download the disk (qcow2, or VMDK for VMware) and the per-node setup ISO; attach the ISO as
  CD-ROM.
* **Clone a template:** cloning the `otgen-node` template still works; the node finds the controller via mDNS or its
  console (*"c — set controller address"*).

The setup data tells the node its name, management IP (or DHCP), the controller address and the controller's
certificate fingerprint, so it finds and trusts exactly this controller even where mDNS does not reach. On first boot
it installs the controller's agent version. The node then appears with a pairing code - compare it and click Adopt.

`proxmox-build.sh` puts the node image on the controller automatically. Otherwise an administrator uploads
`otgen-node.qcow2` once in the same dialog (tab *Node image*), or runs
`/opt/otgen/bin/python -m otgen.controller.appliance otgen-node.qcow2` on the controller.

Each node VM: **net0** on the management bridge (reaches the controller), **net1** on a **VLAN-aware bridge, no VLAN
tag** - the trunk to your firewall.

## Hypervisor settings (important for per-device MAC addresses)

otgen gives each simulated device its own MAC via macvlan. On Proxmox:

- Use a **VLAN-aware Linux bridge** for the test trunk; give the node VM that bridge on net1 **without** a VLAN tag.
- If the Proxmox firewall is enabled on the node's test NIC, turn off its **MAC filter** (Datacenter → the VM →
  Firewall → the NIC → uncheck "MAC filter"), or disable the firewall on that NIC.
- VirtIO network model with multiqueue gives the best packet rate.

If MAC spoofing is impossible, the node automatically falls back to **ipvlan** (shared MAC, own IPs).
