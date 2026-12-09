# Installing otgen on Proxmox VE

One command in the shell of your Proxmox host starts a guided installer. It creates the **otgen controller VM**
(web UI) and an **otgen node template**, and afterwards you add nodes from the web UI. Nothing is installed on the
Proxmox host itself; the installer only creates VMs tagged `otgen` and never touches existing VMs.

> otgen is an independent open-source project (MIT). It is not a Fortinet product.

## Before you start

| You need | Why |
|----------|-----|
| Proxmox VE 8 or 9, shell access as `root` | the installer runs in the Proxmox shell (*Datacenter - your node - Shell*) |
| Internet access from the Proxmox host and the new VMs during setup | Debian 13 cloud image, Debian packages, Python packages, the otgen release from GitHub |
| ~3.5 GB free RAM and ~30 GB on a VM storage | controller 2 GB / 20 GB; node template build 1.5 GB / 8 GB (temporarily) |
| A **management bridge** (usually `vmbr0`) | your browser and all nodes reach the controller here |
| A **VLAN-aware bridge** towards the firewall under test (optional now, needed for tests) | nodes put the simulated devices into your test VLANs on this trunk |
| One free IP address for the controller (or DHCP) | a fixed address is recommended |

### The test network (trunk)

otgen nodes get a second network card on a bridge that carries your test VLANs as a trunk to the firewall:

- Linux bridge: *System - Network - the bridge - Edit - tick* **VLAN aware** *- Apply Configuration*.
  Open vSwitch bridges always carry VLANs.
- The node's NIC on that bridge has **no VLAN tag** - otgen tags each simulated device itself.
- If the Proxmox firewall is enabled for the node VMs, untick **MAC filter** on the test NIC: every simulated device
  has its own MAC address.

## Installation

In the Proxmox shell:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/xozy22/otgen/main/deploy/proxmox/install.sh)"
```

The installer guides you through seven steps. Every step shows what was detected on your host and suggests a value.
Nothing is created before you confirm the summary; *Cancel* stops at any time.

| Step | What you choose | Suggested |
|------|-----------------|-----------|
| Welcome | what will be created | - |
| 1 Storage | where the VM disks go (lists active storages with free space) | first storage |
| 2 Management network | bridge of the controller (shows each bridge's address) | `vmbr0` |
| 3 Test network | trunk bridge for the nodes, marked *VLAN-aware - suitable*; warns if it is not VLAN-aware | *decide later* |
| 4 VM IDs | controller VM ID; whether to build the node template, and its VM ID | next free IDs |
| 5 Controller address | static (IP/prefix, gateway, DNS) or DHCP; warns if the address answers to ping | static |
| 6 Template build VM | DHCP or a second free address for the temporary build VM (only with a static controller) | DHCP |
| 7 SSH access | allow SSH for user `otgen` with the keys that may log in to this Proxmox host (optional) | yes |
| Summary | check everything, then *Install* | - |

Then the installer shows its progress with what the VM is doing right now:

```
Downloads
  ✔ otgen v0.1.0 (otgen-0.1.0-py3-none-any.whl)
  ✔ Debian 13 cloud image

Node template (VM 1206)
  ✔ Build VM created and started
  ⠹ Building the node template (4:12 - installing packages and otgen)
```

It takes about 5-20 minutes, depending on your internet connection (Debian updates and Python packages). At the end you get the web UI address
and the fingerprint of the controller's CA:

```
  otgen is ready.

  Web UI         https://192.168.10.210:8443
  CA fingerprint 67:E4:D4:00:...
```

### What the installer does

1. Downloads the official Debian 13 cloud image (cached for two weeks in `/var/tmp/otgen-install`) and the otgen
   wheel of the latest GitHub release.
2. **Node template:** creates a temporary VM from the Debian image with a small setup disk (cloud-init). The VM
   installs the otgen agent, removes its identity and shuts down. The installer turns it into the template
   `otgen-node-template` (with the test NIC, if chosen) and packs its disk as the node image.
3. **Controller:** creates the VM `otgen-controller` (starts on boot) with its setup disk and the node image attached
   (as a tar archive on an extra disk).
   The VM installs otgen, starts the controller and stores the node image for *Nodes - Add node*.
4. Removes the setup disks again and checks that the web UI answers.

## After the installation

1. Open the web UI. The browser warns once about the certificate: it comes from the controller's own CA. Compare the
   fingerprint, then continue - or import the CA (*Settings - Certificate*) so the warning disappears for good.
2. Finish the setup wizard: administrator account, safety limits (which networks otgen may send traffic to).
3. **Nodes - Add node - Proxmox VE:** enter a name, VM ID, storage and the bridges. otgen creates one command for the
   Proxmox shell that builds the node VM from the stored image. The node appears with a pairing code - compare it
   with the node console and click *Adopt*. Alternatively clone `otgen-node-template` in Proxmox.
4. **Networks:** add your VLANs/segments (or accept the detected ones) and attach them to the nodes.
5. **Scenarios:** create one from a template and press *Start*.

See the [user guide](USER_GUIDE.md) for everything else.

## Unattended installation

Set `OTGEN_YES=1` and the values as environment variables; anything left out gets the suggested default.

```bash
OTGEN_YES=1 OTGEN_STORAGE=local-lvm OTGEN_BRIDGE=vmbr0 OTGEN_TRUNK_BRIDGE=vmbr11 \
OTGEN_VMID=1200 OTGEN_TEMPLATE_VMID=1209 \
OTGEN_IP=192.168.10.210/24 OTGEN_GATEWAY=192.168.10.1 OTGEN_DNS=192.168.10.1 OTGEN_BUILD_IP=dhcp \
bash -c "$(curl -fsSL https://raw.githubusercontent.com/xozy22/otgen/main/deploy/proxmox/install.sh)"
```

| Variable | Meaning | Default |
|----------|---------|---------|
| `OTGEN_STORAGE` | storage for the VM disks | first active storage |
| `OTGEN_BRIDGE` | management bridge | `vmbr0` |
| `OTGEN_TRUNK_BRIDGE` | test trunk bridge for the node template, or `none` | `none` |
| `OTGEN_VMID` / `OTGEN_TEMPLATE_VMID` | VM IDs | next free IDs |
| `OTGEN_IP` | controller address as `IP/prefix`, or `dhcp` | `dhcp` |
| `OTGEN_GATEWAY`, `OTGEN_DNS` | gateway and DNS (comma-separated) for static addresses | the host's default gateway |
| `OTGEN_BUILD_IP` | address of the temporary template build VM, or `dhcp` | `dhcp` |
| `OTGEN_NODE_TEMPLATE` | `no` skips the node template | `yes` |
| `OTGEN_SSH_KEYS` | `no` installs no SSH keys | `yes` |
| `OTGEN_VERSION` | release tag to install, e.g. `v0.1.0` | `latest` |
| `OTGEN_DRY_RUN` | `1`: check and prepare everything, create no VM | - |

## Troubleshooting

| Symptom | What to do |
|---------|------------|
| *No internet access from this host* | The installer needs github.com, the Debian mirrors and PyPI. Check DNS and proxy settings of the Proxmox host. |
| The template build or controller setup does not finish | Open the VM console in Proxmox, or run `qm guest exec <vmid> -- tail -n 40 /var/lib/otgen-install/install.log`. Common causes: no DHCP on the bridge, wrong gateway, no internet from the VM. |
| The browser cannot reach the web UI | Check that your PC reaches the controller address (same network or routed), and that port 8443 is not blocked. |
| Nodes cannot reach simulated devices in VLANs | The test bridge is not VLAN-aware, the node NIC has a VLAN tag, or the Proxmox firewall's MAC filter is on. See *The test network* above. |

Everything the installer did is logged in `/var/tmp/otgen-install/install.log` on the Proxmox host.

### Starting over

The installer refuses to overwrite VMs. To remove an installation, delete the two VMs in Proxmox (or
`qm destroy <controller-vmid>` and `qm destroy <template-vmid>`), then run the installer again.

## Updating

New otgen versions are published as GitHub releases. Until the web UI offers updates, update the controller in its
shell (`/opt/otgen/bin/pip install --upgrade <wheel>` and `systemctl restart otgen-controller`, then copy the wheel to
`/var/lib/otgen/packages/` so new nodes get the same version) and the nodes with *Nodes - node - Update agent*.
