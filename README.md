<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo-light.svg" alt="otgen - OT Traffic Generator" width="360">
  </picture>
</p>

<p align="center">
  <b>Simulated OT/ICS devices, real protocols, verified firewall policies.</b><br>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-0f766e"></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-0f766e">
  <img alt="Web UI: React" src="https://img.shields.io/badge/web%20UI-React%20%2B%20TypeScript-0f766e">
</p>

otgen is a distributed traffic generator and **network-policy verification** platform for OT/ICS labs. It simulates
industrial devices (PLCs, HMIs, RTUs, IEDs, SCADA servers) that speak real OT protocols across your firewalls and
tunnels, and then checks whether the infrastructure behaves as intended - with the firewall's own log lines as evidence.

> Everything is operated in the browser. No config files, no CLI required.

> [!IMPORTANT]
> **otgen is an independent open-source project. It is not a Fortinet product** and is not developed, endorsed,
> supported or certified by Fortinet, Inc. or by any other vendor whose products or protocols it mentions (Siemens,
> Rockwell, Schneider Electric and others). The Fortinet integration only uses documented FortiOS interfaces (REST API,
> syslog). For support of Fortinet products, contact Fortinet - not the otgen project.

![Topology: controller, nodes, VLANs and the firewall that routes them](docs/images/topology.png)

## What it does

- **Controller + nodes.** A central controller manages node agents. Test traffic flows **directly between simulated
  devices on different nodes**, through the firewalls and tunnels under test. The controller never carries test traffic.
- **Real protocol stacks** (not replay): Modbus TCP, S7comm, OPC UA, EtherNet/IP, DNP3, IEC 60870-5-104, IEC 61850 MMS
  and GOOSE, PROFINET DCP, BACnet/IP, KNXnet/IP, Niagara Fox, Omron FINS, Mitsubishi MELSEC (MC/SLMP), GE SRTP,
  Phoenix Contact PC WORX, HART-IP, MQTT/Sparkplug, SNMP, HTTP, ICMP, plus throughput/MTU probes and protocol
  masquerading tests. New protocols are plugins.
- **Zero-config onboarding.** Nodes are discovered automatically (mDNS) and adopted with one click and a pairing code.
  Networks (VLANs, subnets, gateways) are detected and suggested. Node VMs for Proxmox are created with one command
  from the web UI.
- **Visual scenarios.** Drag device profiles onto a canvas, draw connections, pick a communication preset. The live view
  animates the traffic.
- **Verification.** Declare the expected outcome per connection (allow / block / per operation). Two-sided correlation
  (what the client sent vs. what the server saw) yields pass/fail verdicts, a zone x protocol **policy matrix**,
  assertions on latency and success rate, and HTML/JSON/JUnit/CSV reports.
- **Fortinet integration** (optional): correlate FortiGate logs with each flow (traffic, application control, IPS),
  preview and apply the matching FortiGate configuration (VLAN interfaces, policies, app control, IPS / virtual
  patching).
- **AI assistant access** (optional): an MCP server lets assistants such as Claude Code build scenarios, start runs
  and read results - switched on and secured in the web UI.
- **Secure by default.** The controller runs its own small CA; nodes, the CLI and browsers trust it once, and the
  certificate follows address changes by itself. Scope allowlists, rate caps and a global emergency stop are enforced
  on the controller and on every node.

## Screenshots

| | |
|---|---|
| ![Dashboard](docs/images/dashboard.png) | ![Scenario editor](docs/images/scenario-editor.png) |
| **Dashboard** - nodes, segments, runs at a glance | **Scenario editor** - devices per VLAN, connections with expected outcome |
| ![Run result](docs/images/run-result.png) | ![Policy matrix](docs/images/policy.png) |
| **Run result** - every connection verified, firewall evidence attached | **Policy** - what the firewall should allow between zones |
| ![Device library](docs/images/library.png) | ![Topology](docs/images/topology.png) |
| **Library** - 40+ device profiles from many vendors | **Topology** - the live infrastructure map |

## Install on Proxmox VE

Run this in the shell of your Proxmox host (as root):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/xozy22/otgen/main/deploy/proxmox/install.sh)"
```

A guided installer asks for storage, bridges, VM IDs and the controller address, then creates the controller VM and a
node template (5-20 minutes). Open the web UI it shows, finish the setup wizard, and add nodes with
*Nodes - Add node*. Details, requirements and unattended installation: [docs/INSTALL_PROXMOX.md](docs/INSTALL_PROXMOX.md).

## Quick start (development)

```bash
uv sync                               # Python backend
cd web && pnpm install && pnpm build  # web UI
uv run otgen-controller --no-tls      # http://localhost:8443  (finish the setup wizard)
uv run otgen-agent serve --controller http://localhost:8443   # a local dev node
```

Then open the URL, finish setup, adopt the node, create a scenario from a template and press Start.

## Other deployments

Besides the Proxmox installer, [deploy/appliance](deploy/appliance) builds portable qcow2 appliances (Packer) or the
VMs from your workstation over SSH, and [deploy/compose](deploy/compose) runs the controller with Docker Compose. Nodes
for other hypervisors are downloaded from the web UI (*Nodes - Add node*: qcow2 or VMDK plus a small setup image).

The [user guide](docs/USER_GUIDE.md) walks through setup, networks, scenarios, runs, the Fortinet integration, the
certificate and the AI assistant. The [architecture diagram](docs/diagrams/otgen-lab.html) shows a reference lab and
who talks to whom.

## Safety

otgen generates real industrial protocol traffic, including write and control operations. Run it only in labs and
networks you are authorised to test, never against production equipment without explicit approval. The safety settings
(allowed target networks, rate limits, dangerous operations) are there for a reason.

## Repository layout

| Path | Contents |
|------|----------|
| `src/otgen/core` | Shared models, plugin API, generators, identity, trust helpers |
| `src/otgen/controller` | FastAPI app, DB, orchestrator, verdict engine, node gateway, TLS/CA, reports |
| `src/otgen/agent` | Node agent: discovery, endpoint runtime, flow engine, metrics, captures |
| `src/otgen/plugins` | Protocol plugins |
| `src/otgen/integrations` | Fortinet / syslog |
| `src/otgen/cli` | `otgen` CLI and the local MCP server (optional) |
| `web/` | React + TypeScript web UI |
| `deploy/` | Docker, Compose, Proxmox appliance (Packer), Containerlab labs |
| `docs/` | User guide, design plan, architecture decisions, diagrams |
| `tests/` | Unit, plugin loopback, and controller + agent integration tests |

## Disclaimer

otgen is provided "as is", without warranty of any kind (see the [license](LICENSE)). It is a test tool, not a
security product: a passing run shows that the tested connections behaved as expected at that moment, it does not
certify a network, a firewall configuration or compliance with any standard (e.g. IEC 62443).

otgen is not a Fortinet product and is not affiliated with Fortinet, Inc. Fortinet, FortiGate, FortiOS, FortiGuard,
FortiAnalyzer and FortiNDR are trademarks of Fortinet, Inc. The same applies to every other vendor, product and
protocol name used in otgen, its device profiles and documentation: they belong to their owners and are used only to
describe interoperability. Device profiles are generic simulations; they do not reproduce any vendor's firmware.

When otgen changes a FortiGate configuration (only after you confirm the preview), it manages its own `otgen-*`
objects and the VLAN interfaces on the trunk port you choose (an existing interface with the same VLAN ID is taken
over), and it saves a full configuration backup first - still, use it on lab firewalls and review every change.

## License

otgen is released under the [MIT License](LICENSE). It builds on open-source packages under their own licenses - most
notably scapy (GPL-2.0-only) and asyncua / zeroconf (LGPL). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md),
including what to observe when you distribute otgen as a VM or container image.
