# otgen User Guide

Everything below is done in the web UI. Nothing needs a configuration file or a terminal (except the one-time
Proxmox import, see [deploy/appliance](../deploy/appliance/README.md)).

## 1. First start

On Proxmox VE, the guided installer creates the controller VM and a node template with one command in the Proxmox
shell - see [INSTALL_PROXMOX.md](INSTALL_PROXMOX.md). Then:

1. Start the controller VM. Its console shows `Open https://<ip>:8443 to finish setup`.
2. The browser warns about the certificate: it comes from the controller's own CA, which your computer does not know
   yet. Compare the CA fingerprint shown on the VM console, then continue. To get rid of the warning for good, import
   the CA (*Settings → Certificate*, see chapter 11).
3. The setup wizard asks for four things: admin account, controller address (pre-filled), node discovery, and safety
   limits (which networks otgen may send traffic to). All can be changed later under **Settings**.
4. The dashboard shows a **Getting started** checklist. Follow it from left to right.

## 2. Adding nodes

1. Clone the `otgen-node` template in Proxmox. NIC 1 on the management bridge, NIC 2 on a **VLAN-aware bridge
   without a VLAN tag** (the trunk to your FortiGate).
2. Start the clone. Within seconds a banner appears on **Nodes**: *New node discovered*.
3. Click **Adopt**, compare the pairing code with the node's console, give the node a name.
4. If the node is in another routed network where discovery does not reach, choose *c — set controller address* on
   its console.

On the node page, mark the trunk interface as **Test traffic** (the appliance does this automatically for interfaces
without an IP address).

## 3. Networks

- On the node page click **Detect networks**. otgen listens on the trunk for 20 s (VLAN tags, ARP, DHCP, LLDP).
- **Networks** then shows *Detected networks* with VLAN, subnet and a gateway guess (a Fortinet MAC is recognised as
  the likely FortiGate interface). Click **Add segment**.
- Or add a segment by hand: name, network (CIDR), gateway (the firewall interface), VLAN ID, optional address pool,
  and which node interface reaches it.
- Group segments into **zones** (e.g. *Cell 1*, *Level 3 Operations*, *DMZ*). Results are summarised per zone pair.
- **Self-test** places a probe in every segment and pings the gateway — it finds VLAN or bridge mistakes before a test.

## 4. Building a scenario

- **Scenarios → New scenario.** Start from a template (fastest) and map its segments to yours, or start blank.
- Drag device profiles from the left palette onto the canvas. IP address, vendor MAC and node are assigned
  automatically; override them in the right panel if needed.
- Connect two devices by dragging from the right edge of one to another. Pick the protocol (only protocols the target
  offers are listed), a communication pattern and the **expected result**.
- The editor checks the scenario continuously. A red badge means something must be fixed; the message says how.
- Changes are saved automatically. **Version history** restores any earlier state.
- **⋯ → Add many devices** creates dozens of devices at once.

### Protocols and device profiles

| Area | Protocols (port) | Device profiles |
|------|------------------|-----------------|
| PLCs | Modbus TCP (502), S7comm (102), OPC UA (4840), EtherNet/IP (44818), Omron FINS (UDP 9600), Mitsubishi MELSEC MC/SLMP (5007), GE SRTP (18245), Phoenix Contact PC WORX (1962) | Siemens S7-1500/S7-1200/S7-300, Schneider M580, Rockwell ControlLogix/CompactLogix, Beckhoff CX9020, Omron CJ2M/NX1P2, Mitsubishi iQ-R/FX5U, Emerson (GE) RX3i, Phoenix Contact PLCnext/ILC 191 |
| Energy | IEC 61850 MMS (102) and GOOSE, IEC 60870-5-104 (2404), DNP3 (20000) | Siemens SIPROTEC 5, ABB REF615, SEL-751, SEL-3530 RTAC, Siemens SICAM A8000, Hitachi Energy RTU560, station HMI |
| Process | HART-IP (5094) | Emerson Rosemount transmitter, Endress+Hauser Fieldgate |
| Buildings | BACnet/IP (UDP 47808), KNXnet/IP (UDP 3671), Niagara Fox (1911) | BACnet controller, KNX IP router, Tridium JACE 8000 |

Every operation belongs to a category (read, write, control, engineering, ...), which the policy and the FortiGate
configuration use. Notes:

- **S7 and IEC 61850 MMS both use TCP 102.** One device cannot offer both; a policy matrix tests them separately.
- **KNXnet/IP**: the FortiGate recognises discovery and connection checks, but group reads and writes travel in the
  same tunnelling request - application control can only allow or block KNX group traffic as a whole.
- **Niagara Fox** is recognised by the FortiGate only as a protocol, **PC WORX** not at all: for these the firewall
  can filter by port, not by operation.

### Expected results
| Setting | Meaning |
|---------|---------|
| Should be allowed | Requests reach the target and responses come back |
| Should be blocked | Dropped or rejected — either passes |
| Dropped / Rejected | Specifically silent drop or TCP reset / ICMP unreachable |
| Per operation type | e.g. allow *Read*, block *Write* (DPI / application control) |
| Measurement limits | e.g. p95 latency < 20 ms, success rate ≥ 99 % |

## 5. Running

- Press **Start** (choose a duration or *until stopped*). The live view animates every connection: green = working,
  amber = partly failing, red = failing. Edge labels show the current latency.
- **Capture** records packets of one device as a pcap (opens in Wireshark).
- **Stop** ends the run. otgen then evaluates every connection:
  - *Allowed*, *Dropped*, *Rejected*, *Partially blocked* (e.g. writes blocked by DPI while reads pass),
  - *Return path blocked* (the target received the request, but the answer never came back),
  - *Allowed (NAT)* (the target saw a different source address).
- **Report** offers HTML (print to PDF), JSON, JUnit XML (for CI) and CSV.
- **Runs → Compare** shows what changed between two runs, e.g. before and after a firewall change.

The red **Emergency stop** button at the top stops all traffic on all nodes immediately.

## 6. Policy matrix

**Policy** holds what your firewalls *should* allow between zones. Click a cell to cycle *allow / block*; add detailed
rules per protocol and operation type. Then:
- **Generate matrix test** builds a scenario that tests every segment pair with every chosen protocol (read and write).
- In a scenario, **⋯ → Apply policy expectations** sets the expected result of every connection from the policy.
- With a FortiGate integration, **⋯ → Apply FortiGate policy** reads the real rule base and sets expectations including
  the policy ID each connection should match.

## 7. Replaying recorded traffic

**Library → PCAP replay**: upload a capture (or use *Add to replay library* on a capture taken by otgen). otgen lists
the TCP conversations; **Create device profile** turns one into a device. Place it in a scenario and connect a client
with the *PCAP replay* protocol. The conversation is replayed over real TCP sockets, so firewalls and DPI see a genuine
session — useful for S7comm-plus engineering traffic or proprietary protocols.

## 8. Fortinet integration (optional)

**Integrations → Add integration**:
- **FortiGate:** address, HTTPS port and an API token of a **read-only** REST API administrator. *Test* shows model,
  FortiOS version, policy count and IPsec tunnels.
- **Logs:** point FortiGate or FortiAnalyzer syslog at the controller (port shown on the page, UDP and TCP).
  Logs are matched to the running connections automatically and appear as evidence in the results (matched policy,
  application control, IPS).
- **FortiNDR:** send detections via syslog (CEF).

## 9. Scheduling and notifications

- **Schedules** run a scenario automatically (e.g. every night at 02:00) — a regression test for your rule base.
- **Settings → Notifications** sends Teams, Slack or webhook messages when a run completes or fails.

## 10. Layer-2 protocols

PROFINET DCP and IEC 61850 GOOSE are Ethernet protocols without IP. They work between devices in the same segment and
across switches and transparent/virtual-wire firewalls, but **not** across routed firewall interfaces or L3 tunnels.
They need the Linux node appliance.

## 11. Updates and resilience

- **Updating the controller** keeps all data: the database schema is migrated automatically on start.
  Take a backup first (*Settings → Backup*) as a precaution.
- **Updating nodes:** *Nodes → node → ⋯ → Update agent*.
- **A node restarts or crashes during a run:** when it reconnects, the controller re-creates its devices and the
  traffic continues (it retries a few times if the first attempt fails). The outage is visible in the results.
- **The controller restarts during a run:** nodes keep generating traffic on their own; after the restart the run
  is still listed as running and can be stopped and evaluated normally.
- A scenario can only run once at a time. Starting it again while it runs shows a clear message.

### The controller certificate

The controller has its own small certificate authority (CA). Its HTTPS certificate is issued by that CA and names the
host name, every address of the controller and the address set in *Settings → General*. When the address changes
(new IP, DHCP), the controller issues a new certificate by itself and serves it at once - nodes, the CLI and AI
assistants trust the CA, so nothing has to be done on them.

*Settings → Certificate* shows the names, the expiry and the CA fingerprint, and offers the CA for download
(`otgen-ca.crt`): import it into the *Trusted Root Certification Authorities* store of your computer and the browser
stops warning; set `NODE_EXTRA_CA_CERTS` to it for Claude Code.

**Upgrading from a version with a self-signed certificate:** nodes pinned the old certificate. The controller keeps
serving it until every adopted node has learned the CA over its trusted connection (update the node agents first),
then switches by itself. *Settings → Certificate* shows which nodes are ready; an administrator can also switch
earlier - a node that did not learn the CA then needs *Reset controller trust* on its console. The CLI learns the CA
on its next command; a CLI that was not used before the switch needs `otgen login` again.

## 12. Working with an AI assistant (MCP)

otgen includes an MCP server, so an assistant such as Claude Code can build scenarios, start runs and read the
results for you. It is **off** until an administrator turns it on under *Settings → AI assistant*. There you choose
how the assistant signs in:

| Sign-in | What the assistant sends | Rights |
|---------|--------------------------|--------|
| User name and password (default) | `Authorization: Basic …` of an otgen user | that user's role |
| API token | `Authorization: Bearer <token>` (*Settings → Account & tokens*) | the token's role |
| No authentication | nothing - lab networks only | the role chosen there (viewer, operator or engineer) |

The same page shows the ready-to-copy `claude mcp add …` command and `.mcp.json` entry for the controller's endpoint
`https://<controller>:8443/mcp`. Use a dedicated user or token for the assistant: Claude Code keeps it in its
configuration file, and you can revoke it on its own. Everything the assistant changes appears in the audit log under
that user (or as `ai-assistant (no sign-in)`).

Claude Code checks the controller certificate: download the controller's CA (*Settings → Certificate*) and set
`NODE_EXTRA_CA_CERTS` to the file before starting Claude Code. Alternatively use the **local server**:

1. Log in once from the project folder: `uv run otgen login https://<controller>:8443` (compare the CA fingerprint it
   shows with *Settings → Certificate*; the API token is entered hidden and stored in `~/.otgen/cli.json`).
2. The project's `.mcp.json` starts the server (`uv run otgen-mcp`). Claude Code asks once whether to enable it.
   It also stops working when the AI assistant access is turned off in the web UI.

The assistant can read nodes, segments, policy, scenarios and results, create and change scenarios, start, wait for
and stop runs, run the self-test and preview the firewall configuration. It cannot apply firewall changes (you do
that under *Integrations → Configure firewall…* after reading the preview), and it cannot manage users, tokens,
backups or settings. Credentials are never shown in a tool result; the local server sends the token only to a
controller whose certificate comes from the CA confirmed at login.

## 13. Troubleshooting

**Doctor** checks nodes, segments, clocks and disk space and explains every finding. Common cases:

| Symptom | Fix |
|---------|-----|
| Node stays "Searching for the controller" | Different subnet: set the controller address on the node console |
| Self-test: no reply from gateway | Wrong VLAN ID, bridge not VLAN-aware, VLAN tag set on the VM NIC, or the firewall interface does not answer ping |
| Devices work on one node but not across nodes | Proxmox firewall MAC filter on the test NIC — disable it, or set the attachment mode to ipvlan |
| *Partially blocked* where *allowed* was expected | Application control / IPS on the firewall policy blocks some operations — check the evidence column |
