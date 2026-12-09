# OT Traffic Generator (`otgen`) — Project Plan

> Working title: **OT Traffic Generator**, short name and CLI/package prefix **`otgen`**.
> Language policy: **everything is English** — code, comments, identifiers, log messages, UI texts, API, docs, commit messages.

---

## Table of Contents

1. [Vision and Goals](#1-vision-and-goals)
2. [Terminology](#2-terminology)
3. [Architecture Overview](#3-architecture-overview)
4. [Controller](#4-controller)
5. [Node Agent](#5-node-agent)
6. [Endpoint Runtime and Network Placement](#6-endpoint-runtime-and-network-placement)
7. [Protocol Plugin Framework](#7-protocol-plugin-framework)
8. [Protocol Coverage](#8-protocol-coverage)
9. [Traffic Modeling](#9-traffic-modeling)
10. [Test Cases, Verification and Verdicts](#10-test-cases-verification-and-verdicts)
11. [Anomaly and Attack Library](#11-anomaly-and-attack-library)
12. [Measurements, Logging and Packet Capture](#12-measurements-logging-and-packet-capture)
13. [Web UI](#13-web-ui)
14. [API, CLI and Automation](#14-api-cli-and-automation)
15. [Security of the Tool Itself and Safety Guardrails](#15-security-of-the-tool-itself-and-safety-guardrails)
16. [Data Model](#16-data-model)
17. [Technology Stack](#17-technology-stack)
18. [Repository Structure](#18-repository-structure)
19. [Deployment](#19-deployment)
20. [Quality Assurance](#20-quality-assurance)
21. [Roadmap](#21-roadmap)
22. [Risks and Open Questions](#22-risks-and-open-questions)
23. [Conventions](#23-conventions)

---

> **Implementation status (2026-12-07):** Phases 0–4 largely built and tested. Working: controller
> (FastAPI, SQLite/Postgres, setup wizard, mTLS-free WS gateway with Ed25519 node auth + pairing-code
> adoption, orchestrator with reconcile/recovery, verdict engine, policy matrix + generator, reports
> HTML/JSON/JUnit/CSV, scheduler, notifications, backup, Fortinet integration incl. syslog parser and
> read-only REST policy model); node agent (auto-discovery via mDNS, netns/local runtime, macvlan/VLAN,
> per-endpoint engine, metrics, captures, self-test); 12 protocol plugins (ICMP, Modbus, S7comm, OPC UA,
> EtherNet/IP, DNP3, IEC 104, BACnet, MQTT, SNMP, HTTP, throughput/MTU) all passing loopback tests; React
> web UI (setup, dashboard, nodes, networks, drag-and-drop scenario editor with React Flow, live run view,
> results, policy, captures, logs, library, schedules, integrations, settings). Verified end to end in a
> browser: setup → adopt node → segment → scenario from template → run → live view → verdicts.
>
> **Update (later on 2026-12-07):** PCAP replay engine (stateful TCP replay, UI in Library), PROFINET DCP and
> IEC 61850 GOOSE (raw L2, verdicts by MAC, one-way handling), Linux netns runtime tested in a privileged
> container (macvlan, vendor MACs, L2 multicast), worker processes for large runs — measured 400 endpoints
> at 2032 req/s with 0 errors and stable memory (ADR 0005). Decisions that deviate from this plan are in
> [docs/adr](adr/README.md); the user guide is [docs/USER_GUIDE.md](USER_GUIDE.md).
>
> **Core hardening (2026-12-07):** a full-stack Linux lab test (`tests/test_lab.py`: controller + two node
> agents as real processes, a router namespace with nftables as firewall) covers discovery, adoption, network
> detection, self-test, verdicts through the firewall, packet capture, node crashes and a controller restart
> during runs. It found and fixed: orphaned tcpdump keeping a namespace/MAC alive after a node crash, runs not
> stoppable after a controller restart, server observations not separated by protocol, stop during deployment
> leaving a run hanging, namespace clean-up affecting other agents on the same host. Added: automatic retry when
> resuming a node fails, protection against starting a scenario twice, an error boundary in the UI, Alembic
> migrations applied on start (older databases adopted), PostgreSQL verified.
> **Deliberately out of scope for now:** integrations (Fortinet, Proxmox API, OIDC) and anomaly/attack packs.
> **Needs a KVM host:** building the qcow2 images with Packer.

## 1. Vision and Goals

`otgen` is a distributed, modular traffic generator and verification platform for OT/ICS networks. It
simulates realistic industrial devices and their communication across real network infrastructure
(firewalls, tunnels, VPNs, segmentation, DPI engines, IDS sensors) and verifies whether that infrastructure
behaves as intended.

### Primary goals

| # | Goal |
|---|------|
| G1 | Generate **realistic, stateful** OT traffic (real protocol stacks, not just replayed bytes) between simulated devices placed in arbitrary network segments. |
| G2 | **Verify** network security policies end to end: "Is Modbus write from zone A to zone B blocked while reads are allowed?" → pass/fail. |
| G3 | **Measure** path quality through tunnels and firewalls: latency, jitter, loss, cycle-time deviation, MTU. |
| G4 | Provide an **anomaly and attack library** to test IDS/anomaly detection products (asset discovery, protocol violations, unauthorized operations). |
| G5 | Make management **effortless and self-explanatory**: everything is operated in the web UI — no config files, no CLI required. Nodes are discovered and adopted with one click, networks are auto-detected, devices and flows are created by drag and drop (§13.2). |
| G6 | Be **modular**: new protocols, device profiles and scenarios are plug-ins, not core changes. |
| G7 | Be **automatable**: everything in the UI is available via REST API and CLI, scenarios as code (YAML), CI/CD integration (JUnit output). |
| G8 | Be **reproducible**: seeded randomness, versioned scenarios, run history, run comparison. |

### Non-goals (explicitly out of scope)

- Not a PLC runtime or process simulator (no ladder logic execution). Device behaviour is modeled at the protocol/data level.
- Not a general-purpose network emulator (we integrate with Containerlab/EVE-NG/GNS3 instead of replacing them).
- Not an offensive tool for use against third-party networks. Attack features are guarded by scope allowlists (see §15).

### Guiding priority (decided 2026-12-07)

> **The controller and the nodes come first.** They must work *extremely smoothly* and be *self-explanatory*.
> Everything is operated through the web UI — **no config-file fiddling**. Vendor integrations (Fortinet,
> PLCSIM Advanced) and prebuilt test packs are **secondary** and follow after the core platform is excellent.

### Target environment (decided 2026-12-06/07)

| Aspect | Decision | Impact on this plan |
|--------|----------|---------------------|
| Lab type | Mostly **virtual**, hypervisor **Proxmox VE / KVM** | Controller and node delivered as **qcow2 appliances** with cloud-init and QEMU guest agent; Proxmox is the reference platform for docs and tests (§5.2, §6.4, §19). |
| Security infrastructure | **Fortinet**: FortiGate VM with **FortiOS 8.0.2** (planned) and **OT license**, **FortiAnalyzer** in the test environment, FortiNDR | Fortinet integration is planned (§10.7) but **secondary** (Phase 6). With FortiAnalyzer present, it becomes the preferred log source. |
| Distribution | **Open source, MIT License** (decided 2026-12-09) | Dependencies must be MIT-compatible; scapy (GPL-2.0-only) is fine for MIT code, GPL-3.0-only stacks are not used (§22, THIRD_PARTY_NOTICES.md). |
| Real/simulated PLCs | Siemens **S7-PLCSIM Advanced** — **secondary** | Moved to the backlog (§8.4, §21). |

---

## 2. Terminology

| Term | Meaning |
|------|---------|
| **Controller** | Central management server: API, web UI, database, orchestration, result evaluation. |
| **Node** | A host running the `otgen` agent (VM, bare metal, container, Raspberry Pi, industrial edge PC). A node hosts many endpoints. |
| **Endpoint** | A simulated device (e.g. "PLC-1", "HMI-2", "SCADA server") with its own IP/MAC in a network segment. Runs one or more protocol roles. |
| **Segment** | A layer-2/layer-3 network (VLAN, subnet) in which endpoints live. Maps to a node interface. |
| **Zone** | Logical security zone (e.g. "Cell 1", "Level 3 Operations", "IT DMZ"). Groups segments. Used for policy matrices. |
| **Role** | A protocol behaviour on an endpoint: `server`, `client`, `publisher`, `subscriber`, `raw`, `sniffer`. |
| **Device Profile** | Reusable template for an endpoint type (vendor OUI, open ports, data model, identity strings, default roles). |
| **Flow** | A directed communication relation: source endpoint → target endpoint (or external target), protocol, operation pattern, timing. |
| **Operation** | A single protocol action (e.g. `modbus.read_holding_registers`, `s7.cpu_stop`), tagged with a category. |
| **Scenario** | A set of endpoints and flows plus a timeline. Describes *what traffic exists*. |
| **Test Case** | A scenario (or subset of flows) plus **expected outcomes** and assertions. Describes *what should happen*. |
| **Test Suite** | An ordered collection of test cases. |
| **Run** | One execution of a scenario/test case/suite, with all metrics, logs, captures and verdicts. |
| **External Target** | A real device (e.g. a physical PLC) that `otgen` clients may talk to. Must be explicitly allowlisted. |

---

## 3. Architecture Overview

### 3.1 Control plane vs. data plane

The key design decision: **the controller never carries test traffic.** It only manages.

- **Control plane**: Controller ⇄ Node agents. Each node opens an **outbound** connection to the controller
  (gRPC bidirectional stream over mTLS, single TCP port, default `7443`). This works through firewalls and NAT
  with a single rule and needs no inbound ports on nodes.
- **Data plane**: Endpoint ⇄ Endpoint, **directly node to node**, through the infrastructure under test.
  A client endpoint on node A talks Modbus/S7/OPC UA to a server endpoint on node B exactly like a real HMI
  talks to a real PLC.

Recommended: run the control plane over a dedicated **management interface/network** (out-of-band), so that
blocking test traffic never cuts off node management. In-band management is supported but flagged in the UI.

```mermaid
flowchart TB
    subgraph CTRL[Controller]
        UI[Web UI - React]
        API[REST + WebSocket API - FastAPI]
        ORCH[Orchestrator / Scheduler]
        VER[Verdict Engine]
        GW[Node Gateway - gRPC mTLS]
        DB[(PostgreSQL + TimescaleDB)]
        OBJ[(Object Store - PCAPs, Reports)]
        UI --> API --> ORCH --> GW
        API --> DB
        ORCH --> DB
        VER --> DB
        GW --> DB
        API --> OBJ
    end

    subgraph N1[Node A - Cell 1]
        A1[Agent]
        E1[Endpoint PLC-1<br/>S7 server, Modbus server]
        E2[Endpoint PLC-2<br/>OPC UA server]
        A1 --- E1
        A1 --- E2
    end

    subgraph N2[Node B - Operations]
        A2[Agent]
        E3[Endpoint HMI-1<br/>S7 client]
        E4[Endpoint SCADA<br/>OPC UA client]
        A2 --- E3
        A2 --- E4
    end

    A1 -. control plane: outbound gRPC/mTLS .-> GW
    A2 -. control plane: outbound gRPC/mTLS .-> GW

    E3 == data plane: S7comm ==> FW{{Firewall / Tunnel<br/>under test}}
    E4 == data plane: OPC UA ==> FW
    FW ==> E1
    FW ==> E2
```

### 3.2 Node-to-node communication

Yes — node-to-node (more precisely endpoint-to-endpoint) traffic is the core of the design:

- Flows reference targets **by endpoint name**; the controller resolves names to IPs at run start.
- Address overrides are supported for **NAT scenarios** (client dials the NAT address, server expects the translated source).
- Because both ends are under `otgen` control, the controller **correlates both sides**: what the client sent vs.
  what the server received. This enables verdicts that a one-sided generator cannot give (see §10).
- Endpoints on the **same node** in different segments also work (traffic leaves via one interface and comes back
  via another, through the firewall), as long as segments are separated by routing/firewall and not shortcut on the host.

---

## 4. Controller

### 4.1 Components

| Component | Responsibility |
|-----------|----------------|
| **API service** | REST (OpenAPI 3.1), WebSocket for live events, authentication, RBAC, validation. Serves the built web UI. |
| **Node gateway** | gRPC server for agents: discovery responses, adoption, heartbeats, command dispatch, metric/log/event ingestion, file transfer (PCAPs). |
| **Orchestrator** | Turns a scenario into a **deployment plan** (which endpoint on which node, which interface, which IP), validates feasibility (capabilities, IP conflicts, missing segments), deploys, starts/stops/pauses runs, handles node loss. |
| **Scheduler** | Scheduled and recurring runs (cron expressions, time windows), run queues, concurrency limits. |
| **Verdict engine** | Correlates client and server observations, evaluates expected outcomes and assertions, produces verdicts and the policy matrix. |
| **Report generator** | HTML/PDF/JSON/CSV/JUnit-XML reports, run comparison (regression detection). |
| **Notification service** | Webhooks, e-mail, Slack/Teams on run completion, failed verdicts, node offline. |
| **Plugin registry** | Knows all protocol plugins, their roles, operations, parameter schemas (JSON Schema) → drives UI forms and validation. |
| **Library service** | Device profiles, scenario templates, attack library, PCAP library, data generators. |
| **Audit service** | Records every user/API action (who changed what, who started which run). |

### 4.2 Run lifecycle

```
draft → validated → deploying → ready → running ⇄ paused → stopping → evaluating → completed
                         ↘ failed                    ↘ aborted (kill switch / safety trigger)
```

- **Validate**: schema, references, IP conflicts, node capabilities (e.g. raw sockets for Profinet), safety scope.
- **Deploy**: agents create endpoints (netns, interfaces, IP/MAC, routes), start server roles first, run readiness checks.
- **Warm-up** (optional): baseline period before measurements count.
- **Run**: timeline executes; live metrics streamed.
- **Evaluate**: verdict engine runs; report generated.
- **Teardown**: endpoints removed (or kept with `keep_endpoints: true` for debugging).

### 4.3 Resilience

- Agents continue an active run when the controller is unreachable (autonomous mode) and buffer metrics/logs locally (bounded disk buffer), then backfill.
- Controller restarts are safe: run state is persisted; agents re-attach and report state.
- Idempotent commands with command IDs; agent reconciles desired vs. actual state (Kubernetes-style reconcile loop).

---

## 5. Node Agent

Single Python service, runs as a privileged container (`network_mode: host`, `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN` for netns)
or as a systemd service on bare metal.

### 5.1 Responsibilities

| Area | Details |
|------|---------|
| **Discovery and adoption** | Agent finds the controller automatically (mDNS/DNS-SD, DHCP option or one field in the console TUI), announces itself, and is **adopted with one click** in the UI after comparing a short pairing code. Adoption issues a controller-signed client certificate (mTLS). No files to edit (§13.2). |
| **Zero local configuration** | The agent has no config file to maintain. Everything (interface usage, rate limits, log level, update channel) is pushed from the controller and editable in the UI. |
| **Console TUI** | Status screen on the VM console (Proxmox noVNC): node name, management IP, controller connection, pairing code, health; a single menu for "set controller address" and "network settings" if auto-discovery is not possible. |
| **Capability discovery** | Interfaces (name, MAC, speed, link state, VLAN trunk support), kernel features (macvlan, ipvlan, netns, tc/netem, VXLAN), raw socket availability, CPU/RAM, architecture, installed protocol plugins and native helpers, clock sync status. |
| **Endpoint manager** | Create/destroy endpoints: network namespace, macvlan/ipvlan/VLAN subinterface, IP/MAC, routes, DNS, optional tc/netem. |
| **Role supervisor** | Starts protocol roles as asyncio tasks or isolated subprocesses (native helpers), restarts on crash with backoff, resource limits (cgroups). |
| **Flow executor** | Executes client flows per timeline and traffic model; reports every operation result. |
| **Observation reporter** | Server roles report every received request (source IP/port, operation, payload digest, sequence ID) for correlation. |
| **Telemetry** | Metrics (aggregated per second), structured logs, events, health. |
| **Packet capture** | `dumpcap`/`tcpdump` inside endpoint netns or on a node interface, BPF filters, ring buffers, upload to controller. |
| **Clock** | Reports clock offset vs. controller (NTP-style exchange over control channel); warns if chrony/NTP not synced. Optional PTP. |
| **Self-update** | Controller-triggered agent update (container image tag or pip package), with rollback. |
| **Local safety** | Enforces scope allowlist, rate caps and kill switch locally (defense in depth, even if controller is compromised/misconfigured). |

### 5.2 Node types

| Type | Use case |
|------|----------|
| **Node appliance VM** (primary) | Prebuilt Debian-based **qcow2** image for **Proxmox VE / KVM** with the agent preinstalled, VirtIO NICs, QEMU guest agent and cloud-init. Boots, finds the controller, appears in the UI as "New node — Adopt?". Built with Packer in CI. Other formats (OVA, VHDX) only on demand. |
| **Linux container node** | Docker host with one or more test NICs / VLAN trunk. |
| **Linux bare-metal / VM node** | Same agent as systemd service. |
| **ARM node** | Raspberry Pi / industrial edge as cheap "device in the cell". Multi-arch images (amd64, arm64). |
| **Containerlab node** | Agent image used as `kind: linux` node inside a virtual lab topology. |
| **Windows node** (later phase) | Required for OPC Classic (DCOM), the S7-PLCSIM Advanced runtime API bridge (§8.4) and Windows-specific engineering traffic. No netns; endpoints bind to secondary IPs. |

---

## 6. Endpoint Runtime and Network Placement

### 6.1 Isolation model

Default: **one Linux network namespace per endpoint**, created by the agent. This gives each endpoint its own
interfaces, IP, MAC, routing table and ARP behaviour — like a container, but lighter and without Docker-in-Docker.
Optional alternative runtime: one Docker container per endpoint (for heavy native stacks or strong isolation).

### 6.2 Interface modes

| Mode | When to use |
|------|-------------|
| **macvlan (bridge)** | Default. Own MAC per endpoint → realistic for asset discovery/IDS, ARP visible, works with L2 protocols. |
| **ipvlan (L2/L3)** | When the switch port limits MAC addresses (port security) or in some cloud/hypervisor environments that block foreign MACs. |
| **VLAN subinterface + macvlan** | Node connected to a trunk port; each segment = one VLAN ID (`eth1.10`, `eth1.20`, …). |
| **Physical passthrough** | Endpoint gets a dedicated NIC (e.g. for Profinet RT timing tests). |
| **VXLAN / GRE (L2 overlay)** | Testing L2 protocols across L3 boundaries or bridging lab parts. |

Notes:
- **Host ↔ macvlan isolation** (host cannot reach its own macvlan children) is handled by an optional shim interface.
- **Hypervisor caveat**: vSwitches often require *promiscuous mode / forged transmits / MAC changes* enabled for macvlan. The capability check detects and warns.
- **MAC addresses** are generated from the device profile's vendor **OUI** (e.g. Siemens, Rockwell, Schneider, Phoenix Contact, Wago) so IDS asset inventories classify endpoints realistically.

### 6.3 Addressing

- Static IPs from scenario, or allocated from a segment **IP pool** (IPAM in the controller with conflict detection).
- Optional DHCP client per endpoint.
- Per-endpoint routes (default gateway = firewall interface of the segment).
- ARP/duplicate-address check before bringing an endpoint up.

### 6.4 Virtual lab specifics

The target lab is mostly virtual (FortiGate VMs, node VMs, possibly PLCSIM Advanced on a Windows VM).

- **Wiring**: Prefer **one trunk NIC per node VM** with VLAN subinterfaces over many VM NICs (fewer hypervisor links, easier to scale segments). A separate NIC on an out-of-band **management network** carries the control plane.
- **Hypervisor settings for macvlan** (documented and auto-checked):
  | Platform | Required setting |
  |----------|------------------|
  | VMware vSphere/ESXi | Port group security: *Promiscuous mode*, *MAC address changes*, *Forged transmits* = Accept (or MAC learning on distributed switches) |
  | Hyper-V | *Enable MAC address spoofing* on the VM network adapter |
  | **Proxmox VE / KVM (reference platform)** | Linux bridge or OVS works by default. Use a **VLAN-aware bridge** and give the node VM one test NIC *without* VLAN tag (trunk) — the agent creates the VLAN subinterfaces. If the Proxmox firewall is enabled on the test NIC, disable its *MAC filter* option. VirtIO NIC with multiqueue for higher packet rates. |
  | EVE-NG / GNS3 | Works by default (Linux bridges); use a cloud/bridge network for the management plane |
  If MAC spoofing is not possible, the agent falls back to **ipvlan** (shared MAC, own IPs).
- **Network self-test** (pre-flight): before a run, the agent places probe endpoints in every segment, resolves and pings the segment gateway (typically a FortiGate interface), checks VLAN tagging and reports misconfiguration with concrete hints ("No ARP reply from 10.10.10.1 on VLAN 10 — check trunk/port group VLAN ID").
- **FortiGate VM placement**:
  - NAT/route mode → L3 tests (all routable protocols, NAT verdicts).
  - **Transparent mode / virtual wire pair** → L2 protocols (Profinet, GOOSE, DCP) pass the FortiGate and can be inspected; the topology editor marks which flows are only testable in this mode.
- **Sizing guideline**: node VM with 2 vCPU / 2 GB RAM for ~100 polling endpoints; 4 vCPU / 4 GB for ~250.

---

## 7. Protocol Plugin Framework

### 7.1 Plugin contract

Each protocol is a Python package registered via `entry_points` (`otgen.protocols`). A plugin declares:

```python
class ProtocolPlugin(ABC):
    name: ClassVar[str]                        # "modbus"
    display_name: ClassVar[str]                # "Modbus TCP"
    version: ClassVar[str]
    layer: ClassVar[Literal["l2", "l3", "l4", "app"]]
    transports: ClassVar[set[Transport]]       # {Transport("tcp", 502), Transport("udp", 502)}
    roles: ClassVar[dict[str, type[Role]]]     # {"server": ModbusServer, "client": ModbusClient}
    operations: ClassVar[list[OperationSpec]]  # catalog incl. category + parameter schema
    requirements: ClassVar[Requirements]       # raw sockets, native helper, OS, CPU budget

class Role(ABC):
    params_model: ClassVar[type[BaseModel]]    # Pydantic → JSON Schema → UI form
    async def start(self, ctx: EndpointContext) -> None: ...
    async def stop(self) -> None: ...
    async def health(self) -> HealthStatus: ...

class ClientRole(Role):
    async def execute(self, op: OperationRequest) -> OperationResult: ...

class ServerRole(Role):
    # reports observations through ctx.observe(Observation(...))
    ...
```

### 7.2 Operation catalog and categories

Every operation carries one or more **categories**, which drive policy matrices, DPI tests and the attack library:

| Category | Examples |
|----------|----------|
| `discovery` | Modbus device identification (FC 43/14), S7 SZL read, Profinet DCP Identify All, OPC UA FindServers/GetEndpoints, BACnet Who-Is, EtherNet/IP ListIdentity |
| `read` | Modbus FC 1/2/3/4, S7 read var, OPC UA Read/Browse, DNP3 class 0 poll |
| `write` | Modbus FC 5/6/15/16, S7 write var, OPC UA Write |
| `subscribe` | OPC UA subscriptions, MQTT subscribe, BACnet COV |
| `control` | S7 CPU stop/start, DNP3 direct operate/select-before-operate, IEC 104 single/double commands, OPC UA method call |
| `engineering` | S7 block upload/download, program change, firmware-like transfers, set time |
| `diagnostic` | Diagnostic buffers, status reads, keep-alives |
| `cyclic_io` | Profinet RT, EtherNet/IP implicit I/O (UDP 2222), GOOSE |
| `file_transfer` | IEC 61850 file services, FTP/TFTP |
| `session` | Connect/disconnect, OPC UA CreateSession/ActivateSession, S7 setup communication |
| `malformed` | Intentionally invalid frames (fuzzing, protocol violations) |

### 7.3 Native helpers

Some stacks are C/C++ libraries (p-net, libiec61850, opendnp3, lib60870, open62541). They run as **separate helper
processes** with a small JSON-RPC/stdio or Unix-socket bridge to the Python role. Benefits: crash isolation,
licensing separation (see §22), real-time capable cyclic I/O outside the Python GIL.

### 7.4 Plugin SDK

- Cookiecutter template `otgen-plugin-template`.
- Test harness: loopback test (client role ↔ server role in two netns), **tshark dissector validation** (generated traffic must decode without Wireshark expert errors unless the operation is `malformed`).
- Documentation generated from operation catalog and parameter schemas.

---

## 8. Protocol Coverage

### 8.1 OT/ICS protocols

| Protocol | Roles | Library / Approach | Layer | Phase |
|----------|-------|--------------------|-------|-------|
| **Modbus TCP** (+ Modbus UDP, RTU-over-TCP) | server, client | `pymodbus` | TCP/UDP 502 | 1 |
| **S7comm** (S7-300/400/1200/1500 classic access) | server, client | `python-snap7` | TCP 102 (TPKT/COTP) | 2 |
| **OPC UA** (binary, all security policies, discovery, subscriptions, methods, historical read, reverse connect, PubSub UDP/MQTT) | server, client, publisher, subscriber | `asyncua` | TCP 4840 / UDP | 2 (PubSub: 5) |
| **EtherNet/IP / CIP** (explicit messaging, ListIdentity, implicit I/O) | adapter, scanner | `cpppo`, `pycomm3`, custom UDP 2222 I/O | TCP 44818 / UDP 2222 | 4 |
| **Profinet DCP** (Identify, Set name/IP) | device, controller | `scapy` (`contrib.pnio_dcp`) | L2 0x8892 | 4 |
| **Profinet RT** (cyclic I/O) | IO device, IO controller | `p-net` (device), custom raw-socket controller | L2 0x8892 | 4 |
| **Profinet CM / DCE-RPC** (connect, read/write records) | device, controller | `p-net` + `scapy` (`contrib.pnio_rpc`) | UDP 34964 | 4 |
| **DNP3** (polling, unsolicited, controls, SA optional) | outstation, master | `opendnp3` | TCP/UDP 20000 | 4 |
| **IEC 60870-5-104** | server (controlled station), client | `lib60870` / `c104` | TCP 2404 | 4 |
| **IEC 61850 MMS** | server, client | `libiec61850` | TCP 102 | 5 |
| **IEC 61850 GOOSE** (+ SV optional) | publisher, subscriber | `libiec61850` | L2 0x88B8 | 5 |
| **BACnet/IP** | device, client | `bacpypes3` / `BAC0` | UDP 47808 | 4 |
| **MQTT / Sparkplug B** | broker, publisher, subscriber | Mosquitto (helper), `aiomqtt` | TCP 1883/8883 | 4 |
| **Omron FINS** | server, client | custom (simple framing) | UDP/TCP 9600 | 5 |
| **Mitsubishi MELSEC SLMP/MC** | server, client | custom / `pymcprotocol` | TCP/UDP 5000-5010 | 5 |
| **HART-IP** | server, client | custom | TCP/UDP 5094 | Backlog |
| **KNX/IP** (building automation) | server, client | `xknx` | UDP 3671 | Backlog |
| **OPC Classic (DA/AE/HDA)** | server, client | Windows node + DCOM (e.g. OpenOPC + simulation server), else PCAP replay | TCP 135 + dynamic RPC | Backlog |
| **S7comm-plus** | — | PCAP replay only (no open stack) | TCP 102 | 5 (replay) |
| **PTP / IEEE 1588** | grandmaster, slave | `linuxptp` helper | L2 / UDP 319/320 | 5 |

### 8.2 IT/background protocols

Real OT networks also carry IT traffic; firewalls and IDS must handle the mix.

| Protocol | Purpose | Phase |
|----------|---------|-------|
| ICMP / TWAMP-light | Reachability, latency baseline | 1 |
| HTTP/HTTPS (web HMI, REST) | Web-based HMIs, device web servers | 4 |
| SSH, Telnet | Remote maintenance traffic | 4 |
| SNMP v1/v2c/v3 (+ traps) | Network management | 4 |
| NTP, DNS, Syslog | Infrastructure services | 4 |
| SMB, RDP (session-level simulation) | Engineering stations, jump hosts | 5 |
| FTP/TFTP | Firmware/backup transfers | 5 |
| iperf3 | Throughput through tunnels | 3 |
| Path MTU / fragmentation probe | Tunnel MTU validation | 3 |

### 8.3 PCAP replay engine (generic fallback)

For anything without a stack (S7comm-plus, OPC DA, proprietary protocols):

- Upload PCAP to the library; automatic conversation extraction.
- **Address rewriting** (IP/MAC/port mapping to endpoints, `tcprewrite`-style).
- **Stateful TCP replay**: both sides replayed by two endpoints (client side sends its segments, server side responds with recorded payloads, sequence numbers regenerated by real TCP sockets). This makes replay work **through stateful firewalls**, unlike raw `tcpreplay`.
- Raw L2 replay for non-IP protocols (timing-accurate, rate-multiplier).
- Payload templating (replace values, increment counters).

### 8.4 Siemens S7-PLCSIM Advanced (backlog — secondary priority)

S7-PLCSIM Advanced simulates S7-1500 / ET 200SP CPUs on Windows and, in TCP/IP mode, communicates over a real
(virtual) network adapter. In the lab it is a high-value "real" counterpart that complements `otgen`'s own S7 endpoints.

| Integration level | What it provides | Order |
|-------------------|------------------|-------|
| **1. External target** | Register the PLCSIM instance IP as an external target. `otgen` clients talk **S7comm (PUT/GET)**, **OPC UA** (if the CPU's OPC UA server is enabled in the TIA project) and **Modbus TCP** (if `MB_SERVER` is programmed). Fully usable for firewall/DPI tests against a genuine Siemens stack. | Backlog, step 1 |
| **2. Engineering traffic capture** | Record genuine **S7comm-plus** traffic (TIA Portal ↔ PLCSIM: go online, download, monitoring, CPU start/stop) into the PCAP library and replay it through the FortiGate with the stateful replay engine — the only realistic source of S7comm-plus for DPI/IPS tests. | Backlog, step 2 |
| **3. Runtime API bridge** | Small .NET helper (`helpers/plcsim-bridge`) on the Windows host using the PLCSIM Advanced runtime API: power on/off, run/stop, read/write tags, observe tag changes. Gives **server-side verification for an external target** (did the write really arrive?) and resets CPU state between test cases. Runs under the Windows node agent. | Backlog, step 3 |

TIA project prerequisites (shipped as a checklist in the docs):
- *Permit access with PUT/GET communication from remote partner* enabled (for S7comm clients).
- Data blocks used by `otgen` with **optimized block access disabled** (absolute addressing) — or use OPC UA with symbolic access instead.
- Protection/access level matching the test intent; OPC UA server activated if used.
- A **reference data block layout (SCL source)** matching the built-in `otgen` S7 test profiles, so PLCSIM and `otgen` S7 endpoints are interchangeable in scenarios.

---

## 9. Traffic Modeling

### 9.1 Device profiles

A device profile defines a realistic device type, e.g. `siemens-s7-1500-plc`, `wago-750-modbus-coupler`,
`rockwell-controllogix`, `schneider-m580`, `generic-hmi`, `scada-server`, `engineering-workstation`, `historian`:

- Vendor OUI for MAC, hostname pattern
- Protocol roles and default parameters (e.g. S7 rack/slot, Modbus unit ID, OPC UA namespace)
- Identity data (Modbus device ID strings, S7 SZL module identification, CIP identity object, DCP name of station, BACnet device object)
- **Data model**: tags/registers/data blocks/nodes with types and value generators
- Open service ports (optionally simple banner responders for realism in scans)

Profiles are YAML, versioned, shareable (import/export), and editable in the UI.

### 9.2 Data model and value generators

Tags bind protocol addresses to values: `DB1.DBD0`, `HR 40001`, `ns=2;s=Line1.Temperature`, DNP3 point index.

| Generator | Example |
|-----------|---------|
| `constant` | Setpoints |
| `sine`, `sawtooth`, `square` | Process values with period and amplitude |
| `random_walk` | Temperatures, pressures |
| `noise` | Gaussian noise on top of another generator |
| `counter` | Production counters, heartbeat words |
| `step_sequence` | Machine states (idle → running → fault) |
| `csv_replay` | Historical process data |
| `expression` | Derived values (`tank_level = inflow - outflow`) |
| `linked` | Value written by a client becomes readable (closed loop between HMI and PLC) |

### 9.3 Timing and load model

- **Cyclic polling** with cycle time, jitter distribution, phase offset (avoid all clients firing at once).
- **Event-driven** (on value change, on schedule, random Poisson arrivals).
- **Bursts** and **ramps** (load tests).
- **Timeline/phases** per scenario: e.g. *startup → normal operation → shift change (engineering access) → maintenance window → fault → recovery*.
- **Calendar schedules**: diurnal patterns, weekends, maintenance windows (for long-running baseline traffic for IDS learning phases).
- **Connection behaviour**: persistent vs. reconnect per request, keep-alive, session lifetime, multiple parallel connections.
- **Seeded randomness**: every run has a seed → bit-for-bit reproducible operation sequence.
- **Scaling helpers**: "replicate endpoint ×N with IP range" and "fan-out flows to all endpoints with tag X".

### 9.4 Scenario export format (example)

Scenarios are created and edited in the UI (§13.2.4). The YAML below is the **export/import format** used for
backups, sharing and optional Git versioning — users never have to write it by hand.

```yaml
apiVersion: otgen/v1
kind: Scenario
metadata:
  name: cell1-normal-operation
  labels: { site: demo, purpose: baseline }
spec:
  seed: 4711
  segments:
    - name: cell1
      zone: cell-1
      cidr: 10.10.10.0/24
      gateway: 10.10.10.1
    - name: ops
      zone: level3-operations
      cidr: 10.20.0.0/24
      gateway: 10.20.0.1
  endpoints:
    - name: plc-1
      profile: siemens-s7-1500-plc
      segment: cell1
      ip: 10.10.10.11
      placement: { nodeSelector: { site: hall-a } }
    - name: hmi-1
      profile: generic-hmi
      segment: ops
      ip: 10.20.0.50
  flows:
    - name: hmi-polls-plc
      source: hmi-1
      target: plc-1
      protocol: s7
      pattern:
        type: cyclic
        interval: 500ms
        jitter: { distribution: normal, stddev: 20ms }
        operations:
          - op: s7.read_var
            params: { items: ["DB1.DBW0", "DB1.DBD4", "MW100"] }
    - name: hmi-writes-setpoint
      source: hmi-1
      target: plc-1
      protocol: s7
      pattern:
        type: poisson
        rate: 2/min
        operations:
          - op: s7.write_var
            params: { item: "DB10.DBW2", value: { generator: random_walk, min: 20, max: 80 } }
  timeline:
    - phase: warmup
      duration: 30s
      flows: [hmi-polls-plc]
    - phase: operation
      duration: 1h
      flows: [hmi-polls-plc, hmi-writes-setpoint]
```

---

## 10. Test Cases, Verification and Verdicts

This is what turns a traffic generator into a **test tool**.

### 10.1 Expected outcomes

Each flow (or each operation category within a flow) in a test case declares what the infrastructure should do:

| Expected outcome | Meaning | How it is detected |
|------------------|---------|--------------------|
| `allow` | Requests and responses pass unchanged | Client success + server observed request + payload digest matches |
| `block_drop` | Silently dropped | Client timeout + server observed nothing |
| `block_reject` | Actively rejected | TCP RST or ICMP unreachable at client + server observed nothing |
| `block_protocol` | DPI blocks specific operations (e.g. writes) while the session stays up | Read ops succeed, write ops fail/reset; server never sees write |
| `modify` | Traffic is altered (NAT, DPI rewrite, protocol normalization) | Source/destination seen ≠ sent; payload digest differs |
| `rate_limit` | Throttled above threshold | Success rate/latency profile vs. offered load |
| `alert` | Should pass but trigger an IDS alert | External check via IDS integration (syslog/API, see §10.5) |

### 10.2 Two-sided correlation

Each client operation carries a **correlation ID** where the protocol allows it (Modbus transaction ID + encoded
sequence register value, S7 PDU reference, OPC UA request handle, embedded sequence numbers in written values).
The verdict engine joins client results with server observations and can distinguish:

- dropped in forward direction (server never saw the request)
- dropped in return direction (server saw and answered, client got nothing) → asymmetric routing / return-path issues
- NAT applied (observed source ≠ sent source)
- payload modified in transit
- duplicated / reordered packets

### 10.3 Assertions

Beyond allow/block, test cases can assert on metrics:

```yaml
assertions:
  - metric: latency.p99
    flow: hmi-polls-plc
    op: "<"
    value: 20ms
  - metric: success_rate
    flow: hmi-polls-plc
    op: ">="
    value: 99.9%
  - metric: cycle_time_deviation.max
    flow: profinet-io
    op: "<"
    value: 1ms
  - metric: tunnel.path_mtu
    op: ">="
    value: 1400
```

### 10.4 Policy matrix

The headline report: **source zone × destination zone × protocol × operation category**, each cell showing
expected vs. actual and a verdict (pass / fail / inconclusive). Clickable down to individual operations, logs and PCAP.

Automatic **matrix test generation**: select zones and protocols → `otgen` generates a test suite covering every
combination with the expected outcome taken from a **policy definition** (YAML or imported from a conduit/zone
model per IEC 62443). Useful to validate a complete firewall rule base after every change.

### 10.5 External integrations for verification

- **Firewall log ingestion** (syslog receiver in the controller): correlate firewall deny/allow logs with flows → verify the *right rule* matched (rule ID/name assertions).
- **IDS/NDR integration** (syslog/CEF/webhook/REST polling): verify that attacks from the library raise alerts and that baseline traffic does not (false-positive check).
- Generic **webhook assertions** for anything else.
- Vendor-specific parsers and API connectors are **integration plugins** (`otgen.integrations` entry point). **Fortinet is the first and primary integration** (§10.7); other vendors can follow without core changes.

### 10.6 Run comparison

Compare two runs (e.g. before/after a firewall change or firmware update): verdict diff, metric deltas, new failures highlighted. Basis for regression testing in CI.

### 10.7 Fortinet integration (Phase 6 — secondary priority)

The lab's security infrastructure is Fortinet-based (FortiGate VM with FortiOS 8.0.2 and OT license, FortiAnalyzer,
FortiNDR), so `otgen` will treat these products as verification sources once the core platform is complete.
All access is **read-only**; `otgen` never changes Fortinet configuration. Connections are set up entirely in the UI
(connection wizard with live connection test). Since a FortiAnalyzer is part of the test environment, it is the
**preferred log source**; direct FortiGate syslog remains an alternative.

#### 10.7.1 FortiGate log ingestion and correlation

- Built-in **syslog receiver** in the controller (UDP/TCP 514, TLS 6514) with a FortiOS key=value parser. Alternative source: **FortiAnalyzer** (log forwarding or API), so existing log pipelines can stay as they are.
- Log types used:
  | FortiOS log type | Used for |
  |------------------|----------|
  | `traffic` (forward) | Which policy matched (`policyid`, `policyname`), `action` (accept/deny/close/timeout), NAT translation fields, bytes/packets, session ID |
  | `utm` / application control | OT application signatures matched and the action taken (allow/block/monitor) → evidence for `block_protocol` verdicts |
  | `utm` / IPS | IPS attack signature, severity and action → attack library verification |
  | `event` / VPN | IPsec tunnel up/down/rekey → explains loss/latency spikes in tunnel tests |
- Correlation by 5-tuple (incl. NAT-translated fields) + time window, joined to the flow and individual operations. Requires NTP on FortiGate, controller and nodes (checked by the pre-flight test).
- Verdict details become explicit, e.g. *"Blocked by FortiGate policy 42 'OT-Cell1-to-L3' — application control signature for Modbus write, action: block"*.
- New assertion sources:
  ```yaml
  assertions:
    - source: fortigate
      log_type: traffic
      field: policyid
      op: "=="
      value: 42
    - source: fortigate
      log_type: app-ctrl
      field: action
      op: "=="
      value: block
    - source: fortigate
      log_type: ips
      field: attack
      op: exists
  ```

#### 10.7.2 FortiOS REST API (read-only)

- Connection via a dedicated **read-only REST API administrator** with API token and trusted-host restriction; credentials encrypted at rest.
- **Policy import**: firewall policies, address/service objects, interfaces/zones (per VDOM) → automatically generate a **policy definition** and the matching **matrix test suite** ("test exactly what the rule base claims"). Drift report between the intended policy (maintained in `otgen`) and the actual FortiGate configuration.
- **Live state** during runs: IPsec tunnel status, interface status, HA status, session table lookups — shown in the topology live view (FortiGate as a live node, tunnels as colored links).
- **Config snapshot per run** (relevant policy/profile excerpts + firmware version) → run comparison shows *"FortiGate config changed between run A and run B"* next to the verdict diff.
- **Prerequisite checks**: application control / IPS profiles attached to the tested policies, availability of FortiGuard OT/industrial signatures (license-dependent) — with clear warnings instead of misleading test failures.

#### 10.7.3 FortiNDR, FortiAnalyzer and FortiSIEM

- Ingest **FortiNDR** detections via syslog (CEF) and/or its REST API.
- **Detection test suites**: baseline phase (expect *no* detections → false-positive rate) followed by attack injections (expect detection within a configurable time, mapped to MITRE ATT&CK for ICS).
- **Detection report**: technique × detected/missed × time-to-detect × detecting product (FortiGate IPS vs. FortiNDR).
- Long-running **learning-phase baselines** (days/weeks of realistic traffic via calendar schedules, §9.3) for products that build behavioural models.
- FortiAnalyzer as central log source; FortiSIEM optional via syslog forwarding.

#### 10.7.4 Built-in Fortinet test packs (backlog)

Moved to the backlog (§21). Until then, the same tests can be built by hand in the UI.

| Pack | Content |
|------|---------|
| **OT segmentation** | Zone × zone matrix for Modbus, S7, OPC UA, EtherNet/IP, DNP3, IEC 104 with read/write/control categories; asserts matched policy IDs. |
| **OT DPI (application control)** | Per protocol: reads allowed, writes/control/engineering blocked → expects `block_protocol` plus app-control log evidence. |
| **OT IPS** | Attack library entries that should trigger IPS signatures, with expected action. |
| **IPsec tunnel quality** | Latency, jitter, loss, path MTU through site-to-site tunnels; outage duration during tunnel renegotiation, HA or SD-WAN failover. |
| **FortiNDR detection** | Baseline + attack injections with time-to-detect. |

---

## 11. Anomaly and Attack Library

For testing IDS/anomaly detection and DPI rules. Each entry maps to **MITRE ATT&CK for ICS** techniques and is
executable only against endpoints or allowlisted external targets (see §15).

| Group | Examples |
|-------|----------|
| **Reconnaissance** | Port scans (TCP/UDP), Modbus unit ID sweep, S7 SZL enumeration, Profinet DCP Identify All, BACnet Who-Is broadcast, EtherNet/IP ListIdentity sweep, OPC UA endpoint discovery |
| **Unauthorized operations** | Writes from unknown hosts, writes outside normal register ranges, function codes never seen before, S7 CPU stop, DNP3 cold restart, IEC 104 commands from non-SCADA hosts |
| **Engineering abuse** | Program upload/download outside maintenance window, S7 block download, Profinet DCP set name/IP (device rename) |
| **Protocol violations** | Malformed MBAP length, invalid COTP, oversized PDUs, illegal function codes |
| **Fuzzing** | Mutation-based fuzzing of selected protocols (rate-limited, own endpoints only by default) |
| **Flooding / DoS-like** | Request floods, connection exhaustion, broadcast storms (hard caps, explicit confirmation required) |
| **Lateral movement patterns** | New communication pairs, IT protocols appearing in OT zones (SMB, RDP), unusual time-of-day activity |
| **Timing anomalies** | Changed polling cycle, jitter injection, replayed old values (replay attack simulation) |

Each attack entry is a parameterized scenario fragment that can be **injected into a running baseline scenario**
at a defined time, so detection can be tested against realistic background traffic. Each entry can declare the
**expected detection per product** (e.g. FortiGate IPS, FortiNDR), evaluated via the integrations in §10.7.

---

## 12. Measurements, Logging and Packet Capture

### 12.1 Metrics

Per operation (raw, sampled for high rates) and aggregated per second per flow/endpoint/node:

- Requests sent, responses received, success/failure counts by error class (timeout, RST, ICMP, protocol exception, decode error)
- Latency (min/avg/p50/p95/p99/max), jitter, cycle-time deviation
- Throughput (pps, bps), connection counts, reconnects
- Server-side observed requests (for correlation)
- Node health: CPU, RAM, disk buffer, interface counters, drops, clock offset

Storage: TimescaleDB hypertables with retention and downsampling (raw 7 days, 1-minute aggregates 1 year — configurable).
Export: Prometheus `/metrics` endpoint on controller, optional remote-write → existing Grafana stacks.

### 12.2 Logging

- **Structured JSON logs** everywhere (`structlog`), English messages, stable event names (`flow.operation.failed`, `endpoint.started`).
- Fields: `timestamp`, `level`, `event`, `run_id`, `node_id`, `endpoint`, `flow`, `protocol`, `op`, `correlation_id`, `error_class`, `message`.
- Agents ship logs to the controller; searchable in the UI log explorer (filter by run/flow/level/time).
- Log levels per component adjustable at runtime from the UI.
- Optional forwarding: syslog, Loki, OpenSearch.

### 12.3 Packet capture

- Start/stop captures per endpoint, per node interface, per flow (auto-generated BPF filter) or **automatically on verdict failure** (ring buffer → persist the last N seconds around the failure).
- Storage in object store (filesystem or S3-compatible), retention policies.
- In-browser summary (conversations, protocol hierarchy, expert info via `tshark` on the controller), download as `.pcapng`, "open in Wireshark" link.
- Captures attached to run reports.

---

## 13. Web UI

Modern, responsive (desktop, tablet, phone for monitoring), dark/light theme, English only, accessible (WCAG 2.1 AA).

### 13.1 Navigation

| Section | Content |
|---------|---------|
| **Dashboard** | Active runs, node status, live throughput/error rate charts, latest verdicts, alerts, quick actions. |
| **Topology** | Drag-and-drop canvas (zones, segments, firewalls/tunnels as passive visual elements, endpoints, flows as edges). Edit mode and **live mode** (edges colored by health, animated traffic, click for metrics). Auto-layout, minimap, export as PNG/SVG. |
| **Nodes** | Inventory, health, capabilities, interfaces (link state, LLDP neighbour, detected VLANs), endpoints hosted, logs, agent version, one-click update. **Discovered nodes** banner with one-click adoption. Labels for placement. |
| **Networks** | Zones, segments (VLAN ID, CIDR, gateway), IP pools/IPAM, mapping segment → node interface. |
| **Endpoints** | All endpoints across runs/scenarios, status, roles, quick capture. |
| **Library** | Device profiles, scenario templates, attack library, PCAP library, value generators — browse, preview, edit, import/export. |
| **Scenarios** | List, visual builder (topology canvas + side panel forms), versions with visual diff, clone, dry-run validation ("deployment plan preview"). A read-only/advanced YAML view exists for export and power users, but is **never required**. |
| **Tests** | Test cases, suites, policy definitions, matrix test generator. |
| **Runs** | Run list with filters; run detail with timeline, live metrics per flow, verdict table, logs, captures, start/pause/stop, **emergency stop**. |
| **Reports** | Policy matrix, run reports, run comparison, export (HTML, PDF, JSON, CSV, JUnit XML). |
| **Captures** | All PCAPs, summaries, download. |
| **Logs** | Log explorer with live tail. |
| **Schedules** | Scheduled/recurring runs, calendar view. |
| **Integrations** | FortiGate / FortiAnalyzer / FortiNDR connections (API tokens, syslog sources), connection tests, prerequisite checks, policy import and drift view, PLCSIM bridge status. |
| **Settings** | Users, roles, API tokens, SSO (OIDC), safety scope (allowlists, rate caps), notifications, retention, backup/restore, licenses of bundled components, about. |
| **Audit Log** | Who did what when. |

### 13.2 Zero-configuration operation (top priority)

**Rule: a user never has to open a text file or a terminal to operate `otgen`.** The only manual steps are
importing two qcow2 appliances into Proxmox and starting them. Everything else happens in the browser.

#### 13.2.1 Controller first run

1. Start the controller appliance. The VM console shows: *"Open https://10.0.0.5 to finish setup"* (plus the TLS fingerprint).
2. Browser **setup wizard** (4 steps, each skippable with sensible defaults):
   1. Create admin account.
   2. Controller identity: name, address nodes should use (pre-filled with the detected IP), TLS certificate (auto-generated self-signed with fingerprint, or upload).
   3. Management network: which interface nodes connect on; enable/disable node auto-discovery.
   4. Safety defaults: allowed target ranges (pre-filled with private ranges), global rate cap.
3. Lands on a **"Getting started" checklist** on the dashboard: *Adopt a node → Confirm networks → Place devices → Connect them → Start*.

All settings live in the database and are editable later under *Settings*. There are **no environment files** to maintain;
the only bootstrap values (DB password, internal CA) are generated automatically on first boot.

#### 13.2.2 Node discovery and adoption (UniFi-style)

1. Start a node appliance (clone of the Proxmox template). It gets its management IP via DHCP (or static via cloud-init/console TUI).
2. The agent locates the controller automatically:
   - **mDNS/DNS-SD** (`_otgen._tcp`) on the management network, or
   - DNS SRV record / DHCP option, or
   - one field in the console TUI ("Controller address") if nothing else works.
3. The UI shows a toast and a banner: **"New node discovered: otgen-node-7f3a (10.0.0.21) — Adopt"**.
4. Adoption dialog shows the node's **pairing code** (also visible on the VM console) → user confirms → certificate issued → node is online within seconds.
5. Optional *trusted lab mode*: auto-adopt all nodes from the management subnet (off by default).

#### 13.2.3 Automatic network discovery

As soon as a node is adopted, its test interfaces are analysed passively and actively (only on interfaces the user marks as "test"):

- Link state, speed, MAC, driver; **LLDP/CDP neighbour** (e.g. *"connected to FortiGate port3"*).
- **VLAN discovery** on trunk interfaces: tagged frames seen, ARP/DHCP traffic per VLAN.
- **Subnet and gateway suggestions**: detected ARP senders, DHCP offers, router advertisements, gateway MAC vendor (e.g. Fortinet OUI → *"likely FortiGate interface"*).
- The UI presents **suggested segments** ("VLAN 10 — 10.10.10.0/24 — gateway 10.10.10.1 (Fortinet)") → one click "Create segment", or edit before accepting.
- When the same VLAN/subnet is seen from several nodes, the controller merges them into one segment automatically.

#### 13.2.4 Building scenarios visually

- **Place devices**: drag a device profile (e.g. "Siemens S7-1500 PLC", "HMI", "SCADA server") from the library onto a segment in the topology canvas. IP is auto-assigned from the segment pool, MAC from the vendor OUI, node is auto-selected by the **placement engine** (a node attached to that segment with free capacity). Everything can be overridden in the side panel.
- **Bulk placement**: "Add 20 × Modbus I/O couplers to Cell 1" in one dialog.
- **Connect devices**: draw an edge from HMI to PLC → the dialog offers only protocols both sides support → choose a **communication preset** ("HMI polling 500 ms", "SCADA scan 2 s", "Historian collection", "Engineering session", "Setpoint changes") → done. Fine-tuning in an "Advanced" expander.
- **Templates**: start from ready-made scenarios ("Production cell", "Substation", "Building automation", "Water treatment") and adapt.
- **Instant validation**: problems are shown on the canvas (red badge) with plain-English explanation and a fix button ("Segment 'Cell 2' is not attached to any node — attach node-3?").

#### 13.2.5 Running and observing

- One prominent **Start** button with a pre-flight summary (nodes ready, network self-test result, safety check).
- **Live mode** on the same canvas: edges animate and turn green/amber/red; clicking an edge shows live latency, success rate, last errors and a "capture 30 s" button.
- **Emergency stop** always visible while anything is running.

#### 13.2.6 Lifecycle without terminals

- **Updates**: controller update via upload or one click (if internet is available); nodes are updated from the controller with one click or automatically. The controller **hosts the agent packages itself**, so isolated labs without internet work fine.
- **Backup/restore** of the whole configuration as one file from the UI.
- **Diagnostics** page ("Doctor"): checks all nodes, clocks, interfaces, certificates, disk space and explains every finding with a suggested fix; one-click "download support bundle".
- **Node maintenance** from the UI: reboot, restart agent, change management IP, decommission (revokes certificate).
- **Proxmox node provisioning** (Phase 2): "Add node → Create on Proxmox" — the controller clones the node template via the Proxmox API, attaches the selected bridges/VLANs, injects cloud-init and auto-adopts the new node. No manual VM creation at all.

### 13.3 UX principles

- **Self-explanatory first**: every screen answers *what is this, what is its state, what can I do next*. Empty states explain and offer the next action.
- **Sensible defaults everywhere**; advanced options hidden behind "Advanced" expanders.
- **Plain-English messages**: errors say what happened, why, and how to fix it — no stack traces in the UI (available under "Details").
- **Undo** for destructive edits where possible; confirmation with typed name for dangerous actions (attack library, floods, external targets).
- **Command palette** (`Ctrl+K`) for navigation and actions; keyboard shortcuts, bulk actions, saved filters, deep links for everything.
- Forms generated from plugin **JSON Schemas** → new plugins appear in the UI without frontend changes.
- **Live updates** via WebSocket (no manual refresh, no stale state).
- Contextual help: tooltips, inline "Learn more" panels, short embedded guides.
- Responsive: full editing on desktop/tablet, monitoring and emergency stop on phone.
- **Usability target**: a colleague who has never seen `otgen` gets from two freshly imported appliances to live Modbus traffic through the FortiGate **in under 15 minutes without documentation**.

### 13.4 Configuration as code (optional, never required)

The database is the single source of truth and the UI is the primary editor. YAML export/import (§9.4), the REST API
and the CLI exist for backup, sharing, version control and automation — they are **additions for power users**, not a
prerequisite for anything.

---

## 14. API, CLI and Automation

All of this is **optional** — the UI covers every function (§13.4).

- **REST API** (OpenAPI 3.1, versioned `/api/v1`), generated TypeScript client for the UI, Python client for CLI/SDK.
- **WebSocket** `/api/v1/events` for live metrics, logs, run state changes.
- **CLI** `otgen` (Typer):
  ```
  otgen login https://controller:8443
  otgen nodes list
  otgen scenario apply -f cell1.yaml
  otgen run start cell1-normal-operation --wait --junit results.xml
  otgen run compare <run-a> <run-b>
  otgen capture download <capture-id>
  ```
- **GitOps**: scenarios, profiles and policies can be synced from a Git repository (read-only mirror or bidirectional).
- **CI/CD**: example pipelines (GitHub Actions, GitLab CI, Jenkins) — e.g. *"after firewall rule deployment, run policy suite, fail pipeline on verdict failures"*.
- **Webhooks** on events (run finished, verdict failed, node offline).

---

## 15. Security of the Tool Itself and Safety Guardrails

### 15.1 Platform security

- **mTLS** between controller and agents with an internal CA (auto-generated, rotatable); certificate pinning on agents.
- Node adoption requires an admin action plus pairing-code match (§13.2.2); one-time, expiring install tokens only for the non-appliance install path.
- HTTPS for UI/API (own certificate upload or ACME), secure cookies, CSRF protection, CSP headers.
- **RBAC**: `admin`, `engineer` (create/run scenarios), `operator` (run existing tests), `viewer` (read-only). Optional per-site scoping.
- Local users (Argon2 password hashes, optional TOTP 2FA) and **OIDC SSO** (Entra ID, Keycloak, …).
- Scoped API tokens with expiry.
- Full **audit log**.
- Secrets (OPC UA certificates/keys, SNMPv3 credentials, MQTT passwords) encrypted at rest.
- Supply chain: pinned dependencies, SBOM (CycloneDX) per release, image signing (cosign), vulnerability scanning in CI.

### 15.2 Safety guardrails (important in OT environments)

- **Scope allowlist**: client and attack operations may only target `otgen` endpoints or explicitly allowlisted CIDRs/hosts. Enforced on controller **and** agent.
- **External targets** (real devices) require explicit registration, an admin flag, and per-target allowed operation categories (e.g. "read only").
- **Rate caps** per endpoint, node and globally (pps/bps); hard upper limits for flood scenarios.
- **Dangerous operation classes** (`control`, `engineering`, `malformed`, floods) disabled by default for external targets; require typed confirmation in UI.
- **Global kill switch**: one button / API call stops all traffic on all nodes within seconds; agents also stop autonomously on loss of controller connection if configured (`fail_safe: stop`).
- **Dry-run mode**: validate and show deployment plan + expected traffic without sending anything.
- Clear UI banner showing which runs are active and which targets are affected.

---

## 16. Data Model

Main entities (PostgreSQL, SQLAlchemy 2.x, Alembic migrations):

```
User, Role, ApiToken, AuditEvent
Site
Node ──< NodeInterface
Zone ──< Segment ──< IpPool
DeviceProfile (versioned)
Scenario (versioned) ──< EndpointSpec, FlowSpec, TimelinePhase
PolicyDefinition (zones × protocols × categories → expected outcome)
TestCase ──< Expectation, Assertion
TestSuite ──< TestCase (ordered)
Schedule
Run ──< RunEndpoint (placement: node, interface, ip, mac)
    ──< RunFlow ──< OperationSample (hypertable)
    ──< Observation (hypertable, server-side)
    ──< MetricPoint (hypertable)
    ──< LogEntry (hypertable)
    ──< Verdict
    ──< Capture
    ──< Report
ExternalTarget
IntegrationConnection (FortiGate, FortiAnalyzer, FortiNDR, PLCSIM bridge, generic syslog)
ExternalLogEvent (hypertable, normalized vendor logs) ──> RunFlow / OperationSample (correlation)
InfraSnapshot (firewall config excerpt + firmware version per run)
LibraryItem (attack, pcap, generator, template)
NotificationChannel, Webhook
```

---

## 17. Technology Stack

| Layer | Choice | Rationale |
|-------|--------|-----------|
| Language (backend, agent, plugins) | **Python 3.12+**, asyncio | Best OT protocol library ecosystem; asyncio handles thousands of concurrent pollers. |
| API framework | **FastAPI** + Pydantic v2 | OpenAPI out of the box, JSON Schema from models → UI forms. |
| Control plane | **gRPC** (`grpcio` aio) + Protocol Buffers, mTLS | Typed contracts, bidirectional streaming, efficient telemetry. |
| Database | **PostgreSQL 16 + TimescaleDB** | One database for config and time-series; retention/downsampling built in. SQLite option for dev only. |
| ORM / migrations | SQLAlchemy 2.x, Alembic | |
| Background jobs | In-process asyncio tasks + PostgreSQL-backed job table (`procrastinate` or similar) | No extra broker needed. |
| Object storage | Local filesystem, optional S3-compatible (MinIO) | PCAPs and reports. |
| Logging | `structlog` (JSON) | Structured, English, machine-readable. |
| Packet tools | `scapy`, `dumpcap`/`tshark`, `tcpdump`, `tc`/`netem`, `iproute2` (`pyroute2`) | |
| Native stacks | p-net, libiec61850, opendnp3, lib60870, linuxptp, Mosquitto | As helper processes. |
| Frontend | **React + TypeScript + Vite** | Mainstream, large ecosystem. |
| UI components | **Tailwind CSS + shadcn/ui (Radix)** | Modern look, accessible primitives, themeable. |
| Routing / data | TanStack Router, TanStack Query | Type-safe routing, caching, live invalidation. |
| Topology canvas | **React Flow (xyflow)** + ELK.js auto-layout | Drag-and-drop graph editor. |
| Charts | Apache ECharts | Fast with large live time-series. |
| Code editor | Monaco (YAML with JSON Schema validation) | |
| Forms | react-hook-form + zod, `@rjsf` for plugin JSON Schemas | |
| API client | `openapi-typescript` / orval (generated) | |
| CLI | Typer + Rich | |
| Packaging | Docker multi-arch images (amd64/arm64), Docker Compose; Helm chart later | |
| Tooling | `uv`, `ruff`, `mypy` (strict), `pytest`, `pnpm`, `eslint`, `prettier`, `vitest`, Playwright | |

---

## 18. Repository Structure

Monorepo:

```
OT-Traffic-Generator/
├─ README.md
├─ LICENSE
├─ docs/                         # MkDocs Material site (user + developer docs)
│  ├─ PLAN.md
│  ├─ architecture/
│  ├─ user-guide/
│  ├─ plugin-development/
│  └─ adr/                       # Architecture Decision Records
├─ proto/                        # gRPC/protobuf contracts (controller ⇄ agent)
├─ packages/
│  ├─ otgen-core/                # shared models, scenario schema, plugin API, logging setup
│  ├─ otgen-controller/          # FastAPI app, orchestrator, verdict engine, gateway
│  ├─ otgen-agent/               # node agent, endpoint manager, flow executor
│  ├─ otgen-cli/                 # CLI
│  └─ otgen-sdk/                 # Python client SDK
├─ plugins/
│  ├─ otgen-plugin-modbus/
│  ├─ otgen-plugin-s7/
│  ├─ otgen-plugin-opcua/
│  ├─ otgen-plugin-enip/
│  ├─ otgen-plugin-profinet/
│  ├─ otgen-plugin-dnp3/
│  ├─ otgen-plugin-iec104/
│  ├─ otgen-plugin-iec61850/
│  ├─ otgen-plugin-bacnet/
│  ├─ otgen-plugin-mqtt/
│  ├─ otgen-plugin-replay/
│  └─ otgen-plugin-itbase/       # ICMP, HTTP, SSH, SNMP, DNS, NTP, iperf3 ...
├─ integrations/
│  ├─ otgen-integration-fortinet/  # FortiOS syslog parser, REST API, FortiAnalyzer, FortiNDR
│  └─ otgen-integration-syslog/    # generic syslog/CEF + webhook
├─ helpers/                      # native helper processes (C/C++ wrappers)
│  └─ plcsim-bridge/             # .NET helper for the S7-PLCSIM Advanced runtime API
├─ web/                          # React frontend
├─ library/                      # built-in device profiles, templates, attacks (YAML)
├─ deploy/
│  ├─ compose/                   # controller stack, node agent
│  ├─ containerlab/              # example lab topologies
│  ├─ helm/                      # later
│  ├─ appliance/                 # Packer templates: node VM (qcow2/OVA/VHDX)
│  ├─ labs/                      # EVE-NG/GNS3 example labs incl. FortiGate VM wiring
│  └─ install/                   # node one-line installer script
├─ examples/                     # example scenarios and test suites
├─ tests/
│  ├─ integration/               # multi-netns tests in CI
│  └─ e2e/                       # Playwright UI tests
└─ .github/workflows/
```

---

## 19. Deployment

Reference platform: **Proxmox VE / KVM**. Both controller and node ship as **qcow2 appliances**.

### 19.1 Controller

- **Controller appliance (qcow2, primary)**: Debian-based VM with the controller stack preinstalled (Docker Compose inside, invisible to the user), QEMU guest agent, cloud-init. Boot → open the URL shown on the console → setup wizard (§13.2.1).
- Services inside: `controller` (API + UI + gateway + workers), `postgres` (TimescaleDB), optional `grafana`.
- Footprint target: 2 vCPU / 4 GB RAM / 40 GB disk for up to ~20 nodes.
- Alternative for existing Docker hosts: `docker compose up -d` with zero required variables (all generated on first start).

### 19.2 Node

- **Node appliance (qcow2, primary)**: import once as a Proxmox template; each node is a clone. Boot → discovered → adopt in the UI (§13.2.2).
- Recommended VM layout: NIC 1 = management bridge, NIC 2 = test trunk on a VLAN-aware bridge (no tag), 2 vCPU / 2 GB RAM / 8 GB disk.
- From Phase 2: nodes created directly from the controller UI via the Proxmox API (§13.2.6).
- Alternative for non-appliance hosts: one-line install command shown in the UI (container or systemd variant).

### 19.3 Proxmox helper and example labs

- **Import helper** (run once on the Proxmox host): creates the controller VM and the node template from the qcow2 files incl. cloud-init drive and recommended hardware settings. This is the *only* shell step in the whole setup.
- **Example labs** in `deploy/labs/`: FortiGate VM between two or three node VMs (cell, operations, DMZ), IPsec site-to-site variant with two FortiGates, transparent-mode variant for L2 protocols, FortiAnalyzer attached.
- Step-by-step guide for Proxmox including the bridge/VLAN settings from §6.4 (screenshots of the Proxmox UI).
- Other platforms (EVE-NG, GNS3, Containerlab, VMware) documented later on demand.

### 19.4 Scale targets (v1.0)

| Dimension | Target |
|-----------|--------|
| Nodes per controller | 100 |
| Endpoints per node | 250 (x86), 50 (Raspberry Pi 4/5) |
| Endpoints total | 5,000 |
| Concurrent flows | 20,000 |
| Operations/s per node (polling protocols) | 10,000 |
| Kill-switch latency | < 2 s |

---

## 20. Quality Assurance

- **Unit tests** for core, scenario schema, verdict engine (table-driven with synthetic observations).
- **Plugin loopback tests**: client ↔ server in two network namespaces for every operation.
- **Dissector validation**: generated traffic captured and decoded by `tshark`; no unexpected malformed/expert errors.
- **Interop tests** against third-party implementations (e.g. open62541 server, Modbus simulators, real PLCs in the lab where available).
- **Integration tests** in CI: controller + 2 agents + Linux router with nftables as "firewall under test" → verify allow/block verdicts automatically.
- **E2E UI tests** with Playwright (critical paths: setup wizard, discover and adopt node, accept suggested segments, place and connect devices, run, read report).
- **Appliance tests** in CI: boot controller and node qcow2 images under QEMU/KVM, verify discovery, adoption and a Modbus run end to end without any manual input.
- **Usability tests** at the end of every phase with people not involved in development (task: "get traffic flowing", time and stumbling points recorded); findings are treated like bugs.
- **Performance tests**: scale targets from §19.4, soak tests (24 h baseline run without memory growth).
- **Security**: SAST (ruff security rules, Bandit, Semgrep), dependency scanning, container scanning, SBOM.
- Coverage target: ≥ 85 % core/controller/agent, ≥ 70 % plugins.
- Static typing: `mypy --strict` for Python, `strict: true` for TypeScript.

---

## 21. Roadmap

Each phase ends with a usable, tagged release.

### Phase 0 — Foundation (≈ 2 weeks)
- Monorepo, tooling (`uv`, `pnpm`), CI pipeline, coding standards, ADR template, docs site skeleton.
- Protobuf contracts for controller ⇄ agent.
- Core models: scenario schema v1 (Pydantic + JSON Schema export), plugin API, logging setup.
- UI foundation: design system (Tailwind + shadcn/ui theme, dark/light), app shell, navigation, component patterns for empty states, errors and live data.
- Appliance build pipeline skeleton (Packer → qcow2 for controller and node).
- **Exit:** CI green, schema validates example scenarios, plugin API documented, both appliances boot in Proxmox.

### Phase 1 — Platform Core: Controller and Nodes (≈ 8–10 weeks) → `v0.1`
*Focus: the platform itself must be excellent. Only a minimal protocol set to prove it.*
- **Controller appliance** + browser setup wizard; all settings stored in the DB and editable in the UI; local users; internal CA; node gateway (gRPC/mTLS).
- **Node appliance** + console TUI; **auto-discovery** (mDNS/DNS-SD, DNS SRV, console fallback) and **one-click adoption** with pairing code; zero local configuration (everything pushed from the controller).
- **Network discovery**: interfaces, LLDP neighbours, VLANs on trunks, subnet/gateway suggestions → segments created with one click; zones and IP pools in the UI.
- **Endpoint runtime**: netns + macvlan/VLAN subinterfaces, ipvlan fallback, vendor-OUI MACs, **placement engine**.
- **Orchestrator** with reconcile loop: deploy/start/stop; automatic recovery after controller restart, node reboot or connection loss.
- **Pre-flight network self-test**, basic "Doctor" page, global **emergency stop**.
- Minimal protocols: **ICMP and Modbus TCP** (client/server) with cyclic polling and basic value generators.
- **Web UI**: dashboard with "Getting started" checklist, nodes (discovered/adopted), networks, **topology canvas** (drag devices onto segments, draw connections with presets), runs with **live mode** on the canvas.
- Node updates served by the controller (offline-capable); backup/restore as one file.
- Proxmox import helper and Proxmox setup guide; example lab: FortiGate VM between two node VMs.
- **Exit (usability-driven)**:
  - A colleague unfamiliar with `otgen` gets from two freshly imported appliances to live Modbus traffic through the FortiGate **in under 15 minutes, without documentation and without opening a text file or terminal** (besides the one-time Proxmox import).
  - Controller restart, node reboot and management-link loss during a run recover automatically without user action.

### Phase 2 — Core Protocols and Smooth Scaling (≈ 6–8 weeks) → `v0.2`
- **S7comm** and **OPC UA** (incl. security modes, certificate handling in the UI).
- Communication presets per protocol, first **device profile library** (8–10 profiles), scenario **templates**.
- **Proxmox node provisioning** from the UI (clone template, attach bridges/VLANs, cloud-init, auto-adopt).
- Bulk placement, scenario versions with visual diff, YAML export/import (optional).
- Traffic model: cyclic, Poisson, bursts, timeline phases, all value generators.
- Metrics storage with retention, log explorer, manual packet capture with in-browser summary.
- Complete "Doctor" with fix suggestions, support bundle, node maintenance actions (reboot, rename, decommission).
- **Exit:** A 10-node / 500-endpoint scenario built purely in the UI runs stably for 24 h; Proxmox-provisioned nodes appear and adopt without any manual step.

### Phase 3 — Verification and Reporting (≈ 5–6 weeks) → `v0.3`
- Two-sided correlation, expected outcomes, assertions, verdict engine.
- Policy definitions edited visually (zone × zone grid), **policy matrix** report, matrix test generator.
- Test cases and suites, reports (HTML/PDF/JSON/JUnit), run comparison.
- Packet capture on failure, attached to verdicts.
- iperf3, path-MTU probe, latency/jitter/loss metrics for tunnels.
- **Exit:** Full zone × protocol policy test of the demo network with a pass/fail report in one click.

### Phase 4 — Protocol Expansion (≈ 8–10 weeks) → `v0.4`
- EtherNet/IP (explicit + implicit I/O), Profinet (DCP, RT via p-net, CM/RPC), DNP3, IEC 104, BACnet/IP, MQTT/Sparkplug B.
- IT background protocols (HTTP(S), SSH, SNMP, DNS, NTP, Syslog).
- Device profile library ≥ 15 profiles; profile editor in the UI; schema-generated plugin forms.
- **Exit:** Every protocol passes loopback, dissector and firewall integration tests.

### Phase 5 — Advanced Traffic and Operations (≈ 6–8 weeks) → `v0.5`
- IEC 61850 MMS + GOOSE, PTP, FINS, SLMP, OPC UA PubSub.
- PCAP replay engine (stateful TCP replay, L2 replay, rewriting).
- **Anomaly/attack library** with MITRE ATT&CK for ICS mapping, injection into running scenarios, fuzzing.
- Calendar schedules, `tc/netem` impairment.
- RBAC, OIDC SSO, TOTP, API tokens, audit log, encrypted secrets; scheduler; notifications; CLI; optional GitOps; Prometheus export.
- **Exit:** Nightly unattended regression run with notifications and trend history.

### Phase 6 — Integrations (secondary priority) (≈ 6–8 weeks) → `v0.6`
- **Fortinet**: FortiAnalyzer as primary log source (direct FortiGate syslog as alternative), FortiOS 8.0 parser, traffic-log correlation and policy-ID/action assertions; read-only FortiOS REST API (policy import, IPsec tunnel status, config snapshot per run); application control and IPS log assertions (OT license available); FortiNDR detections with time-to-detect.
- Generic syslog/CEF/webhook integration.
- Integrations configured entirely in the UI (connection wizard with connection test).
- **Exit:** Verdicts show the matching FortiGate policy and app-control/IPS evidence; detection report for FortiGate IPS and FortiNDR.

### Phase 7 — Hardening and 1.0 (≈ 4 weeks) → `v1.0`
- Performance/scale tests against §19.4 targets, 24 h soak.
- Security review, SBOM, signed images.
- User guide (with Proxmox screenshots), plugin SDK guide, tutorials.
- UX polish, usability tests, accessibility audit.
- **Exit:** All acceptance criteria met; release `v1.0`.

### Backlog (secondary, scheduled after 1.0 or on demand)
- **Built-in Fortinet test packs**: OT segmentation, OT DPI, OT IPS, IPsec tunnel quality, FortiNDR detection (§10.7.4).
- **S7-PLCSIM Advanced**: external target, S7comm-plus engineering captures for replay, runtime API bridge on a Windows node (§8.4).
- Windows node, OPC Classic DA/AE.
- HART-IP, KNX/IP.
- Other appliance formats (OVA, VHDX) and guides for EVE-NG, GNS3, Containerlab, VMware.

### Ideas beyond 1.0
- Helm chart / Kubernetes deployment, controller HA.
- Process simulation coupling (simple physics models, e.g. tank/valve) for closed-loop realism.
- Digital twin import (asset inventories from IDS/CMDB → auto-generate scenario).
- Plugin/profile sharing hub.
- Time-synchronized multi-controller federation for large multi-site labs.

---

## 22. Risks and Open Questions

| Risk / Question | Mitigation / Decision needed |
|-----------------|------------------------------|
| **Licensing**: otgen is published under MIT. Copyleft dependencies: scapy (GPL-2.0-only), asyncua (LGPL-3.0+), zeroconf (LGPL-2.1+). libiec61850, lib60870 and p-net (GPLv3) are **not** used - MMS, GOOSE, IEC 104 and PROFINET DCP are implemented natively. | MIT is compatible with GPL-2.0 for combined distribution; whoever ships appliance or container images must include the GPL/LGPL license texts and offer the sources. Keep THIRD_PARTY_NOTICES.md current when adding dependencies. |
| **Zero-config ambition vs. reality**: auto-discovery (mDNS) does not cross routed management networks; VLAN/subnet detection can be ambiguous. | Layered fallbacks (mDNS → DNS SRV → DHCP option → one console field); discovery results are *suggestions* the user confirms, never silent assumptions; usability tests as Phase 1 exit criterion. |
| **Adoption security**: auto-discovery could let rogue nodes join. | Adoption always needs an admin click and pairing-code match; trusted lab mode off by default; certificate revocation on decommission. |
| **FortiOS 8.0.2 log/API changes** vs. earlier versions. | Parser and API client versioned per FortiOS major release; test fixtures from the actual lab FortiGate/FortiAnalyzer (Phase 6). |
| **FortiGuard OT/industrial signatures** depend on the subscription. | OT license is planned; prerequisite check (§10.7.2) still warns if signatures are missing or outdated. |
| **FortiNDR learning period** — detections depend on a learned baseline. | Calendar-based long-running baselines (§9.3); detection suites separate "learning" and "test" phases. |
| **S7-PLCSIM Advanced** is Windows-only, licensed, and its network/API behaviour differs between versions. | Backlog; when picked up, start with level 1 (external target over the network, no API dependency). |
| **Log correlation accuracy** depends on synchronized clocks across FortiGate, controller and nodes. | NTP check in pre-flight; correlation window configurable; 5-tuple + NAT fields as primary key, time only as tiebreaker. |
| **Profinet RT** needs low-latency raw L2; Python too slow for 1 ms cycles. | Use p-net (C) helper and dedicated NIC; document realistic cycle-time limits per node type. |
| **Profinet/GOOSE are L2-only** and do not cross routed firewalls / L3 tunnels. | Document clearly; support transparent-bridge firewalls and L2 overlays (VXLAN). |
| **S7comm-plus** (S7-1200/1500 optimized access) has no open stack. | Replay only; clearly labeled in UI. |
| **OPC Classic** requires Windows/DCOM. | Windows node in the backlog; replay (Phase 5) as interim. |
| **Hypervisor MAC filtering** breaks macvlan. | Proxmox Linux bridges allow it by default; pre-flight check detects an enabled Proxmox firewall MAC filter and explains the fix; ipvlan fallback. |
| **Clock skew** distorts one-way latency. | Use round-trip metrics by default; one-way only with verified NTP/PTP sync. |
| **Accidental impact on real equipment**. | Scope allowlist, external target registration, safe defaults, kill switch (§15.2). |
| **Scope creep**. | Phased roadmap with exit criteria; ADRs for significant decisions. |

### Decisions

| # | Date | Question | Decision |
|---|------|----------|----------|
| D1 | 2026-12-06 | Physical or virtual lab? | Mostly virtual |
| D2 | 2026-12-06 | Firewall/IDS products? | Fortinet: FortiGate, FortiNDR and related products |
| D3 | 2026-12-06 | Distribution? | Internal only (for now) |
| D4 | 2026-12-06 | Real devices as external targets? | Possibly Siemens S7-PLCSIM Advanced |
| D5 | 2026-12-07 | Hypervisor? | **Proxmox VE / KVM** → qcow2 appliances, Proxmox as reference platform |
| D6 | 2026-12-07 | FortiOS / licensing? | **FortiOS 8.0.2** planned, **with OT license** |
| D7 | 2026-12-07 | FortiAnalyzer? | **Yes**, part of the test environment → preferred log source |
| D8 | 2026-12-07 | PLCSIM Advanced and test packs? | **Secondary → backlog** |
| D9 | 2026-12-07 | Integrations in general? | **Secondary** → Phase 6 |
| D10 | 2026-12-07 | Primary goal? | Controller and nodes as elegant and smooth as possible, self-explanatory, **everything operable via GUI, no config files** (§13.2) |

### Open questions

None blocking. PLCSIM Advanced version and TIA Portal availability will be clarified when the backlog item is picked up.

---

## 23. Conventions

- **Language: English everywhere** — code, identifiers, comments, docstrings, log messages, UI strings, API field names, error messages, documentation, commit messages, issue titles.
- UI strings are centralized (i18n-ready resource files) even though English is the only language.
- Python: PEP 8 via `ruff`, type hints mandatory, `mypy --strict`, docstrings in Google style.
- TypeScript: strict mode, ESLint + Prettier, functional components, no `any`.
- Logs: structured events with stable `snake_case.dotted` event names; human-readable `message` in English; never log secrets.
- API: `snake_case` JSON fields, plural resource names, RFC 7807 problem details for errors.
- Commits: Conventional Commits (`feat:`, `fix:`, `docs:` …).
- Versioning: SemVer; scenario schema versioned via `apiVersion`.
- Significant decisions recorded as ADRs in `docs/adr/`.
