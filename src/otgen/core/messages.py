"""Control-plane messages exchanged between controller and node agents over a WebSocket.

Every message is a JSON object with a ``type`` discriminator. See ``docs/adr/0002-control-channel.md``.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, TypeAdapter

from otgen.core.models import EndpointDeploy, FlowDeploy, FlowMetrics, SafetyPolicy, ServerMetrics

PROTOCOL_VERSION = 1


class Msg(BaseModel):
    pass


# ----------------------------------------------------------------- agent -> controller


class InterfaceInfo(BaseModel):
    name: str
    mac: str | None = None
    ipv4: list[str] = Field(default_factory=list)  # CIDR notation
    is_up: bool = True
    speed_mbps: int | None = None
    mtu: int | None = None
    is_management: bool = False


class Capabilities(BaseModel):
    os: str
    arch: str
    runtime: Literal["netns", "local"]
    raw_sockets: bool = False
    macvlan: bool = False
    ipvlan: bool = False
    tcpdump: bool = False
    cpu_count: int = 1
    memory_mb: int = 0
    protocols: list[str] = Field(default_factory=list)


class Hello(Msg):
    type: Literal["hello"] = "hello"
    protocol_version: int = PROTOCOL_VERSION
    node_id: str
    public_key: str  # base64 Ed25519 public key
    hostname: str
    agent_version: str
    mgmt_ip: str | None = None
    capabilities: Capabilities
    interfaces: list[InterfaceInfo]
    active_runs: list[str] = Field(default_factory=list)


class AuthResponse(Msg):
    type: Literal["auth_response"] = "auth_response"
    signature: str  # base64 signature of the challenge nonce


class Heartbeat(Msg):
    type: Literal["heartbeat"] = "heartbeat"
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    endpoints: int = 0
    active_runs: list[str] = Field(default_factory=list)
    controller_ca_fingerprint: str | None = None  # the controller CA this node trusts (sha256 hex)


class VlanObservation(BaseModel):
    vlan_id: int | None  # None = untagged
    hosts: dict[str, str] = Field(default_factory=dict)  # ip -> mac
    arp_targets: dict[str, int] = Field(default_factory=dict)  # ip -> how often it was asked for
    dhcp_server: str | None = None
    frames: int = 0


class LldpNeighbor(BaseModel):
    chassis_id: str | None = None
    port_id: str | None = None
    system_name: str | None = None
    port_description: str | None = None


class InterfaceDiscovery(BaseModel):
    interface: str
    duration_s: float
    lldp: list[LldpNeighbor] = Field(default_factory=list)
    vlans: list[VlanObservation] = Field(default_factory=list)
    error: str | None = None


class DiscoveryResult(Msg):
    type: Literal["discovery_result"] = "discovery_result"
    results: list[InterfaceDiscovery]


class DeployResult(Msg):
    type: Literal["deploy_result"] = "deploy_result"
    run_id: str
    ok: bool
    endpoints: dict[str, str] = Field(default_factory=dict)  # device_id -> status ("running" or error)
    error: str | None = None


class RunStatus(Msg):
    type: Literal["run_status"] = "run_status"
    run_id: str
    state: Literal["deployed", "running", "stopped", "failed"]
    detail: str | None = None


class Metrics(Msg):
    type: Literal["metrics"] = "metrics"
    run_id: str
    flows: list[FlowMetrics] = Field(default_factory=list)
    servers: list[ServerMetrics] = Field(default_factory=list)


class LogRecord(Msg):
    type: Literal["log"] = "log"
    run_id: str | None = None
    level: str = "info"
    event: str
    message: str
    fields: dict[str, Any] = Field(default_factory=dict)


class SelfTestResult(Msg):
    type: Literal["selftest_result"] = "selftest_result"
    request_id: str
    checks: list[dict[str, Any]]


class CaptureStatus(Msg):
    type: Literal["capture_status"] = "capture_status"
    capture_id: str
    state: Literal["running", "uploading", "done", "failed"]
    detail: str | None = None
    size_bytes: int = 0


class CommandResult(Msg):
    type: Literal["command_result"] = "command_result"
    request_id: str
    ok: bool
    detail: str | None = None


AgentMessage = Annotated[
    Hello
    | AuthResponse
    | Heartbeat
    | DiscoveryResult
    | DeployResult
    | RunStatus
    | Metrics
    | LogRecord
    | SelfTestResult
    | CaptureStatus
    | CommandResult,
    Field(discriminator="type"),
]
agent_message_adapter: TypeAdapter[AgentMessage] = TypeAdapter(AgentMessage)


# ----------------------------------------------------------------- controller -> agent


class AuthChallenge(Msg):
    type: Literal["auth_challenge"] = "auth_challenge"
    nonce: str


class Pending(Msg):
    type: Literal["pending"] = "pending"
    pairing_code: str
    message: str = "Waiting for adoption in the otgen web UI."


class NodeConfig(BaseModel):
    log_level: str = "INFO"
    test_interfaces: list[str] = Field(default_factory=list)
    safety: SafetyPolicy = Field(default_factory=SafetyPolicy)
    controller_ca: str | None = None  # PEM of the controller's CA: the node trusts it from now on


class Welcome(Msg):
    type: Literal["welcome"] = "welcome"
    node_name: str
    config: NodeConfig


class Rejected(Msg):
    type: Literal["rejected"] = "rejected"
    reason: str


class ConfigUpdate(Msg):
    type: Literal["config_update"] = "config_update"
    node_name: str | None = None
    config: NodeConfig


class Discover(Msg):
    type: Literal["discover"] = "discover"
    interfaces: list[str]
    duration_s: float = 15.0
    active_probe: bool = True


class Deploy(Msg):
    type: Literal["deploy"] = "deploy"
    run_id: str
    endpoints: list[EndpointDeploy]
    flows: list[FlowDeploy]
    safety: SafetyPolicy = Field(default_factory=SafetyPolicy)


class Start(Msg):
    type: Literal["start"] = "start"
    run_id: str
    start_at: float | None = None  # unix time, aligns flow start across nodes


class Stop(Msg):
    type: Literal["stop"] = "stop"
    run_id: str
    teardown: bool = True


class KillAll(Msg):
    type: Literal["kill_all"] = "kill_all"
    reason: str = "Emergency stop"


class SelfTest(Msg):
    type: Literal["selftest"] = "selftest"
    request_id: str
    segments: list[dict[str, Any]]  # {segment_id, interface, vlan_id, probe_ip, prefix_len, gateway}


class CaptureStart(Msg):
    type: Literal["capture_start"] = "capture_start"
    capture_id: str
    run_id: str | None = None
    device_id: str | None = None
    interface: str | None = None
    bpf_filter: str = ""
    duration_s: int = 30
    upload_url: str


class NodeAction(Msg):
    type: Literal["node_action"] = "node_action"
    request_id: str
    action: Literal["restart_agent", "reboot", "update"]
    payload: dict[str, Any] = Field(default_factory=dict)


ControllerMessage = Annotated[
    AuthChallenge
    | Pending
    | Welcome
    | Rejected
    | ConfigUpdate
    | Discover
    | Deploy
    | Start
    | Stop
    | KillAll
    | SelfTest
    | CaptureStart
    | NodeAction,
    Field(discriminator="type"),
]
controller_message_adapter: TypeAdapter[ControllerMessage] = TypeAdapter(ControllerMessage)
