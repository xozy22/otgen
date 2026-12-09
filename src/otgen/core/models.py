"""Scenario, device and connection models shared by controller, agent and UI (via JSON Schema).

The database stores scenarios as JSON documents that validate against :class:`ScenarioSpec`.
The UI is the primary editor; YAML/JSON export uses exactly these models.
"""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def short_id() -> str:
    return uuid.uuid4().hex[:10]


class OperationCategory(StrEnum):
    DISCOVERY = "discovery"
    READ = "read"
    WRITE = "write"
    SUBSCRIBE = "subscribe"
    CONTROL = "control"
    ENGINEERING = "engineering"
    DIAGNOSTIC = "diagnostic"
    CYCLIC_IO = "cyclic_io"
    FILE_TRANSFER = "file_transfer"
    SESSION = "session"
    MALFORMED = "malformed"


class ExpectedOutcome(StrEnum):
    ALLOW = "allow"
    BLOCK_DROP = "block_drop"
    BLOCK_REJECT = "block_reject"
    BLOCK = "block"  # drop or reject, whichever happens
    MODIFY = "modify"
    ANY = "any"


class ErrorClass(StrEnum):
    TIMEOUT = "timeout"
    REFUSED = "refused"
    RESET = "reset"
    UNREACHABLE = "unreachable"
    PROTOCOL_ERROR = "protocol_error"
    EXCEPTION_RESPONSE = "exception_response"
    OTHER = "other"


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# --------------------------------------------------------------------------- value generators


class GeneratorSpec(Model):
    """Describes how a tag value evolves over time."""

    type: Literal[
        "constant", "sine", "sawtooth", "square", "random_walk", "noise", "counter", "step_sequence", "linked"
    ] = "constant"
    value: float = 0.0
    min: float = 0.0
    max: float = 100.0
    period_s: float = 60.0
    step: float = 1.0
    stddev: float = 1.0
    sequence: list[float] = Field(default_factory=list)
    dwell_s: float = 10.0


class TagType(StrEnum):
    BOOL = "bool"
    INT16 = "int16"
    UINT16 = "uint16"
    INT32 = "int32"
    FLOAT32 = "float32"


class TagSpec(Model):
    """A process value exposed by a device. ``addresses`` maps protocol name -> protocol address.

    Address syntax per protocol:
      * modbus: ``hr:0`` (holding register), ``ir:0`` (input register), ``coil:0``, ``di:0``
      * s7: ``DB1.DBW0``, ``DB1.DBD4``, ``DB1.DBX0.0``, ``MW100``
      * opcua: browse name below the device folder, e.g. ``Line1.Temperature``
    """

    name: str
    type: TagType = TagType.UINT16
    unit: str = ""
    generator: GeneratorSpec = Field(default_factory=GeneratorSpec)
    addresses: dict[str, str] = Field(default_factory=dict)
    writable: bool = True


# --------------------------------------------------------------------------- devices


class Position(Model):
    x: float = 0.0
    y: float = 0.0


class RoleSpec(Model):
    """A protocol behaviour on a device, e.g. ``modbus``/``server``."""

    protocol: str
    role: str = "server"
    params: dict[str, Any] = Field(default_factory=dict)


class DeviceSpec(Model):
    id: str = Field(default_factory=short_id)
    name: str
    profile: str | None = None
    segment_id: str | None = None
    ip: str | None = None
    mac: str | None = None
    node_id: str | None = None
    external: bool = False
    roles: list[RoleSpec] = Field(default_factory=list)
    tags: list[TagSpec] = Field(default_factory=list)
    position: Position = Field(default_factory=Position)
    notes: str = ""


# --------------------------------------------------------------------------- connections / flows


class OperationStep(Model):
    op: str
    params: dict[str, Any] = Field(default_factory=dict)
    weight: float = 1.0


class TrafficPattern(Model):
    type: Literal["cyclic", "poisson", "burst", "once"] = "cyclic"
    interval_ms: int = Field(default=1000, ge=1)
    jitter_ms: int = Field(default=0, ge=0)
    rate_per_min: float = Field(default=60.0, gt=0)
    burst_size: int = Field(default=10, ge=1)
    order: Literal["sequence", "random"] = "sequence"
    operations: list[OperationStep] = Field(default_factory=list)
    reconnect_each: bool = False
    timeout_ms: int = Field(default=2000, ge=10)
    start_delay_ms: int = Field(default=0, ge=0)


class Assertion(Model):
    metric: Literal["success_rate", "latency_avg_ms", "latency_p95_ms", "latency_max_ms", "requests"]
    op: Literal["<", "<=", ">", ">=", "=="]
    value: float


class EvidenceAssertion(Model):
    """Assertion on correlated external evidence, e.g. FortiGate logs (``source='fortigate'``)."""

    source: str = "fortigate"
    log_type: str | None = None  # traffic | app-ctrl | ips | ...
    field: Literal["action", "policy_id", "policy_name", "app", "attack", "severity"] = "action"
    op: Literal["==", "!=", "exists", "contains"] = "=="
    value: str | int | None = None


class Expectation(Model):
    outcome: ExpectedOutcome = ExpectedOutcome.ALLOW
    per_category: dict[OperationCategory, ExpectedOutcome] = Field(default_factory=dict)
    assertions: list[Assertion] = Field(default_factory=list)
    evidence: list[EvidenceAssertion] = Field(default_factory=list)
    nat_expected: bool = False


class ConnectionSpec(Model):
    id: str = Field(default_factory=short_id)
    name: str = ""
    source: str
    target: str
    protocol: str
    preset: str | None = None
    pattern: TrafficPattern = Field(default_factory=TrafficPattern)
    expect: Expectation | None = None
    enabled: bool = True
    target_port: int | None = None
    target_address_override: str | None = None


class PhaseSpec(Model):
    name: str
    duration_s: int = Field(ge=1)
    connections: list[str] | None = None  # None = all connections active


class ScenarioSpec(Model):
    seed: int | None = None
    duration_s: int | None = None  # None = run until stopped
    warmup_s: int = 0
    devices: list[DeviceSpec] = Field(default_factory=list)
    connections: list[ConnectionSpec] = Field(default_factory=list)
    phases: list[PhaseSpec] = Field(default_factory=list)

    def device(self, device_id: str) -> DeviceSpec | None:
        return next((d for d in self.devices if d.id == device_id), None)


# --------------------------------------------------------------------------- resolved deployment


class EndpointDeploy(Model):
    """A device as placed on a concrete node, interface and address."""

    device_id: str
    name: str
    ip: str
    prefix_len: int = 24
    gateway: str | None = None
    mac: str | None = None
    interface: str | None = None
    vlan_id: int | None = None
    mode: Literal["macvlan", "ipvlan", "local"] = "macvlan"
    roles: list[RoleSpec] = Field(default_factory=list)
    tags: list[TagSpec] = Field(default_factory=list)
    routes: list[str] = Field(default_factory=list)


class FlowDeploy(Model):
    flow_id: str
    name: str
    source_device_id: str
    target_device_id: str
    target_ip: str
    target_port: int | None = None
    protocol: str
    pattern: TrafficPattern
    target_params: dict[str, Any] = Field(default_factory=dict)
    target_tags: list[TagSpec] = Field(default_factory=list)
    seed: int = 0
    active_windows: list[tuple[float, float]] = Field(default_factory=list)  # relative seconds


class SafetyPolicy(Model):
    allowed_cidrs: list[str] = Field(
        default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]
    )
    max_pps_per_flow: int = 1000
    max_pps_per_node: int = 20000
    allow_dangerous_on_external: bool = False


# --------------------------------------------------------------------------- telemetry


class FlowMetrics(Model):
    flow_id: str
    ts: int
    sent: int = 0
    ok: int = 0
    failed: int = 0
    errors: dict[str, int] = Field(default_factory=dict)
    by_op: dict[str, list[int]] = Field(default_factory=dict)  # op -> [ok, failed]
    lat_avg_ms: float | None = None
    lat_p50_ms: float | None = None
    lat_p95_ms: float | None = None
    lat_max_ms: float | None = None
    last_error: str | None = None


class ServerMetrics(Model):
    device_id: str
    ts: int
    requests: int = 0
    by_op: dict[str, int] = Field(default_factory=dict)
    by_source_op: dict[str, int] = Field(default_factory=dict)  # "ip|op" -> count


class OperationResult(Model):
    ok: bool
    latency_ms: float = 0.0
    error: ErrorClass | None = None
    detail: str | None = None
    value: Any = None
