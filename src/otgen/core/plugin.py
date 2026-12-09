"""Protocol plugin API.

A protocol plugin provides server and/or client roles. Servers run on an endpoint and report every
received request through :meth:`EndpointContext.observe`. Clients execute single operations and return an
:class:`OperationResult`. Plugins are registered through the ``otgen.protocols`` entry point group.
"""

from __future__ import annotations

import asyncio
import errno
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar

from otgen.core.generators import TagStore
from otgen.core.models import (
    ErrorClass,
    FlowDeploy,
    OperationCategory,
    OperationResult,
    OperationStep,
    TrafficPattern,
)


@dataclass(frozen=True)
class OperationSpec:
    name: str
    category: OperationCategory
    description: str
    params_schema: dict[str, Any] = field(default_factory=dict)
    dangerous: bool = False


@dataclass(frozen=True)
class PresetSpec:
    key: str
    name: str
    description: str
    pattern: TrafficPattern


ObserveFn = Callable[[str, str], None]  # (op, source_ip)


@dataclass
class EndpointContext:
    """Runtime context passed to protocol roles running on an endpoint."""

    device_id: str
    name: str
    ip: str
    tags: TagStore
    observe: ObserveFn
    log: Callable[..., None]
    bind_ip: str | None = None  # address sockets should bind to (None = any)
    mac: str | None = None
    interface: str | None = None  # interface name inside the endpoint runtime (for raw L2 protocols)
    extras: dict[str, Any] = field(default_factory=dict)


class ServerRole(ABC):
    def __init__(self, ctx: EndpointContext, params: dict[str, Any]) -> None:
        self.ctx = ctx
        self.params = params

    @abstractmethod
    async def start(self) -> None: ...

    @abstractmethod
    async def stop(self) -> None: ...


class ClientSession(ABC):
    def __init__(self, ctx: EndpointContext, flow: FlowDeploy) -> None:
        self.ctx = ctx
        self.flow = flow
        self.timeout = flow.pattern.timeout_ms / 1000

    async def connect(self) -> None:  # noqa: B027 - optional hook
        """Open the session (optional for connectionless protocols)."""

    @abstractmethod
    async def execute(self, step: OperationStep) -> OperationResult: ...

    async def close(self) -> None:  # noqa: B027 - optional hook
        """Close the session."""

    @property
    def connected(self) -> bool:
        return True


class ProtocolPlugin(ABC):
    name: ClassVar[str]
    display_name: ClassVar[str]
    description: ClassVar[str] = ""
    default_port: ClassVar[int | None] = None
    transport: ClassVar[str] = "tcp"
    roles: ClassVar[tuple[str, ...]] = ("server", "client")
    requires_raw: ClassVar[bool] = False
    one_way: ClassVar[bool] = False  # fire-and-forget (e.g. GOOSE): verdicts compare sent vs. received
    # server observation name -> client operation, where the server cannot use the client's name (e.g. it sees a
    # GET request but cannot know it came from "get_system"); lets the verdicts pair both sides per category
    observed_as: ClassVar[dict[str, str]] = {}
    # the server reports exactly the client's operation names: a connection then only counts its own operations
    # (several connections to one target can share a category, e.g. SSH on one port and a tunnel on another)
    observes_by_name: ClassVar[bool] = False
    operations: ClassVar[list[OperationSpec]] = []
    presets: ClassVar[list[PresetSpec]] = []
    server_params_schema: ClassVar[dict[str, Any]] = {}

    def create_server(self, ctx: EndpointContext, params: dict[str, Any]) -> ServerRole:
        raise NotImplementedError(f"{self.name} has no server role")

    @abstractmethod
    def create_client(self, ctx: EndpointContext, flow: FlowDeploy) -> ClientSession: ...

    def operation(self, name: str) -> OperationSpec | None:
        return next((o for o in self.operations if o.name == name), None)

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "description": self.description,
            "default_port": self.default_port,
            "transport": self.transport,
            "roles": list(self.roles),
            "requires_raw": self.requires_raw,
            "one_way": self.one_way,
            "server_params_schema": self.server_params_schema,
            "operations": [
                {
                    "name": o.name,
                    "category": o.category.value,
                    "description": o.description,
                    "params_schema": o.params_schema,
                    "dangerous": o.dangerous,
                }
                for o in self.operations
            ],
            "presets": [
                {"key": p.key, "name": p.name, "description": p.description, "pattern": p.pattern.model_dump()}
                for p in self.presets
            ],
        }


def classify_error(exc: BaseException) -> ErrorClass:
    """Map a socket/protocol exception to an error class used by the verdict engine."""
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return ErrorClass.TIMEOUT
    if isinstance(exc, ConnectionRefusedError):
        return ErrorClass.REFUSED
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, asyncio.IncompleteReadError)):
        return ErrorClass.RESET
    if isinstance(exc, ProtocolError):
        return ErrorClass.PROTOCOL_ERROR
    if isinstance(exc, ExceptionResponse):
        return ErrorClass.EXCEPTION_RESPONSE
    if isinstance(exc, OSError) and exc.errno in (
        errno.EHOSTUNREACH,
        errno.ENETUNREACH,
        getattr(errno, "WSAEHOSTUNREACH", -1),
        getattr(errno, "WSAENETUNREACH", -1),
    ):
        return ErrorClass.UNREACHABLE
    if isinstance(exc, OSError) and exc.errno in (errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", -1)):
        return ErrorClass.REFUSED
    if isinstance(exc, OSError) and exc.errno in (errno.ETIMEDOUT, getattr(errno, "WSAETIMEDOUT", -1)):
        return ErrorClass.TIMEOUT
    return ErrorClass.OTHER


class ProtocolError(Exception):
    """The peer sent something that violates the protocol."""


class ExceptionResponse(Exception):
    """The peer answered with a protocol-level exception (e.g. Modbus exception code)."""


async def open_tcp(
    host: str, port: int, timeout: float, bind_ip: str | None = None
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a TCP connection with a timeout, optionally bound to a local address."""
    local = (bind_ip, 0) if bind_ip else None
    return await asyncio.wait_for(asyncio.open_connection(host, port, local_addr=local), timeout)
