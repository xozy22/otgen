"""Endpoint runtimes.

* :class:`NetnsRuntime` (Linux, root): one network namespace per endpoint with a macvlan/ipvlan interface on
  the selected parent interface (optionally a VLAN subinterface). Endpoint code runs in a thread that has
  joined the namespace with ``setns`` - every socket it creates lives in that namespace.
* :class:`LocalRuntime` (development, Windows/macOS, unprivileged): endpoints bind to the given IP on the
  host (e.g. 127.0.x.y loopback addresses) without isolation.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import shutil
import signal
import subprocess
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass

from otgen.core.logging import get_logger
from otgen.core.models import EndpointDeploy

log = get_logger(__name__)


@dataclass
class EndpointHandle:
    device_id: str
    ip: str
    bind_ip: str | None
    namespace: str | None = None
    ifname: str | None = None
    mac: str | None = None


class EndpointRuntime(ABC):
    kind: str

    @abstractmethod
    def create(self, ep: EndpointDeploy, key: str | None = None) -> EndpointHandle:
        """Create the endpoint. ``key`` (run id) makes names unique when a device ID appears in several runs."""

    @abstractmethod
    def destroy(self, handle: EndpointHandle) -> None: ...

    def enter(self, handle: EndpointHandle) -> None:  # noqa: B027
        """Called inside the endpoint thread before any socket is created."""

    def exec_prefix(self, handle: EndpointHandle) -> list[str]:
        """Command prefix to run a helper process inside the endpoint (e.g. tcpdump)."""
        return []

    def cleanup_all(self) -> None:  # noqa: B027
        """Remove leftovers from a previous agent process."""


class LocalRuntime(EndpointRuntime):
    kind = "local"

    def create(self, ep: EndpointDeploy, key: str | None = None) -> EndpointHandle:
        addr = ipaddress.ip_address(ep.ip)
        bind = ep.ip if addr.is_loopback or _is_local_address(ep.ip) else None
        if bind is None:
            log.warning("endpoint.local_bind_any", device=ep.name, ip=ep.ip,
                        message="IP is not configured on this host; binding to all addresses")
        return EndpointHandle(device_id=ep.device_id, ip=ep.ip, bind_ip=bind, mac=ep.mac)

    def destroy(self, handle: EndpointHandle) -> None:
        return None


def _is_local_address(ip: str) -> bool:
    import psutil

    return any(a.address == ip for addrs in psutil.net_if_addrs().values() for a in addrs)


def ns_prefix() -> str:
    """Namespace prefix of this agent. Per-agent, so several agents on one host never touch each other's endpoints."""
    return os.environ.get("OTGEN_NS_PREFIX", "otg-")


def _ns_name(device_id: str) -> str:
    return ns_prefix() + hashlib.sha1(device_id.encode()).hexdigest()[:10]  # noqa: S324 - name only


class NetnsRuntime(EndpointRuntime):
    """Network namespaces managed with iproute2 (``ip``) and joined with ``os.setns``.

    Deliberately no library that forks without exec: the agent is heavily multi-threaded, and fork() in a
    threaded process can deadlock. ``subprocess`` uses fork+exec, which is safe.
    """

    kind = "netns"

    def __init__(self) -> None:
        if not hasattr(os, "setns"):
            raise ImportError("os.setns requires Python 3.12+ on Linux")
        if not has_tool("ip"):
            raise ImportError("iproute2 ('ip') is not installed")
        self._lock = threading.Lock()

    @staticmethod
    def _ip(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        res = run_quiet(["ip", *args])
        if check and res.returncode != 0:
            raise RuntimeError(f"ip {' '.join(args)}: {res.stderr.strip() or res.stdout.strip()}")
        return res

    @staticmethod
    def _exists(ifname: str) -> bool:
        return run_quiet(["ip", "link", "show", "dev", ifname]).returncode == 0

    def _namespaces(self) -> list[str]:
        out = run_quiet(["ip", "netns", "list"]).stdout
        return [line.split()[0] for line in out.splitlines() if line.strip()]

    def _delete_ns(self, ns: str) -> None:
        """Delete a namespace, first ending processes still inside it (e.g. an orphaned tcpdump after an agent
        crash). A namespace with live processes survives `ip netns del` together with its macvlan interface, which
        would then block the device's MAC address when the endpoint is recreated."""
        for pid in run_quiet(["ip", "netns", "pids", ns]).stdout.split():
            if not pid.isdigit() or int(pid) == os.getpid():
                continue  # never the agent itself
            try:
                os.kill(int(pid), signal.SIGKILL)
            except (ProcessLookupError, ValueError, PermissionError):
                pass
        # `netns del` only removes the name: sockets still open inside (e.g. a server connection that was not
        # closed yet) keep the namespace and its macvlan alive until garbage collection. Deleting the interface
        # first releases the device's MAC address immediately in any case.
        self._ip("-n", ns, "link", "del", "dev", "eth0", check=False)
        self._ip("netns", "del", ns, check=False)

    def _ensure_parent(self, interface: str, vlan_id: int | None) -> str:
        if not self._exists(interface):
            raise RuntimeError(f"Interface '{interface}' does not exist on this node")
        self._ip("link", "set", "dev", interface, "up")
        if vlan_id is None:
            return interface
        vname = f"{interface[:10]}.{vlan_id}"
        if not self._exists(vname):
            res = self._ip("link", "add", "link", interface, "name", vname, "type", "vlan", "id", str(vlan_id), check=False)
            if res.returncode != 0 and not self._exists(vname):  # another worker process may have just created it
                raise RuntimeError(f"Cannot create VLAN interface {vname}: {res.stderr.strip()}")
        self._ip("link", "set", "dev", vname, "up")
        return vname

    def create(self, ep: EndpointDeploy, key: str | None = None) -> EndpointHandle:
        if not ep.interface:
            raise RuntimeError(f"No interface assigned for endpoint '{ep.name}'")
        name_key = f"{key}:{ep.device_id}" if key else ep.device_id
        ns = _ns_name(name_key)
        tmp_if = "og" + hashlib.sha1(name_key.encode()).hexdigest()[:10]  # noqa: S324 - name only
        with self._lock:
            if ns in self._namespaces():
                self._delete_ns(ns)
            parent = self._ensure_parent(ep.interface, ep.vlan_id)
            if self._exists(tmp_if):
                self._ip("link", "del", "dev", tmp_if, check=False)
            try:
                if ep.mode == "ipvlan":
                    self._ip("link", "add", tmp_if, "link", parent, "type", "ipvlan", "mode", "l2")
                else:
                    self._ip("link", "add", tmp_if, "link", parent, "type", "macvlan", "mode", "bridge")
                    if ep.mac:
                        self._ip("link", "set", "dev", tmp_if, "address", ep.mac)
                self._ip("netns", "add", ns)
                self._ip("link", "set", "dev", tmp_if, "netns", ns)
            except Exception:
                self._ip("link", "del", "dev", tmp_if, check=False)  # do not leave a half-built interface behind
                self._ip("netns", "del", ns, check=False)
                raise
        self._ip("-n", ns, "link", "set", "dev", tmp_if, "name", "eth0")
        self._ip("-n", ns, "link", "set", "dev", "lo", "up")
        self._ip("-n", ns, "link", "set", "dev", "eth0", "up")
        self._ip("-n", ns, "addr", "add", f"{ep.ip}/{ep.prefix_len}", "dev", "eth0")
        if ep.gateway:
            self._ip("-n", ns, "route", "add", "default", "via", ep.gateway)
        for route in ep.routes:
            dst, _, via = route.partition(" via ")
            self._ip("-n", ns, "route", "add", dst.strip(), "via", via.strip())
        return EndpointHandle(device_id=ep.device_id, ip=ep.ip, bind_ip=ep.ip, namespace=ns, ifname="eth0",
                              mac=ep.mac)

    def destroy(self, handle: EndpointHandle) -> None:
        if handle.namespace:
            self._delete_ns(handle.namespace)

    def enter(self, handle: EndpointHandle) -> None:
        if handle.namespace:
            fd = os.open(f"/var/run/netns/{handle.namespace}", os.O_RDONLY)
            try:
                os.setns(fd, os.CLONE_NEWNET)  # affects only the calling thread
            finally:
                os.close(fd)

    def exec_prefix(self, handle: EndpointHandle) -> list[str]:
        return ["ip", "netns", "exec", handle.namespace] if handle.namespace else []

    def cleanup_all(self) -> None:
        prefix = ns_prefix()
        for ns in self._namespaces():
            if ns.startswith(prefix):
                self._delete_ns(ns)


def make_runtime(kind: str) -> EndpointRuntime:
    if kind == "netns":
        try:
            return NetnsRuntime()
        except ImportError as exc:
            log.warning("runtime.netns_unavailable", message=f"{exc}; falling back to local runtime")
    return LocalRuntime()


def has_tool(name: str) -> bool:
    return shutil.which(name) is not None


def run_quiet(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False, env={**os.environ, "LC_ALL": "C"})
