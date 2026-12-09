"""FortiOS REST API client (reading, and writing for the configuration push) and simplified first-match
policy evaluation."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

import httpx


class FortiGateApiError(Exception):
    """The FortiGate refused a request; the message says why in words."""

    @classmethod
    def from_response(cls, method: str, path: str, status: int, data: Any) -> FortiGateApiError:
        detail = data.get("cli_error") if isinstance(data, dict) else None
        code = data.get("error") if isinstance(data, dict) else None
        if status == 401:
            msg = "The API token was refused - check the token and the trusted hosts of the API admin."
        elif status == 403:
            msg = "The API admin may not change this - give its admin profile read-write access."
        elif status == 424 or code == -23:
            msg = "The object is still in use by another object."
        elif code == -5:
            msg = "An object with this name already exists."
        else:
            msg = f"The firewall answered {status}" + (f" (error {code})" if code is not None else "")
        if detail:
            msg += f" - {str(detail).strip()}"
        return cls(f"{method} {path.replace('/api/v2/cmdb/', '')}: {msg}")


def _backup_error(resp: httpx.Response) -> str | None:
    """The error of a backup answer that is JSON instead of a configuration file."""
    if not resp.content.lstrip().startswith(b"{"):
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    results = data.get("results")
    err = (results.get("error") if isinstance(results, dict) else None) or data.get("error")
    if err is None and data.get("status") == "error":
        err = f"HTTP {data.get('http_status', resp.status_code)}"
    return str(err) if err is not None else "the firewall answered with a message instead of a configuration"


class FortiGateClient:
    def __init__(self, host: str, token: str, verify_tls: bool = False, vdom: str | None = None,
                 port: int = 443, timeout: float = 15) -> None:
        base = host if host.startswith("http") else f"https://{host}:{port}"
        self.base = base.rstrip("/")
        self.vdom = vdom
        self._client = httpx.AsyncClient(base_url=self.base, verify=verify_tls, timeout=timeout,
                                         headers={"Authorization": f"Bearer {token}"})

    async def close(self) -> None:
        await self._client.aclose()

    async def get(self, path: str, **params: Any) -> Any:
        if self.vdom:
            params.setdefault("vdom", self.vdom)
        resp = await self._client.get(path, params=params)
        resp.raise_for_status()
        data = resp.json()
        return data.get("results", data)

    async def _write(self, method: str, path: str, body: dict[str, Any] | None = None, **params: Any) -> Any:
        if self.vdom:
            params.setdefault("vdom", self.vdom)
        resp = await self._client.request(method, path, params=params, json=body)
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if resp.status_code >= 400 or (isinstance(data, dict) and data.get("status") == "error"):
            raise FortiGateApiError.from_response(method, path, resp.status_code, data)
        return data

    async def post(self, path: str, body: dict[str, Any], **params: Any) -> Any:
        return await self._write("POST", path, body, **params)

    async def put(self, path: str, body: dict[str, Any], **params: Any) -> Any:
        return await self._write("PUT", path, body, **params)

    async def delete(self, path: str, **params: Any) -> Any:
        return await self._write("DELETE", path, None, **params)

    async def backup(self, password: str | None = None) -> tuple[bytes, str | None]:
        """Full configuration backup: (configuration, password needed to restore it or None).

        FortiOS up to 7.4 answers a GET; 7.6 wants POST; 8.0.1 and later refuse an unprotected backup
        ("config_backup_protection_required") - then the secrets in it are encrypted with `password`.
        Error answers come back as JSON with status 200, so the content is checked before it counts as a backup.
        """
        path = "/api/v2/monitor/system/config/backup"
        resp = await self._client.get(path, params={"scope": "global"})
        if resp.status_code in (404, 405):
            resp = await self._client.post(path, params={"scope": "global"})
        used: str | None = None
        if password and _backup_error(resp) == "config_backup_protection_required":
            used = password
            resp = await self._client.post(path, params={"scope": "global", "password": password,
                                                         "encrypt_mode": "sensitive"})
        error = _backup_error(resp)
        if resp.status_code >= 400 or error:
            raise FortiGateApiError.from_response("POST", "config backup", resp.status_code,
                                                  {"cli_error": error} if error else {})
        if len(resp.content) < 200:
            raise FortiGateApiError("config backup: the firewall returned an empty configuration.")
        return resp.content, used

    async def status(self) -> dict[str, Any]:
        resp = await self._client.get("/api/v2/monitor/system/status")
        resp.raise_for_status()
        data = resp.json()
        results = data.get("results", {})
        return {"version": data.get("version"), "serial": data.get("serial"), "build": data.get("build"),
                "hostname": results.get("hostname"), "model": results.get("model_name") or results.get("model")}

    async def snapshot(self) -> dict[str, Any]:
        """Everything needed for policy evaluation and run snapshots."""
        policies = await self.get("/api/v2/cmdb/firewall/policy")
        addresses = await self.get("/api/v2/cmdb/firewall/address")
        addrgrps = await self.get("/api/v2/cmdb/firewall/addrgrp")
        services = await self.get("/api/v2/cmdb/firewall.service/custom")
        servicegrps = await self.get("/api/v2/cmdb/firewall.service/group")
        interfaces = await self.get("/api/v2/cmdb/system/interface")
        zones = await self.get("/api/v2/cmdb/system/zone")
        return {"policies": policies, "addresses": addresses, "addrgrps": addrgrps, "services": services,
                "servicegrps": servicegrps, "interfaces": interfaces, "zones": zones}

    async def interface_addresses(self) -> list[dict[str, Any]]:
        """Interfaces with an IPv4 address (name, ip, prefix length, VLAN ID, parent) - for the topology view."""
        out = []
        for i in await self.get("/api/v2/cmdb/system/interface") or []:
            ip, _, mask = str(i.get("ip") or "").partition(" ")
            if not ip or ip == "0.0.0.0":
                continue
            try:
                prefix = ipaddress.ip_network(f"0.0.0.0/{mask or '32'}").prefixlen
            except ValueError:
                prefix = 32
            out.append({"name": i.get("name"), "ip": ip, "prefix": prefix, "vlan_id": i.get("vlanid") or None,
                        "parent": i.get("interface") or None, "alias": i.get("alias") or None})
        return out

    async def ipsec_status(self) -> list[dict[str, Any]]:
        tunnels = await self.get("/api/v2/monitor/vpn/ipsec")
        out = []
        for t in tunnels or []:
            proxies = t.get("proxyid", [])
            up = any(p.get("status") == "up" for p in proxies)
            out.append({"name": t.get("name"), "remote": t.get("rgwy"), "up": up,
                        "incoming_bytes": t.get("incoming_bytes"), "outgoing_bytes": t.get("outgoing_bytes")})
        return out

    async def license_status(self) -> dict[str, Any]:
        return await self.get("/api/v2/monitor/license/status")  # type: ignore[no-any-return]


# ------------------------------------------------------------------------------------- policy evaluation

def _names(items: list[dict[str, Any]] | None) -> list[str]:
    return [i.get("name", "") for i in items or []]


@dataclass
class PolicyDecision:
    policy_id: int | None
    policy_name: str
    action: str  # accept | deny
    reason: str
    app_control: bool = False
    ips: bool = False


class PolicyModel:
    """Simplified FortiOS first-match evaluation (IPv4, interface/zone, address, service).

    Not modelled: schedules, users/groups, ISDB objects, VIPs, central NAT, SD-WAN rules. Results are therefore
    presented as *expected* behaviour to be verified by an actual run.
    """

    def __init__(self, snap: dict[str, Any]) -> None:
        self.policies = sorted(snap.get("policies", []), key=lambda p: p.get("policyid", 0))
        self.addresses = {a["name"]: a for a in snap.get("addresses", [])}
        self.addrgrps = {g["name"]: _names(g.get("member")) for g in snap.get("addrgrps", [])}
        self.services = {x["name"]: x for x in snap.get("services", [])}
        self.servicegrps = {g["name"]: _names(g.get("member")) for g in snap.get("servicegrps", [])}
        self.zones = {z["name"]: _names(z.get("interface")) for z in snap.get("zones", [])}
        self.interfaces: list[tuple[str, ipaddress.IPv4Network]] = []
        for i in snap.get("interfaces", []):
            ip = str(i.get("ip", "")).split()
            if len(ip) == 2 and ip[0] != "0.0.0.0":
                try:
                    self.interfaces.append((i["name"], ipaddress.ip_network(f"{ip[0]}/{ip[1]}", strict=False)))
                except ValueError:
                    continue

    def interface_for(self, ip: str) -> str | None:
        addr = ipaddress.ip_address(ip)
        best = None
        for name, net in self.interfaces:
            if addr in net and (best is None or net.prefixlen > best[1].prefixlen):
                best = (name, net)
        return best[0] if best else None

    def _intf_match(self, policy_intfs: list[str], intf: str | None) -> bool:
        if "any" in policy_intfs:
            return True
        if intf is None:
            return False
        for name in policy_intfs:
            if name == intf or intf in self.zones.get(name, []):
                return True
        return False

    def _addr_match(self, names: list[str], ip: str, depth: int = 0) -> bool:
        addr = ipaddress.ip_address(ip)
        for name in names:
            if name == "all":
                return True
            if name in self.addrgrps and depth < 5:
                if self._addr_match(self.addrgrps[name], ip, depth + 1):
                    return True
                continue
            obj = self.addresses.get(name)
            if not obj:
                continue
            kind = obj.get("type", "ipmask")
            if kind == "ipmask":
                parts = str(obj.get("subnet", "")).split()
                if len(parts) == 2 and addr in ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False):
                    return True
            elif kind == "iprange":
                lo, hi = obj.get("start-ip"), obj.get("end-ip")
                if lo and hi and ipaddress.ip_address(lo) <= addr <= ipaddress.ip_address(hi):
                    return True
        return False

    def _svc_match(self, names: list[str], proto: str, port: int | None, depth: int = 0) -> bool:
        for name in names:
            if name in ("ALL", "ALL_TCP" if proto == "tcp" else "-", "ALL_UDP" if proto == "udp" else "-"):
                return True
            if name in ("ALL_ICMP", "PING") and proto == "icmp":
                return True
            if name in self.servicegrps and depth < 5:
                if self._svc_match(self.servicegrps[name], proto, port, depth + 1):
                    return True
                continue
            svc = self.services.get(name)
            if not svc or port is None:
                continue
            ranges = str(svc.get(f"{proto}-portrange", "")).split()
            for r in ranges:
                dst = r.split(":")[0]
                lo, _, hi = dst.partition("-")
                if lo.isdigit() and int(lo) <= port <= int(hi or lo):
                    return True
        return False

    def evaluate(self, src_ip: str, dst_ip: str, proto: str, port: int | None) -> PolicyDecision:
        src_if, dst_if = self.interface_for(src_ip), self.interface_for(dst_ip)
        for p in self.policies:
            if p.get("status", "enable") != "enable":
                continue
            if not self._intf_match(_names(p.get("srcintf")), src_if):
                continue
            if not self._intf_match(_names(p.get("dstintf")), dst_if):
                continue
            if not self._addr_match(_names(p.get("srcaddr")), src_ip):
                continue
            if not self._addr_match(_names(p.get("dstaddr")), dst_ip):
                continue
            if not self._svc_match(_names(p.get("service")), proto, port):
                continue
            return PolicyDecision(p.get("policyid"), p.get("name", ""), p.get("action", "deny"),
                                  f"First matching policy ({src_if} -> {dst_if})",
                                  app_control=bool(p.get("application-list")), ips=bool(p.get("ips-sensor")))
        return PolicyDecision(0, "Implicit deny", "deny", f"No policy matches ({src_if} -> {dst_if})")
