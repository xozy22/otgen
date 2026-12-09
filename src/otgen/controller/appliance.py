"""Node appliance distribution: the controller hands out the node VM image and a per-node cloud-init seed.

An administrator uploads the node image once (qcow2, as built by deploy/appliance). The controller then offers it

* as qcow2 (Proxmox VE, KVM) and as VMDK (VMware; converted once with qemu-img and cached),
* with a small cloud-init seed ISO per node: node name, management IP (or DHCP), this controller's address and its
  CA (or, for an older self-signed certificate, its fingerprint). The node finds and trusts exactly this controller, also where mDNS does not
  reach, and pulls the controller's agent version on first boot so both always match,
* as a ready-to-paste command for the Proxmox shell that downloads both straight from the controller (pinned to the
  controller's public key, through a link valid for two hours), creates the VM and starts it. The seed is attached
  as a small second disk on the same storage: cloud-init finds a "cidata" volume on any drive, so no ISO storage is
  needed (the "local" directory storage is often disabled on Proxmox hosts).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

NODE_IMAGE = "otgen-node.qcow2"
QCOW2_MAGIC = b"QFI\xfb"
MAX_IMAGE_BYTES = 20 * 1024**3
TOKEN_TTL_S = 2 * 3600
FORMATS = ("qcow2", "vmdk")

_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PVE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


class ApplianceError(Exception):
    """A user-facing problem (shown as is)."""


@dataclass(frozen=True)
class NodeNetwork:
    """Management network of a new node: DHCP, or a static address. Needs the NIC's MAC to apply to that NIC only."""

    mac: str | None = None
    address: str | None = None  # CIDR, e.g. 192.168.10.215/24
    gateway: str | None = None
    dns: tuple[str, ...] = ()

    @classmethod
    def parse(cls, mac: str | None = None, address: str | None = None, gateway: str | None = None,
              dns: str | list[str] | None = None) -> NodeNetwork:
        mac_n = (mac or "").strip().lower() or None
        if mac_n and not _MAC.match(mac_n):
            raise ApplianceError("The MAC address must look like bc:24:11:12:34:56.")
        addr = (address or "").strip() or None
        if addr:
            try:
                iface = ipaddress.ip_interface(addr)
            except ValueError as exc:
                raise ApplianceError("The management address must be an IPv4 address with prefix, "
                                     "e.g. 192.168.10.215/24.") from exc
            if iface.version != 4 or iface.network.prefixlen in (0, 32):
                raise ApplianceError("The management address must be an IPv4 address with prefix, "
                                     "e.g. 192.168.10.215/24.")
            addr = str(iface)
        gw = (gateway or "").strip() or None
        if gw:
            try:
                gw = str(ipaddress.IPv4Address(gw))
            except ValueError as exc:
                raise ApplianceError("The gateway must be an IPv4 address.") from exc
        raw_dns = dns.split(",") if isinstance(dns, str) else (dns or [])
        servers = []
        for d in (x.strip() for x in raw_dns):
            if not d:
                continue
            try:
                servers.append(str(ipaddress.IPv4Address(d)))
            except ValueError as exc:
                raise ApplianceError(f"DNS server '{d}' is not an IPv4 address.") from exc
        if addr and not mac_n:
            raise ApplianceError("A static management address needs the MAC address of the management NIC.")
        return cls(mac_n, addr, gw, tuple(servers))


def check_node_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not _NAME.match(name):
        raise ApplianceError("Node names may use lower-case letters, digits and '-' (up to 63 characters), "
                             "e.g. otgen-node-2.")
    return name


def spki_pin(cert_pem: bytes) -> str:
    """curl --pinnedpubkey value (sha256 of the public key) for the controller certificate."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256//" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def cert_fingerprint(cert_pem: bytes) -> str:
    """Fingerprint the node agent pins: sha256 over the DER certificate, lower-case hex without colons."""
    der = x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


# ------------------------------------------------------------------------------------------- cloud-init seed
def seed_files(name: str, controller_url: str, fingerprint: str | None, network: NodeNetwork,
               agent_package_url: str | None = None, pin: str | None = None,
               ca_pem: str | None = None) -> dict[str, str]:
    """Contents of a NoCloud seed (user-data, meta-data, network-config) for one node."""
    state: dict[str, str] = {"controller_url": controller_url}
    if fingerprint:
        state["controller_fingerprint"] = fingerprint
    if ca_pem:
        state["controller_ca"] = ca_pem
    state["node_name"] = name
    lines = [
        "#cloud-config",
        f"hostname: {name}",
        "preserve_hostname: false",
        "write_files:",
        "  - path: /var/lib/otgen-agent/state.json",
        "    permissions: '0600'",
        "    content: |",
        f"      {json.dumps(state)}",
    ]
    if agent_package_url and pin:
        # bring the agent to the controller's version (pinned to the controller's key, no CA needed)
        sync = (f"mkdir -p /var/tmp/otgen-pkg && cd /var/tmp/otgen-pkg && rm -f ./*.whl && "
                f"curl -fsSk --pinnedpubkey {shlex.quote(pin)} -OJ {shlex.quote(agent_package_url)} && "
                "/opt/otgen/bin/python -m pip install -q --no-deps --force-reinstall ./otgen-*.whl && "
                "systemctl restart otgen-agent")
        lines += ["runcmd:", f"  - [sh, -c, {json.dumps(sync)}]"]
    files = {
        "user-data": "\n".join(lines) + "\n",
        "meta-data": f"instance-id: otgen-{name}-{secrets.token_hex(4)}\nlocal-hostname: {name}\n",
    }
    if network.mac:
        eth = [f"      macaddress: \"{network.mac}\"", "    set-name: eth0"]
        if network.address:
            eth += ["    dhcp4: false", f"    addresses: [{network.address}]"]
            if network.gateway:
                eth += [f"    routes: [{{to: default, via: {network.gateway}}}]"]
            if network.dns:
                eth += [f"    nameservers: {{addresses: [{', '.join(network.dns)}]}}"]
        else:
            eth += ["    dhcp4: true"]
        files["network-config"] = "\n".join(["version: 2", "ethernets:", "  mgmt:", "    match:", *eth]) + "\n"
    return files


def iso_tool() -> list[str] | None:
    for tool in ("genisoimage", "mkisofs"):
        if path := shutil.which(tool):
            return [path]
    if path := shutil.which("xorriso"):
        return [path, "-as", "mkisofs"]
    return None


def build_seed_iso(files: dict[str, str]) -> bytes:
    tool = iso_tool()
    if tool is None:
        raise ApplianceError("This controller cannot create ISO files (genisoimage, mkisofs or xorriso is missing).")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for fname, content in files.items():
            (d / fname).write_text(content, encoding="utf-8")
        out = d / "seed.iso"
        subprocess.run([*tool, "-quiet", "-output", str(out), "-volid", "cidata", "-joliet", "-rock",
                        *[str(d / f) for f in files]], check=True, capture_output=True, timeout=60)
        return out.read_bytes()


# ------------------------------------------------------------------------------------------- Proxmox command
@dataclass(frozen=True)
class ProxmoxTarget:
    vmid: int
    name: str
    storage: str
    mgmt_bridge: str
    trunk_bridge: str | None
    memory_mb: int = 2048
    cores: int = 2

    @classmethod
    def parse(cls, body: dict[str, Any]) -> ProxmoxTarget:
        try:
            vmid = int(body.get("vmid"))  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ApplianceError("The VM ID must be a number.") from exc
        if not 100 <= vmid <= 999_999_999:
            raise ApplianceError("The VM ID must be between 100 and 999999999.")
        fields: dict[str, str | None] = {}
        for key, label, required in (("storage", "Disk storage", True), ("mgmt_bridge", "Management bridge", True),
                                     ("trunk_bridge", "Test bridge", False)):
            value = str(body.get(key) or "").strip()
            if not value and not required:
                fields[key] = None
                continue
            if not _PVE_ID.match(value):
                raise ApplianceError(f"{label}: use letters, digits, '.', '_' or '-' (e.g. local-lvm, vmbr0).")
            fields[key] = value
        memory = int(body.get("memory_mb") or 2048)
        cores = int(body.get("cores") or 2)
        if not 1024 <= memory <= 65536 or not 1 <= cores <= 32:
            raise ApplianceError("Memory must be 1024-65536 MB and cores 1-32.")
        return cls(vmid, check_node_name(str(body.get("name") or "")), str(fields["storage"]),
                   str(fields["mgmt_bridge"]), fields["trunk_bridge"], memory, cores)


def proxmox_script(target: ProxmoxTarget, base_url: str, token: str, pin: str, image_sha256: str,
                   network: NodeNetwork) -> str:
    """Shell commands for the Proxmox host that create and start one node from this controller's image."""
    q = shlex.quote
    seed_query = f"token={token}&name={target.name}"
    if network.address:
        seed_query += f"&address={network.address}"
        if network.gateway:
            seed_query += f"&gateway={network.gateway}"
        if network.dns:
            seed_query += f"&dns={','.join(network.dns)}"
    image_url = f"{base_url}/api/v1/appliance/download/{NODE_IMAGE}?token={token}"
    seed_url = f"{base_url}/api/v1/appliance/seed.iso?{seed_query}&mac="
    net1 = f' --net1 "virtio,bridge={target.trunk_bridge}"' if target.trunk_bridge else ""
    return "\n".join([
        f"# otgen node '{target.name}' - paste into the shell of the Proxmox host (as root).",
        f"# The download link is valid until {datetime.fromtimestamp(time.time() + TOKEN_TTL_S, UTC):%H:%M} UTC.",
        "set -euo pipefail",
        f"VMID={target.vmid}; NAME={q(target.name)}",
        f"GET=(curl -fSk --pinnedpubkey {q(pin)})",
        'if qm status "$VMID" >/dev/null 2>&1; then echo "VM $VMID already exists - choose another VM ID." >&2; exit 1; fi',
        'MAC="BC:24:11:$(od -An -N3 -tx1 /dev/urandom | tr -d " \\n" | sed "s/../&:/g;s/:$//" | tr a-f A-F)"',
        "mkdir -p /var/tmp/otgen",
        f'IMG=/var/tmp/otgen/{NODE_IMAGE}',
        f'if ! echo "{image_sha256}  $IMG" | sha256sum -c --quiet 2>/dev/null; then',
        f'  "${{GET[@]}}" -o "$IMG" {q(image_url)}',
        "fi",
        f'SEED=/var/tmp/otgen/otgen-seed-{target.name}.img',
        f'"${{GET[@]}}" -o "$SEED" {q(seed_url)}"$MAC"',
        f'qm create "$VMID" --name "$NAME" --memory {target.memory_mb} --cores {target.cores} --cpu host '
        f'--ostype l26 --agent 1 --tags otgen --scsihw virtio-scsi-single \\',
        f'  --net0 "virtio=$MAC,bridge={target.mgmt_bridge}"{net1} \\',
        f'  --scsi0 "{target.storage}:0,import-from=$IMG,discard=on" --boot order=scsi0 \\',
        f'  --scsi1 "{target.storage}:0,import-from=$SEED"',
        'rm -f "$SEED"',
        'qm start "$VMID"',
        'echo "Node $NAME (VM $VMID) is starting. It appears on the otgen Nodes page within about a minute."',
    ]) + "\n"


# ------------------------------------------------------------------------------------------- image store
class ApplianceStore:
    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "appliance"
        self._convert_lock = asyncio.Lock()

    @property
    def image(self) -> Path:
        return self.dir / NODE_IMAGE

    @property
    def _meta(self) -> Path:
        return self.dir / "otgen-node.json"

    def info(self) -> dict[str, Any] | None:
        if not self.image.exists() or not self._meta.exists():
            return None
        meta: dict[str, Any] = json.loads(self._meta.read_text())
        return meta

    # ---- download links
    def _key(self) -> bytes:
        path = self.dir / "download.key"
        if not path.exists():
            self.dir.mkdir(parents=True, exist_ok=True)
            path.write_bytes(secrets.token_bytes(32))
            with contextlib.suppress(OSError):
                path.chmod(0o600)
        return path.read_bytes()

    def make_token(self, now: float | None = None) -> str:
        expires = int((now or time.time()) + TOKEN_TTL_S)
        sig = hmac.new(self._key(), f"appliance:{expires}".encode(), hashlib.sha256).hexdigest()[:32]
        return f"{expires}.{sig}"

    def check_token(self, token: str | None, now: float | None = None) -> bool:
        if not token or "." not in token:
            return False
        expires, _, sig = token.partition(".")
        if not expires.isdigit() or int(expires) < (now or time.time()):
            return False
        good = hmac.new(self._key(), f"appliance:{expires}".encode(), hashlib.sha256).hexdigest()[:32]
        return hmac.compare_digest(good, sig)

    # ---- upload
    async def save_upload(self, chunks: AsyncIterator[bytes], filename: str, username: str) -> dict[str, Any]:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / f".upload-{secrets.token_hex(4)}"
        digest = hashlib.sha256()
        size = 0
        try:
            with tmp.open("wb") as fh:
                async for chunk in chunks:
                    if not chunk:
                        continue
                    if size == 0 and not chunk.startswith(QCOW2_MAGIC):
                        raise ApplianceError("This is not a qcow2 disk image. Upload the otgen-node.qcow2 file "
                                             "built by the otgen appliance build.")
                    size += len(chunk)
                    if size > MAX_IMAGE_BYTES:
                        raise ApplianceError("The image is larger than 20 GB.")
                    digest.update(chunk)
                    await asyncio.to_thread(fh.write, chunk)
            if size == 0:
                raise ApplianceError("The upload was empty.")
            virtual = await asyncio.to_thread(_virtual_size, tmp)
            tmp.replace(self.image)
        finally:
            tmp.unlink(missing_ok=True)
        return self._activate(filename, size, virtual, digest.hexdigest(), username)

    def import_file(self, source: Path, username: str = "appliance build") -> dict[str, Any]:
        """Offer a node image that is already on this machine (used by the appliance build)."""
        with source.open("rb") as fh:
            if fh.read(4) != QCOW2_MAGIC:
                raise ApplianceError(f"{source} is not a qcow2 disk image.")
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / f".import-{secrets.token_hex(4)}"
        digest = hashlib.sha256()
        try:
            with source.open("rb") as src, tmp.open("wb") as dst:
                while chunk := src.read(1 << 20):
                    digest.update(chunk)
                    dst.write(chunk)
            size = tmp.stat().st_size
            virtual = _virtual_size(tmp)
            tmp.replace(self.image)
        finally:
            tmp.unlink(missing_ok=True)
        return self._activate(source.name, size, virtual, digest.hexdigest(), username)

    def _activate(self, original: str, size: int, virtual: int | None, sha256: str, username: str) -> dict[str, Any]:
        for f in self.dir.glob("otgen-node.*"):  # converted formats of the previous image
            if f.suffix not in (".qcow2", ".json"):
                f.unlink(missing_ok=True)
        meta = {"filename": NODE_IMAGE, "original_name": original, "size": size, "virtual_size": virtual,
                "sha256": sha256, "uploaded_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "uploaded_by": username}
        self._meta.write_text(json.dumps(meta, indent=1))
        return meta

    def delete(self) -> None:
        for f in self.dir.glob("otgen-node.*"):
            f.unlink(missing_ok=True)

    # ---- formats
    async def file_for(self, fmt: str) -> Path:
        info = self.info()
        if info is None:
            raise ApplianceError("No node image has been uploaded to this controller yet.")
        if fmt == "qcow2":
            return self.image
        if fmt != "vmdk":
            raise ApplianceError(f"Unknown format '{fmt}'. Available: {', '.join(FORMATS)}.")
        out = self.dir / "otgen-node.vmdk"
        async with self._convert_lock:
            if not out.exists():
                qemu_img = shutil.which("qemu-img")
                if qemu_img is None:
                    raise ApplianceError("This controller cannot convert disk images (qemu-img is missing).")
                tmp = self.dir / ".otgen-node.vmdk.tmp"
                proc = await asyncio.create_subprocess_exec(
                    qemu_img, "convert", "-O", "vmdk", "-o", "subformat=streamOptimized", str(self.image), str(tmp),
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
                _, err = await proc.communicate()
                if proc.returncode != 0:
                    tmp.unlink(missing_ok=True)
                    raise ApplianceError(f"Converting the image failed: {err.decode(errors='replace')[:300]}")
                tmp.replace(out)
        return out


def _virtual_size(path: Path) -> int | None:
    """Disk size the VM sees (qcow2 header bytes 24-31), without needing qemu-img."""
    with path.open("rb") as fh:
        head = fh.read(32)
    return int.from_bytes(head[24:32], "big") if len(head) >= 32 and head.startswith(QCOW2_MAGIC) else None


def main(argv: list[str] | None = None) -> int:
    """python -m otgen.controller.appliance IMAGE [--data-dir DIR]: offer IMAGE as the node download."""
    import argparse

    from otgen.controller.config import BootstrapConfig

    parser = argparse.ArgumentParser(prog="python -m otgen.controller.appliance",
                                     description="Offer a node image (qcow2) on this controller's Nodes page.")
    parser.add_argument("image", type=Path)
    parser.add_argument("--data-dir", type=Path, default=None, help="controller data directory (default: as the service)")
    args = parser.parse_args(argv)
    data_dir = args.data_dir or BootstrapConfig().data_dir
    try:
        meta = ApplianceStore(data_dir).import_file(args.image)
    except (ApplianceError, OSError) as exc:
        print(f"error: {exc}")
        return 1
    print(f"Node image offered: {meta['size'] / 1e6:.0f} MB, sha256 {meta['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
