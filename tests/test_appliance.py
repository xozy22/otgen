"""Node appliance distribution: image upload/download, per-node seed, Proxmox command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from otgen.controller.appliance import (
    QCOW2_MAGIC,
    ApplianceError,
    ApplianceStore,
    NodeNetwork,
    ProxmoxTarget,
    build_seed_iso,
    cert_fingerprint,
    check_node_name,
    iso_tool,
    proxmox_script,
    seed_files,
    spki_pin,
)
from otgen.controller.tls import ensure_certificate

FAKE_QCOW2 = QCOW2_MAGIC + b"\x00\x00\x00\x03" + bytes(16) + (8 * 1024**3).to_bytes(8, "big") + bytes(1000)


def test_fingerprint_matches_what_the_agent_pins(tmp_path: Path) -> None:
    cert_path, _key, fp = ensure_certificate(tmp_path)
    assert cert_fingerprint(cert_path.read_bytes()) == fp
    assert spki_pin(cert_path.read_bytes()).startswith("sha256//")


def test_seed_presets_controller_trust_and_static_management_address() -> None:
    net = NodeNetwork.parse("BC:24:11:AA:BB:CC", "192.168.10.215/24", "192.168.10.1", "192.168.10.1, 9.9.9.9")
    files = seed_files("otgen-node-2", "https://192.168.10.210:8443", "ab" * 32, net,
                       "https://192.168.10.210:8443/api/v1/agent/package", "sha256//PIN=")
    user = files["user-data"]
    assert user.startswith("#cloud-config\n") and "hostname: otgen-node-2" in user
    state = json.loads(user.split("content: |\n", 1)[1].splitlines()[0])
    assert state == {"controller_url": "https://192.168.10.210:8443", "controller_fingerprint": "ab" * 32,
                     "node_name": "otgen-node-2"}
    assert "--pinnedpubkey sha256//PIN=" in user and "systemctl restart otgen-agent" in user
    netcfg = files["network-config"]
    assert 'macaddress: "bc:24:11:aa:bb:cc"' in netcfg and "addresses: [192.168.10.215/24]" in netcfg
    assert "via: 192.168.10.1" in netcfg and "addresses: [192.168.10.1, 9.9.9.9]" in netcfg
    assert "local-hostname: otgen-node-2" in files["meta-data"]


def test_seed_without_mac_uses_image_defaults_and_without_package_skips_agent_sync() -> None:
    files = seed_files("n1", "https://c:8443", "", NodeNetwork.parse(), None, None)
    assert "network-config" not in files and "runcmd" not in files["user-data"]
    dhcp = seed_files("n1", "https://c:8443", "", NodeNetwork.parse("bc:24:11:00:00:01"))
    assert "dhcp4: true" in dhcp["network-config"]


@pytest.mark.parametrize("kwargs, message", [
    ({"address": "192.168.10.215/24"}, "needs the MAC"),
    ({"mac": "bc:24:11:00:00:01", "address": "192.168.10.215"}, "with prefix"),
    ({"mac": "nope"}, "MAC address"),
    ({"mac": "bc:24:11:00:00:01", "address": "10.0.0.5/24", "gateway": "gw"}, "gateway"),
])
def test_network_input_is_validated(kwargs: dict[str, str], message: str) -> None:
    with pytest.raises(ApplianceError, match=message):
        NodeNetwork.parse(**kwargs)


@pytest.mark.parametrize("name", ["Node 2", "node;rm -rf /", "-node", "a" * 64, ""])
def test_node_names_are_safe_hostnames(name: str) -> None:
    with pytest.raises(ApplianceError):
        check_node_name(name)


@pytest.mark.parametrize("field, value", [("storage", "local; rm -rf /"), ("mgmt_bridge", "vmbr0 --delete"),
                                          ("trunk_bridge", "$(reboot)"), ("vmid", "12; reboot")])
def test_proxmox_fields_cannot_inject_shell(field: str, value: str) -> None:
    body = {"vmid": 1202, "name": "otgen-node-2", "storage": "local-lvm", "mgmt_bridge": "vmbr0", field: value}
    with pytest.raises(ApplianceError):
        ProxmoxTarget.parse(body)


def test_proxmox_script_creates_and_starts_the_vm() -> None:
    target = ProxmoxTarget.parse({"vmid": 1202, "name": "otgen-node-2", "storage": "main", "mgmt_bridge": "vmbr0",
                                  "trunk_bridge": "vmbr11"})
    script = proxmox_script(target, "https://192.168.10.210:8443", "123.abc", "sha256//PIN=", "f" * 64,
                            NodeNetwork.parse())
    assert "VMID=1202; NAME=otgen-node-2" in script
    assert "--pinnedpubkey sha256//PIN=" in script
    assert '"main:0,import-from=$IMG,discard=on"' in script
    assert '--net0 "virtio=$MAC,bridge=vmbr0" --net1 "virtio,bridge=vmbr11"' in script
    # the seed becomes a small second disk on the same storage - no ISO storage needed (often disabled)
    assert '--scsi1 "main:0,import-from=$SEED"' in script and ":iso/" not in script
    assert 'qm start "$VMID"' in script
    assert f"{'f' * 64}  $IMG" in script  # the image is only downloaded again when it changed


def test_download_links_expire_and_cannot_be_forged(tmp_path: Path) -> None:
    store = ApplianceStore(tmp_path)
    token = store.make_token(now=1_000_000)
    assert store.check_token(token, now=1_000_000 + 60)
    assert not store.check_token(token, now=1_000_000 + 3 * 3600)
    expires, sig = token.split(".")
    assert not store.check_token(f"{int(expires) + 3600}.{sig}", now=1_000_000)
    assert not store.check_token(None) and not store.check_token("garbage")


@pytest.mark.skipif(iso_tool() is None, reason="no ISO tool (genisoimage/mkisofs/xorriso) on this machine")
def test_seed_iso_is_a_cidata_volume() -> None:
    iso = build_seed_iso(seed_files("n1", "https://c:8443", "", NodeNetwork.parse()))
    assert iso[0x8001:0x8006] == b"CD001" and b"CIDATA" in iso[0x8028:0x8048].upper()


async def test_image_upload_and_download_through_the_api(controller: Any) -> None:
    await controller.setup_admin()
    c = controller.client
    assert (await c.get("/api/v1/appliance")).json()["node_image"] is None

    bad = await c.put("/api/v1/appliance/node-image", content=b"MZ not a disk image")
    assert bad.status_code == 400 and "qcow2" in bad.json()["detail"]

    up = await c.put("/api/v1/appliance/node-image?filename=otgen-node.qcow2", content=FAKE_QCOW2)
    assert up.status_code == 200, up.text
    meta = up.json()
    assert meta["size"] == len(FAKE_QCOW2) and meta["virtual_size"] == 8 * 1024**3
    info = (await c.get("/api/v1/appliance")).json()
    assert info["node_image"]["sha256"] == meta["sha256"]

    got = await c.get("/api/v1/appliance/download/otgen-node.qcow2")
    assert got.status_code == 200 and got.content == FAKE_QCOW2

    async with httpx.AsyncClient(base_url=controller.base) as anon:  # e.g. the Proxmox host running curl
        assert (await anon.get("/api/v1/appliance/download/otgen-node.qcow2")).status_code == 401
        token = ApplianceStore(controller.ctx.config.data_dir).make_token()
        ok = await anon.get(f"/api/v1/appliance/download/otgen-node.qcow2?token={token}")
        assert ok.status_code == 200 and ok.content == FAKE_QCOW2


def test_build_script_import_offers_the_image(tmp_path: Path) -> None:
    from otgen.controller.appliance import main

    src = tmp_path / "otgen-node.qcow2"
    src.write_bytes(FAKE_QCOW2)
    assert main([str(src), "--data-dir", str(tmp_path / "ctl")]) == 0
    info = ApplianceStore(tmp_path / "ctl").info()
    assert info and info["size"] == len(FAKE_QCOW2) and info["uploaded_by"] == "appliance build"
    bad = tmp_path / "x.iso"
    bad.write_bytes(b"CD001")
    assert main([str(bad), "--data-dir", str(tmp_path / "ctl")]) == 1
