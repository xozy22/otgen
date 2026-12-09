"""The controller's own CA: certificates name every address, are issued again without breaking trust, and nodes and
the CLI move from the old pinned self-signed certificate to the CA without anyone touching them."""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
import socket
import ssl
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from conftest import free_port, wait_for
from otgen.controller.appliance import spki_pin
from otgen.controller.tls import TlsManager
from otgen.core.trust import UntrustedController, check_controller, der_fingerprint, issued_by, pem_fingerprint


def _sans(cert: x509.Certificate) -> set[str]:
    return {str(n.value) for n in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value}


def _old_self_signed(data_dir: Path) -> str:
    """What controllers before the CA created on first start: a self-signed certificate (fingerprint returned)."""
    tls_dir = data_dir / "tls"
    tls_dir.mkdir(parents=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "otgen controller (old)")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    (tls_dir / "controller.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                               serialization.PrivateFormat.PKCS8,
                                                               serialization.NoEncryption()))
    (tls_dir / "controller.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return der_fingerprint(cert.public_bytes(serialization.Encoding.DER))


def _leaf(port: int) -> bytes:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock, ctx.wrap_socket(sock) as tls_sock:
        der = tls_sock.getpeercert(binary_form=True)
    assert der
    return der


# ------------------------------------------------------------------------------------------- certificates
def test_a_new_controller_gets_a_ca_and_a_certificate_for_all_its_addresses(tmp_path: Path) -> None:
    tls = TlsManager(tmp_path)
    tls.prepare(["https://otgen.lab.example:8443"])
    assert not tls.legacy and tls.served_cert_path == tls.server_cert_path
    ca = tls.ca_cert()
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    leaf = tls.server_cert()
    assert issued_by(leaf.public_bytes(serialization.Encoding.DER), tls.ca_pem())
    assert {"localhost", "127.0.0.1", "otgen.lab.example"} <= _sans(leaf)
    # the served file carries the CA as chain, so browsers that trust the CA can build it
    assert tls.server_cert_path.read_text().count("BEGIN CERTIFICATE") == 2


def test_a_new_address_issues_the_certificate_again_with_the_same_key(tmp_path: Path) -> None:
    tls = TlsManager(tmp_path)
    tls.prepare()
    first = tls.server_cert()
    pin = spki_pin(tls.served_pem())
    assert tls.ensure_server_cert() is False  # nothing changed - nothing issued
    assert tls.ensure_server_cert(["https://10.99.0.7:8443"]) is True
    second = tls.server_cert()
    assert "10.99.0.7" in _sans(second) and second.serial_number != first.serial_number
    assert spki_pin(tls.served_pem()) == pin  # key pins (Proxmox node command) stay valid
    assert issued_by(second.public_bytes(serialization.Encoding.DER), tls.ca_pem())


def test_an_old_controller_keeps_its_certificate_until_it_switches(tmp_path: Path) -> None:
    old_fp = _old_self_signed(tmp_path)
    pin = spki_pin((tmp_path / "tls" / "controller.crt").read_bytes())
    tls = TlsManager(tmp_path)
    tls.prepare()
    assert tls.legacy and der_fingerprint(tls.served_cert().public_bytes(serialization.Encoding.DER)) == old_fp
    assert spki_pin(tls.server_cert().public_bytes(serialization.Encoding.PEM)) == pin  # same key
    assert tls.switch_to_ca() is True
    assert not tls.legacy and (tmp_path / "tls" / "controller.crt.legacy").exists()
    assert tls.switch_to_ca() is False


def test_trust_decisions(tmp_path: Path) -> None:
    one, other = TlsManager(tmp_path / "one"), TlsManager(tmp_path / "other")
    one.prepare()
    other.prepare()
    leaf = one.server_cert().public_bytes(serialization.Encoding.DER)
    assert check_controller(leaf, one.ca_pem(), None) == "ca"
    assert check_controller(leaf, None, der_fingerprint(leaf)) == "pinned"
    assert check_controller(leaf, other.ca_pem(), der_fingerprint(leaf)) == "pinned"
    assert check_controller(leaf, None, None) == "first_contact"
    with pytest.raises(UntrustedController):
        check_controller(leaf, other.ca_pem(), None)
    with pytest.raises(UntrustedController):
        check_controller(leaf, None, "ab" * 32)


# ------------------------------------------------------------------------------------------- a TLS controller
class TlsController:
    def __init__(self, base: str, port: int, app: Any, tls: TlsManager) -> None:
        self.base, self.port, self.app, self.tls = base, port, app, tls
        self.client = httpx.AsyncClient(base_url=base, verify=False, timeout=30)  # noqa: S501 - trust is under test

    @property
    def ctx(self) -> Any:
        return self.app.state.ctx


@pytest.fixture
async def tls_controller(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: Any) -> AsyncIterator[TlsController]:
    from otgen.controller import certs
    from otgen.controller.app import create_app
    from otgen.controller.config import BootstrapConfig
    from otgen.controller.main import reload_certificate

    monkeypatch.setattr(certs, "CHECK_INTERVAL_S", 0.3)
    data = tmp_path / "controller"
    data.mkdir()
    if getattr(request, "param", None) == "upgrade":
        _old_self_signed(data)
    tls = TlsManager(data)
    tls.prepare()
    port = free_port()
    cfg = BootstrapConfig(data_dir=data, host="127.0.0.1", port=port, tls=True, mdns=False)
    app = create_app(cfg, tls=tls)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on",
                            timeout_graceful_shutdown=3, ssl_certfile=str(tls.served_cert_path), ssl_keyfile=str(tls.key_path))
    tls.reload_hook = lambda: reload_certificate(config, tls)
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    await wait_for(lambda: server.started, 10, 0.05)
    ctl = TlsController(f"https://127.0.0.1:{port}", port, app, tls)
    r = await ctl.client.post("/api/v1/setup", json={"admin_username": "admin", "admin_password": "secret123",
                                                     "controller_address": ctl.base, "trusted_lab_mode": True})
    r.raise_for_status()
    yield ctl
    await ctl.client.aclose()
    server.should_exit = True
    await asyncio.wait_for(task, 10)


async def test_a_new_certificate_is_served_without_a_restart(tls_controller: TlsController) -> None:
    ctl = tls_controller
    before = await asyncio.to_thread(_leaf, ctl.port)
    await ctl.client.patch("/api/v1/settings", json={"controller_address": "https://otgen-ctl.example:8443"})
    after = await asyncio.to_thread(_leaf, ctl.port)
    assert after != before and issued_by(after, ctl.tls.ca_pem())
    assert "otgen-ctl.example" in _sans(x509.load_der_x509_certificate(after))
    status = (await ctl.client.get("/api/v1/tls")).json()
    assert status["mode"] == "ca" and "otgen-ctl.example" in status["names"]
    assert status["ca_fingerprint"].replace(":", "").lower() == ctl.tls.ca_fingerprint()
    # anyone may download the CA, it is no secret
    async with httpx.AsyncClient(verify=False) as anonymous:  # noqa: S501 - a first visitor knows nothing yet
        ca = await anonymous.get(f"{ctl.base}/api/v1/tls/ca.crt")
    assert ca.status_code == 200 and pem_fingerprint(ca.text) == ctl.tls.ca_fingerprint()


@pytest.mark.parametrize("tls_controller", ["upgrade"], indirect=True)
async def test_nodes_and_the_cli_move_to_the_ca_on_their_own(tls_controller: TlsController, agent_factory: Any,
                                                              tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctl = tls_controller
    assert ctl.tls.legacy
    old_fp = der_fingerprint(await asyncio.to_thread(_leaf, ctl.port))

    # the CLI logged in (before the node: the switch follows the node's first heartbeat) to the old version: it pinned the same certificate
    from otgen.cli import main

    monkeypatch.setattr(main, "CONFIG", tmp_path / "cli.json")
    token = (await ctl.client.post("/api/v1/tokens", json={"name": "cli", "role": "viewer"})).json()["token"]
    cfg = {"url": ctl.base, "token": token, "verify": False, "fingerprint": old_fp}
    assert await asyncio.to_thread(main.controller_trust, cfg) is False
    assert json.loads((tmp_path / "cli.json").read_text())["ca"] == ctl.tls.ca_pem()  # learned over the pin

    # a node of the old version: it pinned the self-signed certificate
    from otgen.agent.state import AgentState

    seeded = AgentState.load(tmp_path / "node1")
    seeded.controller_fingerprint = old_fp
    seeded.save()
    node = await agent_factory(ctl.base, "node1")
    await wait_for(lambda: node.adopted)
    await wait_for(lambda: node.state.controller_ca == ctl.tls.ca_pem())

    # every node trusts the CA (heartbeat) -> the controller switches by itself
    await wait_for(lambda: not ctl.tls.legacy, timeout=20)
    leaf = await asyncio.to_thread(_leaf, ctl.port)
    assert issued_by(leaf, ctl.tls.ca_pem()) and "127.0.0.1" in _sans(x509.load_der_x509_certificate(leaf))
    audit = (await ctl.client.get("/api/v1/audit")).json()
    assert any(a["action"] == "tls.switched" and a["username"] == "system" for a in audit)

    # the node comes back over the CA and forgets the old pin
    again = await agent_factory(ctl.base, "node1")
    await wait_for(lambda: again.adopted)
    assert again.state.controller_fingerprint is None and again.state.controller_ca == ctl.tls.ca_pem()

    # the CLI verifies the CA from now on
    cfg = json.loads((tmp_path / "cli.json").read_text())
    verify = await asyncio.to_thread(main.controller_trust, cfg)
    assert isinstance(verify, ssl.SSLContext)
    async with httpx.AsyncClient(base_url=ctl.base, verify=verify) as c:
        assert (await c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})).status_code == 200
    assert json.loads((tmp_path / "cli.json").read_text())["fingerprint"] is None


async def test_a_node_refuses_a_controller_of_another_ca(tls_controller: TlsController, agent_factory: Any,
                                                         tmp_path: Path) -> None:
    from otgen.agent.state import AgentState

    stranger = TlsManager(tmp_path / "stranger")
    stranger.prepare()
    seeded = AgentState.load(tmp_path / "node2")
    seeded.controller_ca = stranger.ca_pem()
    seeded.save()
    node = await agent_factory(tls_controller.base, "node2")
    await wait_for(lambda: node.status == "error")
    assert "certificate changed" in node.status_detail and not node.adopted


async def test_a_new_node_learns_the_ca_on_first_contact(tls_controller: TlsController, agent_factory: Any) -> None:
    node = await agent_factory(tls_controller.base, "node3")
    await wait_for(lambda: node.adopted)
    assert node.state.controller_ca == tls_controller.tls.ca_pem() and node.state.controller_fingerprint is None


@pytest.mark.parametrize("tls_controller", ["upgrade"], indirect=True)
async def test_an_administrator_can_switch_before_every_node_is_ready(tls_controller: TlsController) -> None:
    from otgen.controller.db import Node

    ctl = tls_controller
    async with ctl.ctx.db.sessionmaker() as s:  # an adopted node that is switched off: it cannot learn the CA now
        s.add(Node(id="offline1", name="otgen-node-9", public_key="x", status="adopted"))
        await s.commit()
    await asyncio.sleep(1)  # several checks: no automatic switch while a node is not ready
    status = (await ctl.client.get("/api/v1/tls")).json()
    assert status["mode"] == "legacy" and status["served_fingerprint"] != status["ca_fingerprint"]
    assert status["nodes"] == [{"id": "offline1", "name": "otgen-node-9", "online": False, "ready": False}]
    switched = (await ctl.client.post("/api/v1/tls/switch")).json()
    assert switched["mode"] == "ca" and not ctl.tls.legacy
    assert (await ctl.client.post("/api/v1/tls/switch")).status_code == 409
    audit = (await ctl.client.get("/api/v1/audit")).json()
    assert any(a["action"] == "tls.switched" and a["username"] == "admin" for a in audit)


def test_the_node_seed_carries_the_ca(tmp_path: Path) -> None:
    from otgen.controller.appliance import NodeNetwork, seed_files

    tls = TlsManager(tmp_path)
    tls.prepare()
    files = seed_files("otgen-node-5", "https://10.0.0.5:8443", None, NodeNetwork.parse(None, None, None, None),
                       ca_pem=tls.ca_pem())
    state = json.loads(files["user-data"].split("content: |\n", 1)[1].splitlines()[0])
    assert state == {"controller_url": "https://10.0.0.5:8443", "controller_ca": tls.ca_pem(),
                     "node_name": "otgen-node-5"}
