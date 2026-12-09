"""The controller's TLS certificate, issued by the controller's own small certificate authority (CA).

Files in ``<data_dir>/tls``:

* ``ca.crt`` / ``ca.key`` - the otgen CA of this controller, created once (10 years). Nodes, the CLI and - after a
  one-time import - browsers and AI assistants trust this CA instead of one particular certificate.
* ``server.crt`` - the certificate the controller serves (followed by ``ca.crt`` as chain), signed by the CA. It names
  the host name, every address of this machine and the address set in Settings, and is issued again on its own when
  one of them changes or it is less than 60 days from expiry. Nothing has to be done by hand after an IP change.
* ``controller.key`` - the server's private key. It is kept when the certificate is issued again, so key pins (the
  Proxmox node command pins it) stay valid.
* ``controller.crt`` - the self-signed certificate of older versions. While it exists the controller keeps serving it
  ("legacy"): nodes pinned it, so they first learn the CA over their trusted connection; then the controller switches
  (automatically once every node is ready, or by an administrator) and renames it to ``controller.crt.legacy``.
"""

from __future__ import annotations

import datetime
import ipaddress
import socket
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from otgen.core.logging import get_logger
from otgen.core.trust import der_fingerprint, issued_by, pretty

log = get_logger(__name__)

CA_DAYS = 3650
SERVER_DAYS = 730
RENEW_BEFORE_DAYS = 60

Name = x509.DNSName | x509.IPAddress


def pretty_fingerprint(fp: str) -> str:
    return pretty(fp)


def cert_fingerprint(cert: x509.Certificate) -> str:
    """sha256 over the DER certificate, lower-case hex without colons."""
    return der_fingerprint(cert.public_bytes(serialization.Encoding.DER))


def local_addresses() -> list[str]:
    """IP addresses of this machine that clients may use (no link-local)."""
    out: list[str] = []
    try:
        import psutil

        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                try:
                    ip = ipaddress.ip_address(a.address.split("%")[0])
                except ValueError:
                    continue
                if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                    continue
                out.append(str(ip))
    except Exception as exc:
        log.warning("tls.addresses_failed", error=str(exc))
    return out


def _name(value: str) -> Name | None:
    value = value.strip().strip("[]").lower()
    if not value:
        return None
    try:
        return x509.IPAddress(ipaddress.ip_address(value))
    except ValueError:
        return x509.DNSName(value) if all(c.isalnum() or c in "-._" for c in value) else None


def host_of(address: str | None) -> str | None:
    """Host part of a controller address such as https://10.0.0.5:8443 (None if empty)."""
    if not address:
        return None
    parts = urlsplit(address if "//" in address else f"//{address}")
    return parts.hostname


def _key_text(n: Name) -> str:
    return f"ip:{n.value}" if isinstance(n, x509.IPAddress) else f"dns:{n.value}"


class TlsManager:
    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "tls"
        self.ca_cert_path = self.dir / "ca.crt"
        self.ca_key_path = self.dir / "ca.key"
        self.server_cert_path = self.dir / "server.crt"
        self.key_path = self.dir / "controller.key"
        self.legacy_path = self.dir / "controller.crt"
        self.reload_hook: Callable[[], None] | None = None  # set by the server: load the served certificate again

    # ------------------------------------------------------------------ state
    @property
    def legacy(self) -> bool:
        """True while the self-signed certificate of an older version is still served."""
        return self.legacy_path.exists()

    @property
    def served_cert_path(self) -> Path:
        return self.legacy_path if self.legacy else self.server_cert_path

    def ca_pem(self) -> str:
        return self.ca_cert_path.read_text()

    def ca_cert(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())

    def ca_fingerprint(self) -> str:
        return cert_fingerprint(self.ca_cert())

    def server_cert(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.server_cert_path.read_bytes())

    def served_cert(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.served_cert_path.read_bytes())

    def served_pem(self) -> bytes:
        """The leaf certificate that clients see (PEM, without the chain)."""
        return self.served_cert().public_bytes(serialization.Encoding.PEM)

    def names(self) -> list[str]:
        """Names and addresses the issued server certificate is valid for."""
        if not self.server_cert_path.exists():
            return []
        san = self.server_cert().extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return [str(n.value) for n in san]

    def info(self) -> dict[str, Any]:
        cert = self.server_cert()
        return {
            "mode": "legacy" if self.legacy else "ca",
            "ca_fingerprint": pretty_fingerprint(self.ca_fingerprint()),
            "ca_not_after": self.ca_cert().not_valid_after_utc.isoformat(),
            "names": self.names(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "issued_at": cert.not_valid_before_utc.isoformat(),
            "served_fingerprint": pretty_fingerprint(cert_fingerprint(self.served_cert())),
        }

    # ------------------------------------------------------------------ issuing
    def prepare(self, extra_hosts: Iterable[str | None] = ()) -> None:
        """Create what is missing (CA, key, server certificate) and issue the certificate again if needed."""
        self.dir.mkdir(parents=True, exist_ok=True)
        self._ensure_key()
        self._ensure_ca()
        self.ensure_server_cert(extra_hosts)

    def wanted_names(self, extra_hosts: Iterable[str | None] = ()) -> list[Name]:
        # extra: addresses as entered in Settings ("https://10.0.0.5:8443") or plain host names / IPs
        values = [socket.gethostname(), "localhost", "127.0.0.1", "::1", *local_addresses(),
                  *(host_of(h) for h in extra_hosts)]
        names: dict[str, Name] = {}
        for v in values:
            n = _name(v) if v else None
            if n is not None:
                names.setdefault(_key_text(n), n)
        return list(names.values())

    def ensure_server_cert(self, extra_hosts: Iterable[str | None] = ()) -> bool:
        """Issue the server certificate again when names are missing or it expires soon. True if it changed."""
        wanted = self.wanted_names(extra_hosts)
        reason = None
        if not self.server_cert_path.exists():
            reason = "missing"
        else:
            cert = self.server_cert()
            have = {_key_text(n) for n in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value}
            soon = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=RENEW_BEFORE_DAYS)
            if not {_key_text(n) for n in wanted} <= have:
                reason = "names_changed"
            elif cert.not_valid_after_utc < soon:
                reason = "expires_soon"
            elif not issued_by(cert.public_bytes(serialization.Encoding.DER), self.ca_pem()):
                reason = "other_ca"
        if reason is None:
            return False
        self._issue(wanted)
        log.info("tls.issued", reason=reason, names=[str(n.value) for n in wanted])
        return True

    def renew(self, extra_hosts: Iterable[str | None] = ()) -> None:
        self._issue(self.wanted_names(extra_hosts))

    def _ensure_key(self) -> None:
        if not self.key_path.exists():
            self._write_key(self.key_path, ec.generate_private_key(ec.SECP256R1()))

    def _ensure_ca(self) -> None:
        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            return
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"otgen CA ({socket.gethostname()})"),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "otgen")])
        now = datetime.datetime.now(datetime.UTC)
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=CA_DAYS))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False, key_agreement=False,
                                             key_cert_sign=True, crl_sign=True, encipher_only=False,
                                             decipher_only=False), critical=True)
                .add_extension(ski, critical=False)
                .sign(key, hashes.SHA256()))
        self._write_key(self.ca_key_path, key)
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.server_cert_path.unlink(missing_ok=True)  # a certificate of another CA must be issued again
        log.info("tls.ca_created", fingerprint=pretty_fingerprint(cert_fingerprint(cert)))

    def _issue(self, names: list[Name]) -> None:
        ca = self.ca_cert()
        ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
        key = serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
        now = datetime.datetime.now(datetime.UTC)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"otgen controller ({socket.gethostname()})"),
                             x509.NameAttribute(NameOID.ORGANIZATION_NAME, "otgen")])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject)
                .public_key(key.public_key())  # type: ignore[arg-type]
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=SERVER_DAYS))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False, key_agreement=False,
                                             key_cert_sign=False, crl_sign=False, encipher_only=False,
                                             decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName(names), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),  # type: ignore[arg-type]
                               critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),  # type: ignore[arg-type]
                               critical=False)
                .sign(ca_key, hashes.SHA256()))  # type: ignore[arg-type]
        tmp = self.server_cert_path.with_suffix(".tmp")
        tmp.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
        tmp.replace(self.server_cert_path)

    @staticmethod
    def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        try:
            path.chmod(0o600)
        except OSError:
            pass

    # ------------------------------------------------------------------ serving
    def reload(self) -> None:
        if self.reload_hook is not None:
            self.reload_hook()

    def switch_to_ca(self) -> bool:
        """Serve the CA-issued certificate from now on. False if that is already the case."""
        if not self.legacy:
            return False
        self.legacy_path.replace(self.legacy_path.with_name("controller.crt.legacy"))
        self.reload()
        log.info("tls.switched_to_ca")
        return True


def ensure_certificate(data_dir: Path) -> tuple[Path, Path, str]:
    """Kept for callers of older versions: prepare the TLS files and return (served cert, key, its fingerprint)."""
    tls = TlsManager(data_dir)
    tls.prepare()
    return tls.served_cert_path, tls.key_path, cert_fingerprint(tls.served_cert())
