"""Trusting the controller: its own CA (current) or a pinned self-signed certificate (older controllers).

Used by the node agent and the CLI. TLS is set up without CA verification (the CA is not in any system trust store);
the certificate the controller presented is checked here, after the handshake and before anything is sent.
"""

from __future__ import annotations

import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def der_fingerprint(der: bytes) -> str:
    """sha256 over a DER certificate, lower-case hex without colons."""
    return hashlib.sha256(der).hexdigest()


def pem_fingerprint(pem: str | bytes) -> str:
    """sha256 over the (first) certificate of a PEM text, lower-case hex without colons."""
    cert = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
    return der_fingerprint(cert.public_bytes(serialization.Encoding.DER))


def pretty(fp: str) -> str:
    fp = fp.replace(":", "").upper()
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))


def issued_by(leaf_der: bytes, ca_pem: str | bytes, at: datetime.datetime | None = None) -> bool:
    """True if the certificate (DER) was signed by the CA (PEM) and both are valid now. Host names are not checked:
    the CA belongs to one controller only, and the controller's address may change."""
    try:
        leaf = x509.load_der_x509_certificate(leaf_der)
        ca = x509.load_pem_x509_certificate(ca_pem.encode() if isinstance(ca_pem, str) else ca_pem)
        leaf.verify_directly_issued_by(ca)
    except Exception:  # wrong signature, different issuer, unsupported key type, garbage
        return False
    now = at or datetime.datetime.now(datetime.UTC)
    return all(c.not_valid_before_utc <= now <= c.not_valid_after_utc for c in (leaf, ca))


class UntrustedController(Exception):
    """The controller presented a certificate that is neither from its CA nor the pinned one."""


def check_controller(leaf_der: bytes, ca_pem: str | None, pinned_fingerprint: str | None) -> str:
    """How the presented certificate is trusted: "ca", "pinned" (legacy) or "first_contact" (nothing known yet).
    Raises UntrustedController otherwise."""
    if ca_pem and issued_by(leaf_der, ca_pem):
        return "ca"
    if pinned_fingerprint and pinned_fingerprint.replace(":", "").lower() == der_fingerprint(leaf_der):
        return "pinned"
    if not ca_pem and not pinned_fingerprint:
        return "first_contact"
    raise UntrustedController("The controller certificate is not from the controller's CA and not the one pinned "
                              "before. Reset the controller trust if this is expected.")
