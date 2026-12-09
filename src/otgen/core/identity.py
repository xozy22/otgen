"""Node identity: Ed25519 key pair, pairing codes and challenge signatures.

Adoption flow: the agent sends its public key; both the agent console and the web UI show a pairing
code derived from that key. After an admin adopts the node, the controller only accepts connections that
prove possession of the private key (signed challenge).
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def pairing_code(public_key_b64: str) -> str:
    digest = hashlib.sha256(base64.b64decode(public_key_b64)).digest()
    number = int.from_bytes(digest[:4], "big") % 1_000_000
    return f"{number // 1000:03d}-{number % 1000:03d}"


class NodeIdentity:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key

    @classmethod
    def load_or_create(cls, path: Path) -> NodeIdentity:
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            assert isinstance(key, Ed25519PrivateKey)
            return cls(key)
        key = Ed25519PrivateKey.generate()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return cls(key)

    @property
    def public_key_b64(self) -> str:
        raw = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    @property
    def node_id(self) -> str:
        return hashlib.sha256(base64.b64decode(self.public_key_b64)).hexdigest()[:16]

    @property
    def pairing_code(self) -> str:
        return pairing_code(self.public_key_b64)

    def sign(self, nonce: str) -> str:
        return base64.b64encode(self._key.sign(nonce.encode())).decode()


def verify_signature(public_key_b64: str, nonce: str, signature_b64: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        key.verify(base64.b64decode(signature_b64), nonce.encode())
        return True
    except (InvalidSignature, ValueError):
        return False
