"""Audit signing keys (Ed25519).

The judging container receives no secret of its own, so by default the signing key is derived with
HKDF-SHA256 from SENTINEL_BROKER_TOKEN under a KAVACH-specific label (domain separation: the derived key reveals
nothing about the token). Anyone who holds the broker token, the judges included, can re-derive the public key and
pin it when verifying. KAVACH_AUDIT_KEY, if set, is used as the key material instead.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_SALT = b"kavach-audit-v1"
_INFO = b"ed25519 audit signing key"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def key_id(public_raw: bytes) -> str:
    return "kavach:" + hashlib.sha256(public_raw).hexdigest()[:16]


@dataclass(frozen=True)
class Signer:
    private: Ed25519PrivateKey
    public_raw: bytes
    key_id: str
    source: str  # where the key material came from (never the material itself)

    def sign(self, message: bytes) -> str:
        return b64u(self.private.sign(message))

    @property
    def public_b64(self) -> str:
        return b64u(self.public_raw)


def derive_signer(material: str, source: str) -> Signer:
    if not material:
        raise ValueError("no key material: set SENTINEL_BROKER_TOKEN or KAVACH_AUDIT_KEY")
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=_SALT, info=_INFO).derive(material.encode("utf-8"))
    private = Ed25519PrivateKey.from_private_bytes(seed)
    public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return Signer(private, public_raw, key_id(public_raw), source)


def derive_redaction_key(material: str) -> bytes:
    """HMAC key for withheld audit values (ADR-032): same material, another HKDF label, so it reveals nothing about
    the signing key. Whoever holds the material can check whether a known value appears in a log."""
    if not material:
        raise ValueError("no key material: set SENTINEL_BROKER_TOKEN or KAVACH_AUDIT_KEY")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=_SALT, info=b"hmac audit redaction key").derive(
        material.encode("utf-8")
    )


def public_key(raw: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw)
