"""Ed25519 keys, JWK thumbprints (RFC 7638) and the key directory.

The directory is the Web Bot Auth key directory
(``/.well-known/http-message-signatures-directory``) with one extra member,
``huntsig``, that names the bug bounty identities the keys speak for.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
DIRECTORY_MEDIA_TYPE = "application/http-message-signatures-directory+json"


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def public_jwk(pub: Ed25519PublicKey) -> dict[str, str]:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}


def jwk_thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 SHA-256 thumbprint, base64url. Used as the signature keyid."""
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or "x" not in jwk:
        raise ValueError("only Ed25519 OKP keys are supported")
    canon = json.dumps({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}, separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(canon.encode()).digest())


def jwk_to_public(jwk: dict[str, str]) -> Ed25519PublicKey:
    jwk_thumbprint(jwk)  # validates the shape
    raw = b64url_decode(jwk["x"])
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


@dataclass
class KeyPair:
    private: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> KeyPair:
        return cls(Ed25519PrivateKey.generate())

    @property
    def public(self) -> Ed25519PublicKey:
        return self.private.public_key()

    @property
    def jwk(self) -> dict[str, str]:
        return public_jwk(self.public)

    @property
    def keyid(self) -> str:
        return jwk_thumbprint(self.jwk)

    def save(self, path: str | os.PathLike) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        pem = self.private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)

    @classmethod
    def load(cls, path: str | os.PathLike) -> KeyPair:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("huntsig keys must be Ed25519")
        return cls(key)


def build_directory(keys: list[KeyPair | dict], identities: list[dict[str, str]]) -> dict:
    """Key directory JSON. ``identities`` look like ``{"platform": "hackerone", "handle": "zwanski"}``."""
    jwks = [k.jwk if isinstance(k, KeyPair) else k for k in keys]
    for ident in identities:
        if not ident.get("platform") or not ident.get("handle"):
            raise ValueError("each identity needs a platform and a handle")
    return {
        "keys": jwks,
        "huntsig": {"version": 1, "identities": [{"platform": i["platform"].lower(), "handle": i["handle"]} for i in identities]},
    }
