"""Hunter side: sign a request that the scope gate already approved."""

from __future__ import annotations

import base64
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import sf
from .base import Request, signature_base, signature_params
from .keys import KeyPair

LABEL = "huntsig"
TAG = "huntsig"
BASE_COMPONENTS = ["@method", "@authority", "@path", "@query", "signature-agent", "researcher-identity"]
SCOPE_HEADER = "Huntsig-Scope"


def agent_origin(url: str) -> str:
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username:
        raise ValueError("signature agent must be a bare https origin, e.g. https://you.github.io")
    host = u.hostname.lower() + (f":{u.port}" if u.port and u.port != 443 else "")
    return f"https://{host}"


@dataclass
class Signer:
    key: KeyPair
    agent: str
    platform: str
    handle: str
    ttl: int = 60
    clock: Callable[[], float] = time.time
    nonce: Callable[[], str] = field(default=lambda: base64.urlsafe_b64encode(os.urandom(18)).decode())

    def __post_init__(self) -> None:
        self.agent = agent_origin(self.agent)
        if not 1 <= self.ttl <= 300:
            raise ValueError("ttl must be between 1 and 300 seconds")
        self.platform = self.platform.lower()

    def identity_header(self) -> str:
        return sf.ser_dict({"platform": sf.Item(self.platform), "handle": sf.Item(self.handle)})

    def sign(self, req: Request, scope: dict[str, str] | None = None) -> dict[str, str]:
        """Add the huntsig headers to ``req`` in place and return them.

        ``scope`` is what the scope gate decided, for example
        ``{"program": "acme", "rule": "*.acme.com"}``. It is covered by the
        signature, so a program can see which of its rules let the request out.
        """
        added: dict[str, str] = {
            "Signature-Agent": sf.ser_bare(self.agent),
            "Researcher-Identity": self.identity_header(),
        }
        components = list(BASE_COMPONENTS)
        scope = {k: str(v) for k, v in (scope or {}).items() if v is not None}
        if scope:
            added[SCOPE_HEADER] = sf.ser_dict({k: sf.Item(v) for k, v in scope.items()})
            components.append(SCOPE_HEADER.lower())
        for k, v in added.items():
            req.headers.set(k, v)
        created = int(self.clock())
        params: dict[str, object] = {
            "created": created,
            "expires": created + self.ttl,
            "keyid": self.key.keyid,
            "alg": "ed25519",
            "nonce": self.nonce(),
            "tag": TAG,
        }
        pv = signature_params(components, params)
        sig = self.key.private.sign(signature_base(req, components, pv))
        added["Signature-Input"] = f"{LABEL}={pv}"
        added["Signature"] = sf.ser_dict({LABEL: sf.Item(sig)})
        req.headers.set("Signature-Input", added["Signature-Input"])
        req.headers.set("Signature", added["Signature"])
        return added
