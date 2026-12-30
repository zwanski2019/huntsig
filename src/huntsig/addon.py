"""mitmproxy addon: huntleash decides, huntsig signs what huntleash allowed.

    HUNTSIG_AGENT=https://you.github.io HUNTSIG_IDENTITY=hackerone:you \
        mitmdump -s "$(python -c 'import huntsig.addon as m; print(m.__file__)')"

Requests huntleash blocks never get a signature, so a valid huntsig signature
also means the request passed a live scope check on the hunter's side.
"""

from __future__ import annotations

import asyncio
import os

from .base import Request
from .keys import KeyPair
from .sign import Signer


class FlowHeaders:
    """Adapter so the signer can read and write mitmproxy headers."""

    def __init__(self, h) -> None:  # pragma: no cover - needs mitmproxy
        self.h = h

    def get(self, name: str):  # pragma: no cover
        vals = self.h.get_all(name)
        return ", ".join(v.strip() for v in vals) if vals else None

    def set(self, name: str, value: str) -> None:  # pragma: no cover
        self.h[name] = value


def signer_from_env() -> Signer:
    platform, _, handle = os.environ["HUNTSIG_IDENTITY"].partition(":")
    key = os.environ.get("HUNTSIG_KEY", os.path.expanduser("~/.huntsig/key.pem"))
    return Signer(KeyPair.load(key), os.environ["HUNTSIG_AGENT"], platform, handle)


try:  # pragma: no cover - needs huntleash and mitmproxy
    from huntleash.policy import ALLOW
    from huntleash.proxy import HuntleashAddon

    class HuntsigAddon(HuntleashAddon):
        def __init__(self) -> None:
            super().__init__()
            self.signer = signer_from_env()

        async def request(self, flow) -> None:
            if flow.response is not None:
                return
            d, wait = self.enforcer.check(flow.request.pretty_url, flow.request.method)
            if d.verdict != ALLOW:
                self._block(flow, d)
                return
            for k, v in d.headers.items():
                if k not in flow.request.headers:
                    flow.request.headers[k] = v
            req = Request(flow.request.method, flow.request.pretty_url, FlowHeaders(flow.request.headers))
            self.signer.sign(req, {"program": d.program, "rule": d.rule})
            if wait:
                await asyncio.sleep(wait)

    addons = [HuntsigAddon()]
except ImportError:  # pragma: no cover
    addons = []
