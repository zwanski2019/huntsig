"""Program side: verify that a request really comes from a named researcher."""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature

from . import sf
from .base import MissingComponent, Request, signature_base, signature_params
from .keys import DIRECTORY_PATH, jwk_thumbprint, jwk_to_public
from .sign import BASE_COMPONENTS, SCOPE_HEADER, TAG, agent_origin

MAX_DIRECTORY_BYTES = 64 * 1024


@dataclass
class Result:
    ok: bool
    reason: str
    platform: str | None = None
    handle: str | None = None
    agent: str | None = None
    keyid: str | None = None
    scope: dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, {})}


def fetch_directory_https(agent: str, timeout: float = 5.0) -> dict:
    url = agent + DIRECTORY_PATH
    req = urllib.request.Request(url, headers={"Accept": "application/http-message-signatures-directory+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if not r.geturl().startswith(agent + "/"):
            raise ValueError("directory redirected to another origin")
        body = r.read(MAX_DIRECTORY_BYTES + 1)
    if len(body) > MAX_DIRECTORY_BYTES:
        raise ValueError("directory too large")
    return json.loads(body)


class _NonceCache:
    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def add(self, key: str, until: float, now: float) -> bool:
        """Return False if ``key`` was already seen and has not expired."""
        with self._lock:
            if len(self._seen) > 100_000:
                self._seen = {k: t for k, t in self._seen.items() if t > now}
            t = self._seen.get(key)
            if t is not None and t > now:
                return False
            self._seen[key] = until
            return True


@dataclass
class Verifier:
    """Checks huntsig signatures.

    ``trusted_agents``: origins whose directories you accept (for example the
    researchers invited to your program). ``None`` accepts any https origin,
    which proves only that the request matches the identity that origin claims.
    """

    trusted_agents: set[str] | None = None
    fetch: Callable[[str], dict] = fetch_directory_https
    max_skew: int = 30
    max_ttl: int = 300
    directory_ttl: int = 300
    clock: Callable[[], float] = time.time
    ignore_time: bool = False
    _nonces: _NonceCache = field(default_factory=_NonceCache)
    _dirs: dict[str, tuple[float, dict]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.trusted_agents is not None:
            self.trusted_agents = {agent_origin(a) for a in self.trusted_agents}

    def _directory(self, agent: str, now: float) -> dict:
        hit = self._dirs.get(agent)
        if hit and hit[0] > now:
            return hit[1]
        d = self.fetch(agent)
        if not isinstance(d, dict) or not isinstance(d.get("keys"), list):
            raise ValueError("directory has no keys")
        self._dirs[agent] = (now + self.directory_ttl, d)
        return d

    def verify(self, req: Request) -> Result:
        try:
            return self._verify(req)
        except (sf.ParseError, MissingComponent, ValueError, KeyError, TypeError) as e:
            return Result(False, f"malformed: {e}")

    def _verify(self, req: Request) -> Result:
        si_raw, sig_raw = req.headers.get("signature-input"), req.headers.get("signature")
        if not si_raw or not sig_raw:
            return Result(False, "unsigned")
        inputs, sigs = sf.parse_dict(si_raw), sf.parse_dict(sig_raw)
        label = next((k for k, it in inputs.items() if it.params.get("tag") == TAG), None)
        if label is None:
            return Result(False, "no huntsig signature")
        item, sig_item = inputs[label], sigs.get(label)
        if sig_item is None or not isinstance(sig_item.value, bytes):
            return Result(False, "signature missing for label")
        comps = item.value
        if not isinstance(comps, list) or not all(isinstance(c, str) for c in comps):
            return Result(False, "bad component list")
        missing = [c for c in BASE_COMPONENTS if c not in comps]
        if missing:
            return Result(False, f"signature does not cover {', '.join(missing)}")
        if req.headers.get(SCOPE_HEADER) is not None and SCOPE_HEADER.lower() not in comps:
            return Result(False, "scope header present but not signed")
        p = item.params
        if p.get("alg") != "ed25519":
            return Result(False, "alg must be ed25519")
        created, expires, keyid = p.get("created"), p.get("expires"), p.get("keyid")
        if not isinstance(created, int) or not isinstance(expires, int) or not isinstance(keyid, str):
            return Result(False, "created, expires and keyid are required")
        if not isinstance(p.get("nonce"), str):
            return Result(False, "nonce is required")
        now = self.clock()
        if not self.ignore_time and created > now + self.max_skew:
            return Result(False, "created in the future")
        if not self.ignore_time and expires <= now:
            return Result(False, "expired")
        if expires - created > self.max_ttl:
            return Result(False, "validity window too long")

        agent = agent_origin(str(sf._P(req.headers.get("signature-agent") or "").bare()))
        if self.trusted_agents is not None and agent not in self.trusted_agents:
            return Result(False, "signature agent not trusted", agent=agent)
        directory = self._directory(agent, now)
        jwk = next((k for k in directory["keys"] if isinstance(k, dict) and _safe_thumb(k) == keyid), None)
        if jwk is None:
            return Result(False, "keyid not in the agent's directory", agent=agent, keyid=keyid)

        base = signature_base(req, comps, signature_params(comps, p))
        try:
            jwk_to_public(jwk).verify(sig_item.value, base)
        except InvalidSignature:
            return Result(False, "bad signature", agent=agent, keyid=keyid)

        ident = sf.parse_dict(req.headers.get("researcher-identity") or "")
        platform = str(ident["platform"].value).lower()
        handle = str(ident["handle"].value)
        claimed = (directory.get("huntsig") or {}).get("identities") or []
        if not any(str(c.get("platform", "")).lower() == platform and c.get("handle") == handle for c in claimed):
            return Result(False, "identity not listed in the agent's directory", platform, handle, agent, keyid)

        if not self._nonces.add(f"{keyid}:{p['nonce']}", float(expires), now):
            return Result(False, "replayed nonce", platform, handle, agent, keyid)

        scope = {}
        if req.headers.get(SCOPE_HEADER) is not None:
            scope = {k: str(v.value) for k, v in sf.parse_dict(req.headers.get(SCOPE_HEADER)).items()}
        return Result(True, "verified", platform, handle, agent, keyid, scope)


def _safe_thumb(jwk: dict) -> str | None:
    try:
        return jwk_thumbprint(jwk)
    except (ValueError, KeyError, TypeError):
        return None
