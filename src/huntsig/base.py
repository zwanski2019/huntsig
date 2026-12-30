"""RFC 9421 signature base for the components huntsig signs."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import sf

DEFAULT_PORTS = {"http": 80, "https": 443}


class Headers:
    """Case-insensitive, multi-value header view."""

    def __init__(self, items: Mapping[str, str] | Iterable[tuple[str, str]] = ()) -> None:
        self._items: list[tuple[str, str]] = list(items.items() if isinstance(items, Mapping) else items)

    def get_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self._items if k.lower() == n]

    def get(self, name: str) -> str | None:
        vals = self.get_all(name)
        return ", ".join(v.strip() for v in vals) if vals else None

    def set(self, name: str, value: str) -> None:
        n = name.lower()
        self._items = [(k, v) for k, v in self._items if k.lower() != n] + [(name, value)]

    def items(self) -> list[tuple[str, str]]:
        return list(self._items)


@dataclass
class Request:
    method: str
    url: str
    headers: Headers

    @classmethod
    def make(cls, method: str, url: str, headers: Mapping[str, str] | Iterable[tuple[str, str]] = ()) -> Request:
        return cls(method, url, headers if isinstance(headers, Headers) else Headers(headers))


class MissingComponent(ValueError):
    pass


def component_value(req: Request, name: str) -> str:
    u = urlsplit(req.url)
    if name == "@method":
        return req.method.upper()
    if name == "@authority":
        host = (u.hostname or "").lower()
        if not host:
            raise MissingComponent("@authority")
        if u.port and u.port != DEFAULT_PORTS.get(u.scheme.lower()):
            host = f"{host}:{u.port}"
        return host
    if name == "@path":
        return u.path or "/"
    if name == "@query":
        return "?" + u.query
    if name == "@scheme":
        return u.scheme.lower()
    if name == "@target-uri":
        return req.url
    if name.startswith("@"):
        raise MissingComponent(f"unsupported derived component {name}")
    v = req.headers.get(name)
    if v is None:
        raise MissingComponent(name)
    return v


def signature_params(components: list[str], params: dict[str, object]) -> str:
    return sf.ser_member(sf.Item(list(components), dict(params)))


def signature_base(req: Request, components: list[str], params_value: str) -> bytes:
    lines = []
    for c in components:
        if c != c.lower():
            raise ValueError("component names are lowercase")
        lines.append(f'"{c}": {component_value(req, c)}')
    lines.append(f'"@signature-params": {params_value}')
    return "\n".join(lines).encode()
