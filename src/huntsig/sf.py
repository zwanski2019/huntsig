"""The small part of RFC 8941 structured fields that huntsig needs.

Serialises and parses dictionaries whose members are strings, tokens,
integers, booleans, byte sequences or inner lists of strings, each with
parameters. That covers Signature-Input, Signature, Researcher-Identity
and Huntsig-Scope.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

_KEY_RE = re.compile(r"[a-z*][a-z0-9_\-.*]*")
_TOKEN_RE = re.compile(r"[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*")


class Token(str):
    """A bare structured-field token (serialised without quotes)."""


@dataclass
class Item:
    value: object
    params: dict[str, object] = field(default_factory=dict)


class ParseError(ValueError):
    pass


# --------------------------------------------------------------------- write
def ser_bare(v: object) -> str:
    if isinstance(v, bool):
        return "?1" if v else "?0"
    if isinstance(v, int):
        if abs(v) > 999_999_999_999_999:
            raise ValueError("integer out of range")
        return str(v)
    if isinstance(v, Token):
        if not _TOKEN_RE.fullmatch(v):
            raise ValueError(f"bad token {v!r}")
        return str(v)
    if isinstance(v, str):
        if any(ord(c) < 0x20 or ord(c) > 0x7E for c in v):
            raise ValueError("strings must be printable ASCII")
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(v, (bytes, bytearray)):
        return ":" + base64.b64encode(bytes(v)).decode() + ":"
    raise TypeError(f"cannot serialise {type(v).__name__}")


def ser_params(params: dict[str, object]) -> str:
    out = []
    for k, v in params.items():
        if not _KEY_RE.fullmatch(k):
            raise ValueError(f"bad key {k!r}")
        out.append(f";{k}" if v is True else f";{k}={ser_bare(v)}")
    return "".join(out)


def ser_member(item: Item) -> str:
    if isinstance(item.value, list):
        inner = " ".join(ser_bare(x) for x in item.value)
        return f"({inner}){ser_params(item.params)}"
    return ser_bare(item.value) + ser_params(item.params)


def ser_dict(d: dict[str, Item]) -> str:
    parts = []
    for k, item in d.items():
        if not _KEY_RE.fullmatch(k):
            raise ValueError(f"bad key {k!r}")
        if item.value is True:
            parts.append(k + ser_params(item.params))
        else:
            parts.append(f"{k}={ser_member(item)}")
    return ", ".join(parts)


# --------------------------------------------------------------------- read
class _P:
    def __init__(self, s: str) -> None:
        self.s, self.i = s, 0

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def ws(self) -> None:
        while self.peek() in (" ", "\t") and self.peek():
            self.i += 1

    def sp(self) -> None:
        while self.peek() == " ":
            self.i += 1

    def key(self) -> str:
        m = _KEY_RE.match(self.s, self.i)
        if not m:
            raise ParseError(f"expected key at {self.i}")
        self.i = m.end()
        return m.group()

    def bare(self) -> object:
        c = self.peek()
        if c == '"':
            self.i += 1
            buf = []
            while True:
                c = self.peek()
                if not c:
                    raise ParseError("unterminated string")
                self.i += 1
                if c == "\\":
                    n = self.peek()
                    if n not in ('"', "\\"):
                        raise ParseError("bad escape")
                    buf.append(n)
                    self.i += 1
                elif c == '"':
                    return "".join(buf)
                elif ord(c) < 0x20 or ord(c) > 0x7E:
                    raise ParseError("bad string char")
                else:
                    buf.append(c)
        if c == ":":
            end = self.s.find(":", self.i + 1)
            if end < 0:
                raise ParseError("unterminated byte sequence")
            raw = self.s[self.i + 1 : end]
            self.i = end + 1
            try:
                return base64.b64decode(raw, validate=True)
            except Exception as e:
                raise ParseError("bad base64") from e
        if c == "?":
            v = self.s[self.i + 1 : self.i + 2]
            if v not in ("0", "1"):
                raise ParseError("bad boolean")
            self.i += 2
            return v == "1"
        if c == "-" or c.isdigit():
            m = re.compile(r"-?\d{1,15}").match(self.s, self.i)
            if not m:
                raise ParseError("bad integer")
            self.i = m.end()
            if self.peek() == ".":
                raise ParseError("decimals not supported")
            return int(m.group())
        m = _TOKEN_RE.match(self.s, self.i)
        if not m:
            raise ParseError(f"unexpected {c!r} at {self.i}")
        self.i = m.end()
        return Token(m.group())

    def params(self) -> dict[str, object]:
        out: dict[str, object] = {}
        while self.peek() == ";":
            self.i += 1
            self.sp()
            k = self.key()
            if self.peek() == "=":
                self.i += 1
                out[k] = self.bare()
            else:
                out[k] = True
        return out

    def member(self) -> Item:
        if self.peek() == "(":
            self.i += 1
            vals = []
            while True:
                self.sp()
                if self.peek() == ")":
                    self.i += 1
                    break
                vals.append(self.bare())
                self.params()  # parameters on inner items are not used by huntsig
                if self.peek() not in (" ", ")"):
                    raise ParseError("bad inner list")
            return Item(vals, self.params())
        v = self.bare()
        return Item(v, self.params())


def parse_dict(s: str) -> dict[str, Item]:
    p = _P(s.strip())
    out: dict[str, Item] = {}
    if not p.s:
        return out
    while True:
        k = p.key()
        if p.peek() == "=":
            p.i += 1
            out[k] = p.member()
        else:
            out[k] = Item(True, p.params())
        p.ws()
        if not p.peek():
            return out
        if p.peek() != ",":
            raise ParseError(f"expected ',' at {p.i}")
        p.i += 1
        p.ws()
        if not p.peek():
            raise ParseError("trailing comma")
