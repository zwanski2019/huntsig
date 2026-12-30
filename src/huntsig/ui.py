"""Small terminal helpers: colour when it helps, plain text when piped."""

from __future__ import annotations

import os
import sys


def _color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def _c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if _color() else s


def bold(s: str) -> str:
    return _c("1", s)


def dim(s: str) -> str:
    return _c("2", s)


def ok(msg: str) -> None:
    print(f"  {_c('32;1', '✔')} {msg}")


def bad(msg: str) -> None:
    print(f"  {_c('31;1', '✘')} {msg}")


def warn(msg: str) -> None:
    print(f"  {_c('33;1', '!')} {msg}")


def step(msg: str) -> None:
    print(f"  {_c('36', '→')} {msg}")


def title(msg: str) -> None:
    print(f"\n {_c('1;35', 'huntsig')} {dim('·')} {bold(msg)}\n")


def code(s: str) -> str:
    return _c("36", s)


def ask(prompt: str, default: str | None = None) -> str:
    hint = f" [{default}]" if default else ""
    try:
        v = input(f"  ? {prompt}{hint}: ").strip()
    except EOFError:
        v = ""
    return v or (default or "")


def confirm(prompt: str, default: bool = False) -> bool:
    v = ask(f"{prompt} ({'Y/n' if default else 'y/N'})").lower()
    return default if not v else v in ("y", "yes")
