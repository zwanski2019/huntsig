"""huntsig command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .base import Request
from .keys import DIRECTORY_PATH, KeyPair, build_directory
from .sign import Signer
from .verify import Verifier

DEFAULT_KEY = Path(os.environ.get("HUNTSIG_KEY", Path.home() / ".huntsig" / "key.pem"))


def _identity(s: str) -> tuple[str, str]:
    platform, sep, handle = s.partition(":")
    if not sep or not platform or not handle:
        raise argparse.ArgumentTypeError("use platform:handle, e.g. hackerone:zwanski")
    return platform.lower(), handle


def cmd_keygen(a: argparse.Namespace) -> int:
    if a.key.exists() and not a.force:
        print(f"{a.key} already exists (use --force to replace it)", file=sys.stderr)
        return 1
    k = KeyPair.generate()
    k.save(a.key)
    print(f"key: {a.key}\nkeyid: {k.keyid}")
    return 0


def cmd_directory(a: argparse.Namespace) -> int:
    k = KeyPair.load(a.key)
    d = build_directory([k], [{"platform": p, "handle": h} for p, h in a.identity])
    print(json.dumps(d, indent=2))
    print(f"\nHost this file at https://<your-origin>{DIRECTORY_PATH}", file=sys.stderr)
    return 0


def cmd_sign(a: argparse.Namespace) -> int:
    platform, handle = a.identity
    s = Signer(KeyPair.load(a.key), a.agent, platform, handle, ttl=a.ttl)
    scope = {"program": a.program, "rule": a.rule} if a.program else None
    headers = s.sign(Request.make(a.method, a.url), scope)
    if a.curl:
        print(" ".join(f"-H {json.dumps(f'{k}: {v}')}" for k, v in headers.items()))
    else:
        for k, v in headers.items():
            print(f"{k}: {v}")
    return 0


def cmd_demo(_: argparse.Namespace) -> int:
    agent = "https://researcher.example"
    key = KeyPair.generate()
    directory = build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}])
    verifier = Verifier(trusted_agents={agent}, fetch=lambda o: directory)
    signer = Signer(key, agent, "hackerone", "zwanski")
    url = "https://app.acme.example/api/orders?id=42"

    def show(title: str, req: Request) -> None:
        r = verifier.verify(req)
        mark = "ACCEPT" if r.ok else "REJECT"
        who = f" as {r.platform}/{r.handle}" if r.ok else ""
        print(f"{mark:7} {title}: {r.reason}{who}")

    show("plain X-HackerOne-Research header (what programs use today)",
         Request.make("GET", url, {"X-HackerOne-Research": "zwanski"}))

    good = Request.make("GET", url)
    signer.sign(good, {"program": "acme", "rule": "*.acme.example"})
    show("request signed by huntsig after huntleash allowed it", good)
    show("the same signed request replayed", good)

    tampered = Request.make("GET", url.replace("id=42", "id=43"))
    signer.sign(tampered, {"program": "acme", "rule": "*.acme.example"})
    tampered.url = url.replace("id=42", "id=44")
    show("signed request whose query was changed in transit", tampered)

    other = KeyPair.generate()
    forged = Request.make("GET", url)
    Signer(other, agent, "hackerone", "zwanski").sign(forged)
    show("attacker signs with their own key but claims the same researcher", forged)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="huntsig", description="Signed researcher traffic for bug bounty programs.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen", help="create an Ed25519 signing key")
    p.add_argument("--key", type=Path, default=DEFAULT_KEY)
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("directory", help="print the key directory to host on your origin")
    p.add_argument("--key", type=Path, default=DEFAULT_KEY)
    p.add_argument("--identity", type=_identity, action="append", required=True, help="platform:handle (repeatable)")
    p.set_defaults(fn=cmd_directory)

    p = sub.add_parser("sign", help="print huntsig headers for one request")
    p.add_argument("--key", type=Path, default=DEFAULT_KEY)
    p.add_argument("--agent", required=True, help="https origin that hosts your directory")
    p.add_argument("--identity", type=_identity, required=True)
    p.add_argument("--method", default="GET")
    p.add_argument("--url", required=True)
    p.add_argument("--program")
    p.add_argument("--rule")
    p.add_argument("--ttl", type=int, default=60)
    p.add_argument("--curl", action="store_true", help="print as curl -H arguments")
    p.set_defaults(fn=cmd_sign)

    p = sub.add_parser("demo", help="offline demo: forged header vs signed request")
    p.set_defaults(fn=cmd_demo)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
