"""huntsig command line: one command per job."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

from . import ui
from .base import Headers, Request
from .config import HOME, Config
from .keys import DIRECTORY_PATH, KeyPair, build_directory
from .publish import gh_user, publish_github_pages, write_site
from .sign import Signer, agent_origin
from .verify import Verifier, fetch_directory_https

_fetch = fetch_directory_https  # swapped in tests


def _identity(s: str) -> tuple[str, str]:
    platform, sep, handle = s.partition(":")
    if not sep or not platform or not handle:
        raise argparse.ArgumentTypeError("use platform:handle, e.g. hackerone:zwanski")
    return platform.lower(), handle


def _load() -> tuple[Config, KeyPair]:
    try:
        cfg = Config.load()
    except FileNotFoundError:
        ui.bad("huntsig isn't set up yet. Run " + ui.code("huntsig init") + " first.")
        raise SystemExit(1) from None
    return cfg, KeyPair.load(cfg.key_path)


def _directory(cfg: Config, key: KeyPair) -> dict:
    return build_directory([key], [{"platform": p, "handle": h} for p, h in cfg.identities])


# ------------------------------------------------------------------ hunters
def cmd_init(a: argparse.Namespace) -> int:
    ui.title("set up your researcher identity")
    ids = a.identity or []
    if not ids:
        raw = ui.ask("Your bug bounty handles, comma separated (e.g. hackerone:you, bugcrowd:you)")
        try:
            ids = [_identity(x.strip()) for x in raw.split(",") if x.strip()]
        except argparse.ArgumentTypeError as e:
            ui.bad(str(e))
            return 2
    if not ids:
        ui.bad("at least one platform:handle is needed")
        return 2

    key_path = HOME / "key.pem"
    if key_path.exists() and not a.new_key:
        key = KeyPair.load(key_path)
        ui.ok(f"kept your existing key {ui.dim(key.keyid[:16] + '…')}")
    else:
        key = KeyPair.generate()
        key.save(key_path)
        ui.ok(f"created a signing key {ui.dim(str(key_path))}")

    gh = None if a.agent else gh_user()
    agent = agent_origin(a.agent or (f"https://{gh.lower()}.github.io" if gh else ui.ask("Your https site (where the key list will live)")))
    cfg = Config(agent=agent, identities=ids, key_path=key_path)
    ui.ok(f"saved config {ui.dim(str(cfg.save()))}")
    directory = _directory(cfg, key)

    published = False
    if gh and agent == f"https://{gh.lower()}.github.io":
        if a.yes or ui.confirm(f"Publish your public key list to {agent} now (uses your gh login)?", default=True):
            try:
                publish_github_pages(gh, directory)
                published = True
                ui.ok(f"published {ui.code(agent + DIRECTORY_PATH)}")
            except subprocess.CalledProcessError as e:
                ui.bad(f"publishing failed: {(e.stderr or e.stdout or '').strip()[:200]}")
    if not published:
        site = write_site(Path(a.site), directory)
        ui.step(f"upload {ui.code(str(Path(a.site)))} to {agent} so this file is live:")
        print(f"      {ui.code(agent + DIRECTORY_PATH)}  {ui.dim('(' + str(site) + ')')}")

    print()
    ui.ok(f"you sign as {ui.bold(', '.join(f'{p}/{h}' for p, h in ids))}")
    print(f"\n  Next: {ui.code('huntsig doctor')} to confirm it's live, then {ui.code('huntsig curl https://target/…')}\n")
    return 0


def cmd_doctor(_: argparse.Namespace) -> int:
    ui.title("health check")
    cfg, key = _load()
    ui.ok(f"key {ui.dim(key.keyid)}")
    ui.ok(f"identities {', '.join(f'{p}/{h}' for p, h in cfg.identities)}")
    try:
        d = fetch_directory_https(cfg.agent)
    except Exception as e:  # noqa: BLE001
        ui.bad(f"can't read {cfg.agent + DIRECTORY_PATH}: {e}")
        ui.step("run " + ui.code("huntsig init") + " again, or upload the directory file")
        return 1
    ui.ok(f"directory is live at {cfg.agent}")
    v = Verifier(trusted_agents={cfg.agent}, fetch=lambda _o: d)
    req = Request.make("GET", "https://example.com/huntsig-doctor")
    Signer(key, cfg.agent, *cfg.primary).sign(req)
    r = v.verify(req)
    if r.ok:
        ui.ok(f"a program verifying you right now would see {ui.bold(r.platform + '/' + r.handle)}")
        return 0
    ui.bad(f"verification fails: {r.reason}")
    return 1


def _curl_target(args: list[str]) -> tuple[str, str]:
    url = next((x for x in args if x.startswith(("http://", "https://"))), None)
    if url is None:
        raise SystemExit("huntsig curl: no URL given")
    method = "GET"
    for i, x in enumerate(args):
        if x in ("-X", "--request") and i + 1 < len(args):
            method = args[i + 1].upper()
        elif x.startswith("-X") and len(x) > 2:
            method = x[2:].upper()
        elif x in ("-d", "--data", "--data-raw", "--data-binary", "--json", "-F", "--form") and method == "GET":
            method = "POST"
        elif x in ("-I", "--head"):
            method = "HEAD"
    return method, url


def cmd_curl(a: argparse.Namespace) -> int:
    cfg, key = _load()
    args = a.args
    method, url = _curl_target(args)
    headers = Signer(key, cfg.agent, *cfg.primary).sign(Request.make(method, url), _scope(a))
    cmd = ["curl"] + [x for h in headers.items() for x in ("-H", f"{h[0]}: {h[1]}")] + args
    if a.dry_run:
        print(" ".join(json.dumps(c) if " " in c or '"' in c else c for c in cmd))
        return 0
    if shutil.which("curl") is None:
        ui.bad("curl isn't installed")
        return 1
    os.execvp("curl", cmd)
    return 0  # pragma: no cover


def _scope(a: argparse.Namespace) -> dict | None:
    return {"program": a.program, "rule": a.rule} if getattr(a, "program", None) else None


def cmd_sign(a: argparse.Namespace) -> int:
    cfg, key = _load()
    headers = Signer(key, cfg.agent, *cfg.primary).sign(Request.make(a.method, a.url), _scope(a))
    for k, v in headers.items():
        print(f"{k}: {v}")
    return 0


def cmd_proxy(a: argparse.Namespace) -> int:
    cfg, _ = _load()
    if shutil.which("mitmdump") is None:
        ui.bad("the proxy needs mitmproxy and huntleash:")
        print("      " + ui.code('pipx inject huntsig mitmproxy "git+https://github.com/zwanski2019/huntleash"'))
        return 1
    addon = Path(__file__).with_name("addon.py")
    env = dict(os.environ, HUNTSIG_AGENT=cfg.agent, HUNTSIG_IDENTITY=":".join(cfg.primary), HUNTSIG_KEY=str(cfg.key_path))
    ui.title(f"signing proxy on 127.0.0.1:{a.port}")
    ui.step(f"point your tools at it: {ui.code(f'HTTPS_PROXY=http://127.0.0.1:{a.port}')}")
    ui.step("huntleash blocks anything out of scope; huntsig signs the rest")
    return subprocess.call(["mitmdump", "-q", "-p", str(a.port), "-s", str(addon)], env=env)


# ------------------------------------------------------------------ programs
def parse_raw_request(text: str, scheme: str = "https") -> Request:
    lines = text.replace("\r\n", "\n").split("\n")
    method, target, *_ = lines[0].split()
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            break
        if line[0] in " \t" and headers:  # folded line
            headers[-1] = (headers[-1][0], headers[-1][1] + " " + line.strip())
            continue
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    h = Headers(headers)
    url = target if target.startswith(("http://", "https://")) else f"{scheme}://{h.get('host')}{target}"
    return Request(method, url, h)


def cmd_check(a: argparse.Namespace) -> int:
    text = Path(a.file).read_text() if a.file and a.file != "-" else sys.stdin.read()
    req = parse_raw_request(text)
    trusted = {agent_origin(t) for t in a.trust} if a.trust else None
    fetch = _fetch
    if a.directory:
        pinned = json.loads(Path(a.directory).read_text())
        fetch = lambda _agent: pinned  # noqa: E731 - pinned key list, no network
    r = Verifier(trusted_agents=trusted, ignore_time=a.ignore_time, fetch=fetch).verify(req)
    ui.title("check a request")
    if r.ok:
        ui.ok(f"genuine researcher: {ui.bold(r.platform + '/' + r.handle)}  {ui.dim('key list at ' + str(r.agent))}")
        if r.scope:
            ui.ok("their scope gate allowed it under " + ", ".join(f"{k}={v}" for k, v in r.scope.items()))
        return 0
    ui.bad(f"not verified: {r.reason}")
    if r.reason == "expired" and not a.ignore_time:
        ui.step("checking an old log? add " + ui.code("--ignore-time"))
    return 1


def cmd_worker(a: argparse.Namespace) -> int:
    out = Path(a.dir)
    (out / "src").mkdir(parents=True, exist_ok=True)
    js = resources.files("huntsig").joinpath("assets/worker.js").read_text()
    (out / "src" / "index.js").write_text(js)
    trusted = ",".join(agent_origin(t) for t in (a.trust or []))
    (out / "wrangler.toml").write_text(
        f'name = "{a.name}"\nmain = "src/index.js"\ncompatibility_date = "2026-12-01"\n\n[vars]\nTRUSTED_AGENTS = "{trusted}"\n'
    )
    ui.title("Cloudflare Worker ready")
    ui.ok(f"wrote {out}/src/index.js and {out}/wrangler.toml")
    ui.step(f"deploy with: {ui.code(f'cd {out} && npx wrangler deploy')}")
    ui.step("then add a route for your site; verified requests arrive with " + ui.code("Huntsig-Verified: platform/handle"))
    return 0


# ------------------------------------------------------------------ demo
def cmd_demo(_: argparse.Namespace) -> int:
    ui.title("demo: fake header vs signed request")
    agent = "https://researcher.example"
    key = KeyPair.generate()
    directory = build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}])
    verifier = Verifier(trusted_agents={agent}, fetch=lambda o: directory)
    signer = Signer(key, agent, "hackerone", "zwanski")
    url = "https://app.acme.example/api/orders?id=42"

    def show(title: str, req: Request) -> None:
        r = verifier.verify(req)
        (ui.ok if r.ok else ui.bad)(f"{title}  {ui.dim('→ ' + (r.platform + '/' + r.handle if r.ok else r.reason))}")

    show("plain X-HackerOne-Research header", Request.make("GET", url, {"X-HackerOne-Research": "zwanski"}))
    good = Request.make("GET", url)
    signer.sign(good, {"program": "acme", "rule": "*.acme.example"})
    show("signed request, allowed by huntleash", good)
    show("same signed request replayed", good)
    t = Request.make("GET", url)
    signer.sign(t)
    t.url = url.replace("id=42", "id=44")
    show("signed request changed in transit", t)
    f = Request.make("GET", url)
    Signer(KeyPair.generate(), agent, "hackerone", "zwanski").sign(f)
    show("attacker's own key, same researcher name", f)
    print()
    return 0


# ------------------------------------------------------------------ advanced
def cmd_directory(a: argparse.Namespace) -> int:
    cfg, key = _load()
    print(json.dumps(_directory(cfg, key), indent=2))
    return 0


def _split_curl(argv: list[str]) -> argparse.Namespace:
    """`huntsig curl [--dry-run] [--program P] [--rule R] <anything curl takes>`."""
    ns = argparse.Namespace(dry_run=False, program=None, rule=None, fn=cmd_curl)
    rest = list(argv)
    while rest and rest[0] in ("--dry-run", "--program", "--rule"):
        flag = rest.pop(0)
        if flag == "--dry-run":
            ns.dry_run = True
        elif rest:
            setattr(ns, flag[2:], rest.pop(0))
    ns.args = rest
    return ns


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["curl"]:
        return cmd_curl(_split_curl(argv[1:]))
    ap = argparse.ArgumentParser(prog="huntsig", description="Prove your bug bounty traffic is really yours.")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")

    p = sub.add_parser("init", help="hunters: one-time setup (key, config, public key list)")
    p.add_argument("--identity", type=_identity, action="append", help="platform:handle (repeatable)")
    p.add_argument("--agent", help="your https site; defaults to https://<github-user>.github.io")
    p.add_argument("--site", default="huntsig-site", help="folder to write the key list into if not auto-published")
    p.add_argument("--yes", action="store_true", help="publish without asking")
    p.add_argument("--new-key", action="store_true", help="replace your existing key")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("doctor", help="hunters: check your setup is live and verifiable")
    p.set_defaults(fn=cmd_doctor)

    sub.add_parser("curl", help="hunters: curl with your signature added (huntsig curl <curl args>)")

    p = sub.add_parser("proxy", help="hunters: scope-gated signing proxy for your tools and agents")
    p.add_argument("--port", type=int, default=8080)
    p.set_defaults(fn=cmd_proxy)

    p = sub.add_parser("check", help="programs: is this request really from that researcher?")
    p.add_argument("file", nargs="?", help="raw HTTP request (from logs or Burp); stdin if omitted")
    p.add_argument("--trust", action="append", help="only accept these researcher sites (repeatable)")
    p.add_argument("--ignore-time", action="store_true", help="accept expired signatures (old logs)")
    p.add_argument("--directory", help="pin a researcher's key list file instead of fetching it")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("worker", help="programs: generate a Cloudflare Worker that verifies at the edge")
    p.add_argument("dir", nargs="?", default="huntsig-worker")
    p.add_argument("--name", default="huntsig-verify")
    p.add_argument("--trust", action="append", help="researcher sites to accept (repeatable)")
    p.set_defaults(fn=cmd_worker)

    p = sub.add_parser("demo", help="see it work in 2 seconds, no setup")
    p.set_defaults(fn=cmd_demo)

    p = sub.add_parser("sign", help="advanced: print signature headers for one request")
    p.add_argument("url")
    p.add_argument("--method", default="GET")
    p.add_argument("--program")
    p.add_argument("--rule")
    p.set_defaults(fn=cmd_sign)

    p = sub.add_parser("directory", help="advanced: print your key list JSON")
    p.set_defaults(fn=cmd_directory)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
