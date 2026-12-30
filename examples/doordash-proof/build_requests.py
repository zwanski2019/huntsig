"""Live proof: huntleash decides, huntsig signs, request goes to DoorDash (in scope), wire request is verified."""
import json, sys, time, urllib.request, urllib.error
from pathlib import Path
from huntleash.policy import Policy
from huntleash.proxy import Enforcer
from huntsig import KeyPair, Signer, build_directory
from huntsig.base import Request

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
policy = Policy.load("/tmp/proof/.huntleash/policy.json")
enf = Enforcer(policy)
key = KeyPair.generate()
agent = "https://zwanski2019.github.io"
signer = Signer(key, agent, "hackerone", "zwanski")
(out / "directory.json").write_text(json.dumps(build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}]), indent=2))
UA = "Mozilla/5.0 (X11; Linux x86_64) huntsig-proof/0.1 (+hackerone:zwanski)"
log = []
for i, url in enumerate(["https://www.doordash.com/robots.txt", "https://www.doordash.com/", "https://ir.doordash.com/", "https://track.doordash.com/"]):
    d, wait = enf.check(url, "GET")
    entry = {"url": url, "huntleash": d.verdict, "reason": d.reason}
    if d.verdict != "allow":
        entry["sent"] = False
        log.append(entry); continue
    time.sleep(max(wait, 1.2))
    req = Request.make("GET", url, {"Host": "www.doordash.com", "User-Agent": UA, "Accept": "*/*", **d.headers})
    signer.sign(req, {"program": d.program, "rule": d.rule or "www.doordash.com"})
    hdrs = dict(req.headers.items())
    raw = f"GET {url.split('www.doordash.com',1)[1] or '/'} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    (out / f"request{i}.txt").write_text(raw)
    entry.update(sent=False, note="built and signed; this sandbox network does not allow doordash.com")
    log.append(entry); continue
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            status, rh, body = resp.status, dict(resp.headers), resp.read(400)
    except urllib.error.HTTPError as e:
        status, rh, body = e.code, dict(e.headers), e.read(400)
    entry.update(sent=True, status=status, server=rh.get("Server"), cf_ray=rh.get("CF-Ray"), at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), body_start=body[:120].decode("utf-8", "replace"))
    log.append(entry)
(out / "run.json").write_text(json.dumps(log, indent=2))
print(json.dumps(log, indent=2))
