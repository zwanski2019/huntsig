<h1 align="center">huntsig</h1>

<p align="center"><b>Signed researcher traffic for bug bounty programs.</b><br>
Hunters sign the requests their scope gate approved. Programs verify who sent them.</p>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
<img src="https://img.shields.io/badge/python-3.11%2B-blue.svg">
<img src="https://img.shields.io/badge/RFC-9421-orange.svg">
<img src="https://img.shields.io/badge/Web%20Bot%20Auth-profile-8A2BE2.svg">
</p>

## Why

Today a program tells a bounty hunter from an attacker by a header like `X-HackerOne-Research: <handle>`. Anyone can send that header, so defenders are told to ignore it, and WAFs end up blocking hunters and attackers alike. AI hacking agents make the traffic louder every month.

huntsig turns the header into a claim you can check:

- the request is signed with an Ed25519 key the researcher publishes ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421), the same scheme Cloudflare and Google use for Web Bot Auth),
- the signature covers the researcher's platform and handle, so it can't be borrowed,
- used with [huntleash](https://github.com/zwanski2019/huntleash), only requests that passed a live scope check get signed, and the signature covers which program rule allowed them.

```
$ huntsig demo
REJECT  plain X-HackerOne-Research header (what programs use today): unsigned
ACCEPT  request signed by huntsig after huntleash allowed it: verified as hackerone/zwanski
REJECT  the same signed request replayed: replayed nonce
REJECT  signed request whose query was changed in transit: bad signature
REJECT  attacker signs with their own key but claims the same researcher: keyid not in the agent's directory
```

## Install

```bash
pipx install git+https://github.com/zwanski2019/huntsig
```

## For researchers

```bash
huntsig keygen                                        # ~/.huntsig/key.pem
huntsig directory --identity hackerone:you --identity bugcrowd:you > http-message-signatures-directory
# host that file at https://<your-origin>/.well-known/http-message-signatures-directory
# (GitHub Pages works; add an empty .nojekyll file)

# one-off request
curl $(huntsig sign --agent https://you.github.io --identity hackerone:you --url https://target.example/x --curl) https://target.example/x

# every request your agent makes, gated by huntleash first
pip install "huntsig[proxy]"
HUNTSIG_AGENT=https://you.github.io HUNTSIG_IDENTITY=hackerone:you \
  mitmdump -s "$(python -c 'import huntsig.addon as m; print(m.__file__)')"
```

## For programs

**Python:**

```python
from huntsig import Verifier
from huntsig.base import Request

v = Verifier(trusted_agents={"https://you.github.io"})      # researchers you invited, or None for any
r = v.verify(Request.make(method, url, headers))
if r.ok:
    print(r.platform, r.handle, r.scope)                     # hackerone zwanski {'program': 'acme', ...}
```

**Cloudflare Worker:** deploy [`worker/huntsig-verify.js`](worker/huntsig-verify.js) in front of your origin and set `TRUSTED_AGENTS`. Verified requests reach your origin with `Huntsig-Verified: <platform>/<handle>`, which your WAF rules can allow, rate-limit per researcher, or route to the researcher instead of banning the IP.

## How it works

See [SPEC.md](SPEC.md): covered components, parameters, the key directory and the verifier rules. The Python signer is checked in the test suite against an independent RFC 9421 library ([pyauth/http-message-signatures](https://github.com/pyauth/http-message-signatures)) in both directions, and against the Worker verifier.

## Status

Early (v0.1.0). Not yet done: platform-hosted directories, signed directory responses, response signing. Ideas and issues welcome.

## Sponsor

huntsig is free and MIT-licensed, built and maintained by one researcher. If it helps your program or your hunting, you can [sponsor its development on GitHub](https://github.com/sponsors/zwanski2019).
