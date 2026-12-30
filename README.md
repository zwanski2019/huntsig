<h1 align="center">huntsig</h1>

<p align="center"><b>Prove your bug bounty traffic is really yours.</b><br>
Hunters sign every request their scope gate allowed. Programs check it with one command.</p>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
<img src="https://img.shields.io/badge/python-3.11%2B-blue.svg">
<img src="https://img.shields.io/badge/RFC-9421-orange.svg">
<img src="https://img.shields.io/badge/Web%20Bot%20Auth-profile-8A2BE2.svg">
</p>

<p align="center"><img src="assets/demo.svg" alt="huntsig demo: a fake researcher header is rejected, a signed request is accepted" width="820"></p>

Programs ask hunters to add a header like `X-Bug-Bounty: <handle>` or `X-HackerOne-Research: <handle>`. Anyone can type it, so defenders ignore it and WAFs block hunters and attackers alike. huntsig replaces the header with a signature nobody else can make.

## Try it (10 seconds, no setup)

```bash
pipx install git+https://github.com/zwanski2019/huntsig
huntsig demo
```

## Hunters: set up once

```bash
huntsig init
```

It asks for your handles (`hackerone:you, bugcrowd:you`), makes your key, and publishes your public key list to `https://<you>.github.io` with your `gh` login. No `gh`? It writes the file for you to upload anywhere.

```bash
huntsig doctor                                        # ✔ live and verifiable
huntsig curl https://target.example/api?id=1          # any curl command, now signed
huntsig proxy                                         # sign everything your tools and AI agents send
```

`huntsig proxy` runs [huntleash](https://github.com/zwanski2019/huntleash) first, so out-of-scope requests are blocked and never signed. A valid signature means the request passed a live scope check.

## Programs: check a request

Paste a request from your logs, WAF or Burp:

```bash
huntsig check request.txt
#   ✔ genuine researcher: hackerone/zwanski
#   ✔ their scope gate allowed it under program=acme, rule=*.acme.com
```

Verify at the edge with Cloudflare:

```bash
huntsig worker --trust https://researcher.github.io
cd huntsig-worker && npx wrangler deploy
```

Verified requests reach your origin with `Huntsig-Verified: platform/handle`. Allow them, rate-limit per researcher, or page the researcher instead of banning their IP.

## Proven on a real program

[examples/doordash-proof](examples/doordash-proof): DoorDash's real HackerOne scope loaded into huntleash, out-of-scope hosts blocked, in-scope requests signed, and `huntsig check` telling the genuine request from a tampered one and from the plain header.

## How it works

Ed25519 signatures over the method, host, path, query, the researcher's identity and the program rule, using HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) and the Web Bot Auth key directory that Cloudflare and Google already use for crawlers. Full profile in [SPEC.md](SPEC.md). Tested against an independent RFC 9421 library in both directions, and against the Worker verifier.

## Status

v0.2.0. Next: platform-hosted key lists, signed key lists, response signing. Issues and ideas welcome.

## Sponsor

huntsig is free and MIT-licensed, built and maintained by one researcher. If it helps your program or your hunting, you can [sponsor its development on GitHub](https://github.com/sponsors/zwanski2019).
