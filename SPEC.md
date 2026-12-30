# huntsig profile, version 1 (draft)

A profile of HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) and the Web Bot Auth key directory, for traffic sent by bug bounty researchers and their AI agents.

## Problem

Programs identify researcher traffic with plain headers such as `X-HackerOne-Research: <handle>`. Anyone can send them, so defenders are advised to ignore them. huntsig makes the claim checkable: the request is signed with a key the researcher publishes, the signature covers the researcher's identity, and the hunter's scope gate signs only requests it already approved.

## Headers the researcher adds

| Header | Value | Example |
|---|---|---|
| `Signature-Agent` | sf-string: the https origin that hosts the key directory | `"https://zwanski2019.github.io"` |
| `Researcher-Identity` | sf-dictionary of strings: `platform`, `handle` | `platform="hackerone", handle="zwanski"` |
| `Huntsig-Scope` (optional) | sf-dictionary of strings from the scope gate: `program`, `rule` | `program="acme", rule="*.acme.com"` |
| `Signature-Input` | RFC 9421, label `huntsig` | see below |
| `Signature` | RFC 9421, label `huntsig` | `huntsig=:...:` |

## Signature

- Covered components, in this order: `"@method" "@authority" "@path" "@query" "signature-agent" "researcher-identity"`, then `"huntsig-scope"` when that header is present.
- Parameters: `created`, `expires` (at most 300 seconds after `created`), `keyid` (RFC 7638 SHA-256 JWK thumbprint, base64url), `alg="ed25519"`, `nonce`, `tag="huntsig"`.
- Algorithm: Ed25519 only.

```
Signature-Input: huntsig=("@method" "@authority" "@path" "@query" "signature-agent" "researcher-identity" "huntsig-scope");created=1800000000;expires=1800000060;keyid="kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";alg="ed25519";nonce="m3v...";tag="huntsig"
```

## Key directory

Served at `<Signature-Agent>/.well-known/http-message-signatures-directory`, the Web Bot Auth location, with one added member:

```json
{
  "keys": [{"kty": "OKP", "crv": "Ed25519", "x": "..."}],
  "huntsig": {"version": 1, "identities": [{"platform": "hackerone", "handle": "zwanski"}]}
}
```

A researcher without a domain can use GitHub Pages (add `.nojekyll` so the `.well-known` folder is served).

## Verifier rules

A verifier accepts a request only if all of these hold:

1. A `Signature-Input` member has `tag="huntsig"` and a matching `Signature` member.
2. It covers every required component, and covers `huntsig-scope` whenever that header is present.
3. `alg` is `ed25519`; `created`, `expires`, `keyid` and `nonce` are present; `created` is not more than 30 seconds in the future, `expires` has not passed, and the window is at most 300 seconds.
4. `Signature-Agent` is a bare https origin and, if the verifier keeps an allowlist, is on it.
5. The directory at that origin holds a key whose thumbprint equals `keyid`, and the signature verifies over the RFC 9421 signature base.
6. The `Researcher-Identity` platform and handle are listed in the directory's `huntsig.identities`.
7. The `keyid` and `nonce` pair has not been seen before its `expires`.

## Trust

A valid signature proves the request came from whoever controls the directory origin and that the request was not changed. It does not by itself prove that origin belongs to the named platform account. Programs close that gap with an allowlist of invited researchers' origins, or by checking that the platform profile links to the origin. A platform-hosted directory (for example one served by the bounty platform for each verified hacker) would remove the gap; that is the main open question for version 2.

## Open questions

- Platform-hosted directories and signed directory responses (Web Bot Auth signs the directory response itself).
- The `Signature-Agent` dictionary form used by later Web Bot Auth drafts.
- Response signing, so a researcher can prove what a program's server returned.
