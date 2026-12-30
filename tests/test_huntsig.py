import pytest

from huntsig import KeyPair, Signer, Verifier, build_directory, jwk_thumbprint, sf
from huntsig.base import Request, signature_base

AGENT = "https://researcher.example"
URL = "https://app.acme.example/api/orders?id=42"
NOW = 1_800_000_000


@pytest.fixture
def setup():
    key = KeyPair.generate()
    directory = build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}])
    calls = []

    def fetch(origin):
        calls.append(origin)
        return directory

    signer = Signer(key, AGENT, "hackerone", "zwanski", clock=lambda: NOW)
    verifier = Verifier(trusted_agents={AGENT}, fetch=fetch, clock=lambda: NOW + 5)
    return key, signer, verifier, calls


def signed(signer, url=URL, scope=None, method="GET"):
    req = Request.make(method, url, {"Accept": "*/*"})
    signer.sign(req, scope)
    return req


def test_round_trip_with_scope(setup):
    _, signer, verifier, calls = setup
    r = verifier.verify(signed(signer, scope={"program": "acme", "rule": "*.acme.example"}))
    assert r.ok, r.reason
    assert (r.platform, r.handle) == ("hackerone", "zwanski")
    assert r.scope == {"program": "acme", "rule": "*.acme.example"}
    assert calls == [AGENT]


def test_plain_header_is_not_enough(setup):
    _, _, verifier, _ = setup
    r = verifier.verify(Request.make("GET", URL, {"X-HackerOne-Research": "zwanski"}))
    assert not r.ok and r.reason == "unsigned"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda q: setattr(q, "url", URL.replace("42", "43")),
        lambda q: setattr(q, "url", URL.replace("/orders", "/admin")),
        lambda q: setattr(q, "url", URL.replace("app.acme", "evil.acme")),
        lambda q: setattr(q, "method", "DELETE"),
        lambda q: q.headers.set("Researcher-Identity", 'platform="hackerone", handle="someoneelse"'),
        lambda q: q.headers.set("Huntsig-Scope", 'program="other", rule="*"'),
    ],
)
def test_tampering_is_rejected(setup, mutate):
    _, signer, verifier, _ = setup
    req = signed(signer, scope={"program": "acme", "rule": "*.acme.example"})
    mutate(req)
    assert not verifier.verify(req).ok


def test_replay_is_rejected(setup):
    _, signer, verifier, _ = setup
    req = signed(signer)
    assert verifier.verify(req).ok
    r = verifier.verify(req)
    assert not r.ok and r.reason == "replayed nonce"


def test_expired_and_future(setup):
    key, signer, _, _ = setup
    directory = build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}])
    late = Verifier(trusted_agents={AGENT}, fetch=lambda o: directory, clock=lambda: NOW + 61)
    assert late.verify(signed(signer)).reason == "expired"
    early = Verifier(trusted_agents={AGENT}, fetch=lambda o: directory, clock=lambda: NOW - 120)
    assert early.verify(signed(signer)).reason == "created in the future"


def test_untrusted_agent(setup):
    key, _, verifier, _ = setup
    other = Signer(key, "https://stranger.example", "hackerone", "zwanski", clock=lambda: NOW)
    assert verifier.verify(signed(other)).reason == "signature agent not trusted"


def test_wrong_key_same_claim(setup):
    _, _, verifier, _ = setup
    impostor = Signer(KeyPair.generate(), AGENT, "hackerone", "zwanski", clock=lambda: NOW)
    assert verifier.verify(signed(impostor)).reason == "keyid not in the agent's directory"


def test_identity_must_be_listed():
    key = KeyPair.generate()
    directory = build_directory([key], [{"platform": "bugcrowd", "handle": "zwanski"}])
    v = Verifier(trusted_agents={AGENT}, fetch=lambda o: directory, clock=lambda: NOW)
    s = Signer(key, AGENT, "hackerone", "zwanski", clock=lambda: NOW)
    assert v.verify(signed(s)).reason == "identity not listed in the agent's directory"


def test_unsigned_scope_header_rejected(setup):
    _, signer, verifier, _ = setup
    req = signed(signer)
    req.headers.set("Huntsig-Scope", 'program="acme"')
    assert verifier.verify(req).reason == "scope header present but not signed"


def test_malformed_headers_do_not_crash(setup):
    _, _, verifier, _ = setup
    for si in ['huntsig=("@method"', "huntsig=(;tag", "=", 'huntsig=("@method");tag="huntsig";alg=1']:
        req = Request.make("GET", URL, {"Signature-Input": si, "Signature": "huntsig=:AAAA:"})
        assert not verifier.verify(req).ok


def test_agent_must_be_origin():
    with pytest.raises(ValueError):
        Signer(KeyPair.generate(), "http://researcher.example", "hackerone", "x")
    with pytest.raises(ValueError):
        Signer(KeyPair.generate(), "https://researcher.example/keys", "hackerone", "x")


def test_rfc7638_thumbprint_vector():
    # RFC 8037 appendix A.3: thumbprint of the Ed25519 example key
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    assert jwk_thumbprint(jwk) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def test_signature_base_shape(setup):
    _, signer, _, _ = setup
    req = signed(signer)
    comps = sf.parse_dict(req.headers.get("signature-input"))["huntsig"]
    base = signature_base(req, comps.value, sf.ser_member(comps)).decode().splitlines()
    assert base[0] == '"@method": GET'
    assert base[1] == '"@authority": app.acme.example'
    assert base[2] == '"@path": /api/orders'
    assert base[3] == '"@query": ?id=42'
    assert base[4] == '"signature-agent": "https://researcher.example"'
    assert base[-1].startswith('"@signature-params": ("@method" "@authority"')
