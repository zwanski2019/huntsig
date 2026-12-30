"""Cross-check huntsig against an independent RFC 9421 implementation.

Skipped when http-message-signatures (pyauth) or requests is not installed.
"""

import datetime

import pytest

hms = pytest.importorskip("http_message_signatures")
requests = pytest.importorskip("requests")

from huntsig import KeyPair, Signer, Verifier, build_directory  # noqa: E402
from huntsig.base import Request  # noqa: E402

AGENT = "https://researcher.example"
URL = "https://app.acme.example/api/orders?id=42"


class _Keys(hms.HTTPSignatureKeyResolver):
    def __init__(self, key):
        self.key = key

    def resolve_public_key(self, key_id):
        return self.key.public if key_id == self.key.keyid else None

    def resolve_private_key(self, key_id):
        return self.key.private


def test_independent_library_verifies_huntsig():
    key = KeyPair.generate()
    ours = Request.make("GET", URL)
    Signer(key, AGENT, "hackerone", "zwanski").sign(ours, {"program": "acme", "rule": "*.acme.example"})
    prepared = requests.Request("GET", URL, headers=dict(ours.headers.items())).prepare()
    v = hms.HTTPMessageVerifier(signature_algorithm=hms.algorithms.ED25519, key_resolver=_Keys(key))
    results = v.verify(prepared, expect_tag="huntsig")
    assert results and results[0].label == "huntsig"


def test_huntsig_verifies_independent_library():
    key = KeyPair.generate()
    ours = Request.make("GET", URL)
    Signer(key, AGENT, "hackerone", "zwanski").sign(ours)  # sets identity and agent headers
    prepared = requests.Request("GET", URL, headers={
        "Signature-Agent": ours.headers.get("signature-agent"),
        "Researcher-Identity": ours.headers.get("researcher-identity"),
    }).prepare()
    signer = hms.HTTPMessageSigner(signature_algorithm=hms.algorithms.ED25519, key_resolver=_Keys(key))
    signer.sign(
        prepared,
        key_id=key.keyid,
        created=datetime.datetime.now(datetime.UTC),
        expires=datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=60),
        nonce="interop-nonce-1",
        label="huntsig",
        tag="huntsig",
        include_alg=True,
        covered_component_ids=("@method", "@authority", "@path", "@query", "signature-agent", "researcher-identity"),
    )
    directory = build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}])
    theirs = Request.make("GET", URL, dict(prepared.headers))
    r = Verifier(trusted_agents={AGENT}, fetch=lambda o: directory).verify(theirs)
    assert r.ok, r.reason
    assert (r.platform, r.handle) == ("hackerone", "zwanski")
