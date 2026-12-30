"""Print a signed-request fixture for worker/test.mjs (Python signs, JS verifies)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from huntsig import KeyPair, Signer, build_directory  # noqa: E402
from huntsig.base import Request  # noqa: E402

NOW = 1_800_000_000
AGENT = "https://researcher.example"
URL = "https://app.acme.example:8443/api/orders?id=42"

key = KeyPair.generate()
signer = Signer(key, AGENT, "hackerone", "zwanski", clock=lambda: NOW)
first = Request.make("POST", URL)
signer.sign(first, {"program": "acme", "rule": "*.acme.example"})
second = Request.make("POST", URL)
signer.sign(second)
print(
    json.dumps(
        {
            "now": NOW + 3,
            "agent": AGENT,
            "url": URL,
            "method": "POST",
            "headers": dict(first.headers.items()),
            "headers2": dict(second.headers.items()),
            "directory": build_directory([key], [{"platform": "hackerone", "handle": "zwanski"}]),
        }
    )
)
