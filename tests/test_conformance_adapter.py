"""The conformance-suite adapter: contract shape, and no use of identifiers."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "examples/trusted-config.json").read_text(encoding="utf-8"))


def ask(example: str, **overrides) -> dict:
    raw = (ROOT / "examples" / example).read_bytes()
    request = {
        "protocol_version": "1",
        "vector_id": "any",
        "evaluation_id": "any@T",
        "recipient_role": "server",
        "verify_time_unix": 1795000060,
        "trusted_config": {
            "wimse_aud_trusted": CONFIG["trusted_audiences"],
            "issuer_anchor_jwk": CONFIG["issuer_anchor_jwk"],
        },
        "message_raw_base64": base64.b64encode(raw).decode(),
    } | overrides
    done = subprocess.run(
        [sys.executable, str(ROOT / "adapters/wimse_conformance_adapter.py")],
        input=json.dumps(request).encode(),
        capture_output=True,
        check=True,
    )
    return json.loads(done.stdout)


@pytest.mark.parametrize("vector_id", ["P-01", "N-10", "unheard-of"])
def test_verdict_follows_the_message_not_the_id(vector_id):
    accepted = ask("p-01-request.http", vector_id=vector_id, message_sha256="0" * 64)
    rejected = ask("n-10-request.http", vector_id=vector_id, message_sha256="0" * 64)
    assert (accepted["vector_id"], accepted["outcome"]) == (vector_id, "ACCEPT")
    assert accepted["reconstructed_signature_base"].startswith('"@method": ')
    assert (rejected["outcome"], rejected["failure_stage"]) == ("REJECT", "AUD")


@pytest.mark.parametrize(
    "overrides",
    [
        {"protocol_version": "999"},
        {"verify_time_unix": None},
        {"recipient_role": "client"},
        {"message_raw_base64": "not base64!"},
    ],
)
def test_unusable_request_is_error_not_a_verdict(overrides):
    answer = ask("p-01-request.http", **overrides)
    assert answer["outcome"] == "ERROR"
    assert answer["signature_base_unavailable_reason"] == "error"
    assert answer["error"]["detail"]
