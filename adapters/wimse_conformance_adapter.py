#!/usr/bin/env python3
"""Subprocess adapter: WIMSE HTTP signature conformance suite -> this verifier.

Speaks the suite's message contract (protocol_version "1"): one JSON request
on stdin, one JSON response on stdout, one process per evaluation. The
judgment is the unmodified ``agent_auth_verifier.Verifier``; this file only
decodes the request and maps the resulting ``Judgment`` onto the contract's
fields.

``vector_id`` and ``evaluation_id`` are echoed because the contract requires
it, and are used for nothing else. No message hash is read. Every branch
below depends only on the contract version, on whether an input is usable,
or on the verifier's own stage record.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agent_auth_verifier import TrustedConfig, Verifier

PROTOCOL_VERSION = "1"


class ContractError(ValueError):
    """The request cannot be judged; answered as ERROR, never as a verdict."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind


def decode(encoded: str) -> str:
    # surrogateescape is the inverse of what the verifier's parser applies to
    # the body, so arbitrary body bytes survive the round trip.
    return base64.b64decode(encoded, validate=True).decode("utf-8", "surrogateescape")


def base_unavailable_reason(judgment) -> str:
    """Why there is no signature base, from the verifier's stage record."""
    base, select = judgment.stage("BASE"), judgment.stage("SELECT")
    if base is not None and base.status == "fail":
        return "error"  # construction was attempted and failed
    if base is not None and base.status == "skip":
        return "unsigned"
    if select is not None and select.code == "E_TAG_AMBIGUOUS":
        return "ambiguous_signature"
    if select is not None and select.code == "E_NO_WIMSE_SIGNATURE":
        return "unsigned"
    return "not_reached"


def evaluate(request: dict) -> dict:
    version = request.get("protocol_version")
    if version != PROTOCOL_VERSION:
        raise ContractError(
            "unknown_protocol_version", f"speaks {PROTOCOL_VERSION!r}, was sent {version!r}"
        )
    verify_time = request["verify_time_unix"]
    if not isinstance(verify_time, int):
        raise ContractError("no_verify_time", "verify_time_unix is not an integer")
    config = request["trusted_config"]
    paired = request.get("corresponding_request_raw_base64")
    judgment = Verifier(
        TrustedConfig(
            trusted_audiences=config["wimse_aud_trusted"],
            issuer_anchor_jwk=config["issuer_anchor_jwk"],
        )
    ).verify(
        decode(request["message_raw_base64"]),
        verify_time,
        paired_request_raw=None if paired is None else decode(paired),
    )
    if judgment.role != request["recipient_role"]:
        raise ContractError(
            "role_mismatch",
            f"message was judged as {judgment.role}, asked as {request['recipient_role']}",
        )
    stages = [
        f"{s.stage}={s.status}" + (f"/{s.code}: {s.detail}" if s.status == "fail" else "")
        for s in judgment.stages
    ]
    return {
        "outcome": judgment.verdict,
        "failure_stage": judgment.failing_stage,
        "failure_code": judgment.failing_code,
        "reconstructed_signature_base": judgment.signature_base,
        "signature_base_unavailable_reason": (
            None if judgment.signature_base is not None else base_unavailable_reason(judgment)
        ),
        "notes": "; ".join(stages),
    }


def main() -> int:
    request = json.load(sys.stdin)
    response = {
        "protocol_version": PROTOCOL_VERSION,
        "vector_id": request.get("vector_id"),
        "evaluation_id": request.get("evaluation_id"),
    }
    try:
        response |= evaluate(request)
    except Exception as exc:  # noqa: BLE001 -- the contract wants ERROR, not a crash
        response |= {
            "outcome": "ERROR",
            "failure_stage": None,
            "failure_code": None,
            "reconstructed_signature_base": None,
            "signature_base_unavailable_reason": "error",
            "error": {"type": getattr(exc, "kind", type(exc).__name__), "detail": str(exc)},
        }
    print(json.dumps(response))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
