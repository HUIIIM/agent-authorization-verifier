#!/usr/bin/env python3
"""Which gate carries N-10 and N-13? Change one input, ask the adapter again.

These are diagnostics, not suite evaluations; they produce no score.

Usage (suite's ``src`` on PYTHONPATH): wimse_ablation.py DATASET
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from pathlib import Path

from wimse_conformance.dataset import parse_dataset
from wimse_conformance.drive import prepare

ADAPTER = Path(__file__).resolve().parent / "wimse_conformance_adapter.py"
PAIRED = "corresponding_request_raw_base64"


def ask(request: dict) -> dict:
    done = subprocess.run(
        [sys.executable, str(ADAPTER)],
        input=json.dumps(request).encode(),
        capture_output=True,
        check=True,
    )
    answer = json.loads(done.stdout)
    return {k: answer[k] for k in ("outcome", "failure_stage", "failure_code")}


def broken_signature(encoded: str) -> str:
    """Flip one bit in the message's first signature value."""
    raw = base64.b64decode(encoded)
    found = re.search(rb"(?im)^Signature: *\w+=:([A-Za-z0-9+/=]+):", raw)
    value = bytearray(base64.b64decode(found[1]))
    value[0] ^= 1
    changed = raw[: found.start(1)] + base64.b64encode(bytes(value)) + raw[found.end(1) :]
    return base64.b64encode(changed).decode()


def zero_nonce(encoded: str) -> str:
    """Give the paired request the all-zero nonce that N-13's response names."""
    changed = re.sub(rb'nonce="[^"]+"', b'nonce="' + b"0" * 32 + b'"', base64.b64decode(encoded))
    return base64.b64encode(changed).decode()


def main() -> int:
    ds = parse_dataset(sys.argv[1])
    requests = {q.vector_id: q.to_dict() for q in prepare(ds).requests}
    n10, n13 = requests["N-10"], requests["N-13"]
    broken = n10 | {"message_raw_base64": broken_signature(n10["message_raw_base64"])}
    out = {
        "dataset_file_md5": ds.file_md5,
        "N-10": {
            "message_bytes": len(base64.b64decode(n10["message_raw_base64"])),
            "as_published": ask(n10),
            "signature_broken": ask(broken),
        },
        "N-13": {
            "as_published": ask(n13),
            "paired_request_nonce_zeroed": ask(n13 | {PAIRED: zero_nonce(n13[PAIRED])}),
        },
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
