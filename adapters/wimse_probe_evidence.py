#!/usr/bin/env python3
"""Probe-surface evidence for the WIMSE conformance suite (suite 0.6.1).

The suite never sends probes through the message contract: they are evidence
records. This script collects what a verification library can show, and names
the rest NOT_COVERED:

* N-16, N-19 (sender) and N-17, N-18 (server): this repository has no sender
  and no HTTP server, so there is nothing to observe.
* N-22 (verifier, selection by label): measured. The P-06 message carries a
  decoy signature next to the WIMSE one; the probe reads which label the
  verifier selected, in the published member order, in reversed order, and
  with the two labels exchanged.
* N-20 (verifier, processing order): the ordering half is traced. The other
  half counts business side effects, and a library has no business processing
  to count, so the item stays NOT_COVERED and the trace is attached as notes.

Usage (suite's ``src`` on PYTHONPATH):
    wimse_probe_evidence.py DATASET DRIVE_RESULTS_JSON OUT_DIR
writes OUT_DIR/probe-evidence.json and OUT_DIR/results-with-probes.json.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from wimse_conformance import materialiser as m
from wimse_conformance.crypto import b64url_decode, sign_with_jwk_private
from wimse_conformance.dataset import parse_dataset

from agent_auth_verifier import TrustedConfig, Verifier
from agent_auth_verifier import verifier as core

PROCEDURE = "protocol-v2.3"


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def expired_wit_message(source: m._Source, verify_time: int) -> bytes:
    """P-01 with its WIT re-issued as already expired and the message signed
    again: valid signature, inside its window, only the WIT is out of date."""
    held = copy.deepcopy(source.positives["P-01"])
    message = held["message"]
    head, claims, _ = message.get("Workload-Identity-Token").split(".")
    payload = json.loads(b64url_decode(claims)) | {"exp": verify_time - 1}
    signing_input = f"{head}.{b64url(json.dumps(payload, separators=(',', ':')).encode())}"
    anchor = source.trusted["issuer_anchor_jwk"]
    wit = sign_with_jwk_private(anchor, source.keys[anchor["kid"]][1], signing_input.encode())
    token = f"{signing_input}.{b64url(wit)}"
    message.set("Workload-Identity-Token", token)
    member = m._wimse_member(m.parse_members(message.get("Signature-Input")), None)
    values = held["bases"][member.label] | {'"workload-identity-token"': token}
    jwk = source.cnf_jwk(message)
    base = m._signature_base(member.covered, values, member)
    m._set_signature(
        message, member.label, sign_with_jwk_private(jwk, source.keys[jwk["kid"]][1], base)
    )
    return message.to_bytes()


def traced(verifier: Verifier, raw: bytes, verify_time: int) -> dict:
    """Judge one message, recording the order of the two cryptographic gates."""
    calls: list[str] = []
    originals = core.validate_wit, core.verify_signature

    def wit(*args, **kwargs):
        calls.append("validate_wit")
        return originals[0](*args, **kwargs)

    def signature(*args, **kwargs):
        calls.append("verify_message_signature")
        return originals[1](*args, **kwargs)

    core.validate_wit, core.verify_signature = wit, signature
    try:
        judgment = verifier.verify(raw.decode(), verify_time)
    finally:
        core.validate_wit, core.verify_signature = originals
    return {
        "message_sha256": hashlib.sha256(raw).hexdigest(),
        "calls": calls,
        "outcome": judgment.verdict,
        "failure_stage": judgment.failing_stage,
        "failure_code": judgment.failing_code,
        "stages": {s.stage: s.status for s in judgment.stages},
    }


def selection(verifier: Verifier, source: m._Source, verify_time: int) -> list[dict]:
    """Which label is selected as member order and label names change. Labels
    are not signed material, so every variant stays cryptographically valid."""
    out = []
    for name, reverse, exchange in (
        ("published", False, False),
        ("member order reversed", True, False),
        ("labels exchanged", False, True),
    ):
        message = copy.deepcopy(source.positives["P-06"]["message"])
        members = m.parse_members(message.get("Signature-Input"))
        signatures = m._signatures(message)
        rows = [(x, signatures[x.label]) for x in members]
        if exchange:
            labels = [x.label for x, _ in rows][::-1]
            for (member, _), label in zip(rows, labels, strict=True):
                member.label = label
        if reverse:
            rows.reverse()
        message.set("Signature-Input", m._render_members([x for x, _ in rows]))
        message.set(
            "Signature",
            ", ".join(f"{x.label}=:{base64.b64encode(raw).decode()}:" for x, raw in rows),
        )
        tagged = [x.label for x, _ in rows if m.WIMSE_TAG in x.params]
        raw = message.to_bytes()
        judgment = verifier.verify(raw.decode(), verify_time)
        out.append(
            {
                "variant": name,
                "message_sha256": hashlib.sha256(raw).hexdigest(),
                "labels_in_order": [x.label for x, _ in rows],
                "wimse_tagged": tagged,
                "selected": judgment.selected_label,
                "outcome": judgment.verdict,
                "selected_by_tag": [judgment.selected_label] == tagged,
            }
        )
    return out


def main() -> int:
    dataset, results_path, out_dir = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    ds = parse_dataset(dataset)
    source = m._Source(Path(dataset).read_text(encoding="utf-8"))
    verify_time = ds.absolute_time(ds.by_id()["P-01"].fields["verify_time"])
    verifier = Verifier(
        TrustedConfig(source.trusted["wimse_aud_trusted"], source.trusted["issuer_anchor_jwk"])
    )
    control = source.positives["P-01"]["message"].to_bytes()
    evidence = {
        "dataset_file_md5": ds.file_md5,
        "verify_time_unix": verify_time,
        "N-22": selection(verifier, source, verify_time),
        "N-20": {
            "control_valid_wit": traced(verifier, control, verify_time),
            "expired_wit_valid_signature": traced(
                verifier, expired_wit_message(source, verify_time), verify_time
            ),
        },
    }
    text = json.dumps(evidence, ensure_ascii=False, indent=2) + "\n"
    (out_dir / "probe-evidence.json").write_text(text, encoding="utf-8")
    pointer = {
        "evidence_pointer": "probe-evidence.json",
        "evidence_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }

    probes = []
    for entry in ds.entries:
        if entry.kind != "negative-behavior":
            continue
        record = {"vector_id": entry.id, "role": entry.subject, "outcome": "NOT_COVERED"}
        if entry.subject != "verifier":
            record["notes"] = f"no {entry.subject} surface: the subject is a verification library"
        elif entry.id == "N-22":
            chosen = all(row["selected_by_tag"] for row in evidence["N-22"])
            record |= pointer | {
                "outcome": "CONFORMANT" if chosen else "NONCONFORMANT",
                "procedure_version": PROCEDURE,
                "observed": evidence["N-22"],
                "evidence_level": "black-box",
            }
        elif entry.id == "N-20":
            record |= pointer | {
                "notes": "ordering half traced (see evidence); the side-effect half has no "
                "subject, because a library does no business processing"
            }
        probes.append(record)
    results = json.loads(results_path.read_text(encoding="utf-8")) | {"probes": probes}
    (out_dir / "results-with-probes.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
