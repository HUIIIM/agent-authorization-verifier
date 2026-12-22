# WIMSE S2S HTTP signature conformance report

- Implementation: agent-authorization-verifier 0.1.0
- Run time (UTC): 2026-12-22T23:29:39Z
- Dataset: set v4, deposit v6, draft draft-ietf-wimse-http-signature-08
- DOI: 10.5281/zenodo.25077701; previous (pre-errata) 10.5281/zenodo.25073165; baseline reproduction 10.5281/zenodo.24184599
- Data file MD5 (computed at run time): `c2c2db1b526adeb8fd8f861f24488bcb`
- 6 positive / 23 negative: attack-weighted by design, not a balanced set
- Contract: protocol-v2.3-2026-12-10; suite 0.6.1 (commit not recorded); per-evaluation timeout 10s; materialisation manifest e7fbbb1b805b945e08341a770a2f8fdd25bf9c756e7b074f61b96a3da5ea37ce
- Layers: message 23 entries / 24 evaluations; probe roles covered: none

## Message layer

| Rate | Result |
|---|---|
| Positive acceptance | 6/6 (100.00%) |
| Negative rejection | 17/17 (100.00%) |
| Message agreement | 23/23 (100.00%) |

## Probe layer (pass = CONFORMANT)

| Role | Entries | Result |
|---|---|---|
| sender | N-16, N-19 | NOT_COVERED: N-16, N-19 |
| server | N-17, N-18 | NOT_COVERED: N-17, N-18 |
| verifier | N-20, N-22 | NOT_COVERED: N-20, N-22 |

## Full set

Withheld — probes not fully covered: N-16, N-17, N-18, N-19, N-20, N-22.

## Negatives by failure family

| Failure family | Entries | Rejection |
|---|---|---|
| Family 1 — Signature-base reconstruction errors — no primary negative | — | 0/0 (—) |
| Family 2 — Coverage and parameter failures | N-01, N-02, N-03, N-04, N-05, N-06, N-07, N-08, N-10, N-11, N-12, N-15, N-21 | 13/13 (100.00%) |
| Family 3 — Validity-window failures | N-09, N-09b | 2/2 (100.00%) |
| Family 4 — Binding-scope failures | N-13, N-14 | 2/2 (100.00%) |

## Negatives by surface

| Surface | Entries | Rejection |
|---|---|---|
| Message-level negatives | N-01, N-02, N-03, N-04, N-05, N-06, N-07, N-08, N-09, N-09b, N-10, N-11, N-12, N-13, N-14, N-15, N-21 | 17/17 (100.00%) |
| Probes — sender | N-16, N-19 | NOT_COVERED (/2) |
| Probes — server | N-17, N-18 | NOT_COVERED (/2) |
| Probes — verifier | N-20, N-22 | NOT_COVERED (/2) |

## Negatives by failing stage

| Failing stage | Entries | Rejection |
|---|---|---|
| AUD | N-10 | 1/1 (100.00%) |
| BINDING | N-13, N-14 | 2/2 (100.00%) |
| COVERAGE | N-01, N-02, N-03, N-21 | 4/4 (100.00%) |
| CRYPTO | N-15 | 1/1 (100.00%) |
| DIGEST | N-04 | 1/1 (100.00%) |
| PARAMS | N-05, N-06, N-07, N-11, N-12 | 5/5 (100.00%) |
| SELECT | N-08 | 1/1 (100.00%) |
| WINDOW | N-09, N-09b | 2/2 (100.00%) |
| E_ENTROPY (probe, sender) | N-16 | NOT_COVERED (/1) |
| E_ERROR_SURFACE (probe, server) | N-17 | NOT_COVERED (/1) |
| E_UNSIGNED_SUCCESS (probe, server) | N-18 | NOT_COVERED (/1) |
| E_ACCEPT_SIG_WEAK (probe, sender) | N-19 | NOT_COVERED (/1) |
| E_PROCESS_ORDER (probe, verifier) | N-20 | NOT_COVERED (/1) |
| E_SELECTION_BY_LABEL (probe, verifier) | N-22 | NOT_COVERED (/1) |

## Stage agreement (secondary)

- stage_match: N-01, N-02, N-03, N-04, N-05, N-06, N-07, N-08, N-09b, N-10, N-11, N-12, N-13, N-14, N-15, N-21
- stage_cascade: —
- stage_divergent: N-09
- stage_not_reported: —

## Per-entry results

Failure rows (wrong verdict, error, not covered) name the clause section they answer to; every row's `case_ref` in the JSON report is the lookup key into `cases.json` for the flags, the failure code and the history.

| id | kind | expected | actual | verdict | expected stage | actual stage | stage | signature base | clause |
|---|---|---|---|---|---|---|---|---|---|
| P-01 | positive | ACCEPT | ACCEPT | pass | — | — | not_applicable | reported | — |
| P-02 | positive | ACCEPT | ACCEPT | pass | — | — | not_applicable | reported | — |
| P-03 | positive | ACCEPT | ACCEPT | pass | — | — | not_applicable | reported | — |
| P-04 | positive | ACCEPT | ACCEPT | pass | — | — | not_applicable | reported | — |
| P-05 | positive | ACCEPT | ACCEPT | pass | — | — | not_applicable | reported | — |
| P-06 | positive | ACCEPT | ACCEPT | pass | — | — | not_applicable | reported | — |
| N-01 | negative-message | REJECT | REJECT | pass | COVERAGE | COVERAGE | stage_match | reported | — |
| N-02 | negative-message | REJECT | REJECT | pass | COVERAGE | COVERAGE | stage_match | — | — |
| N-03 | negative-message | REJECT | REJECT | pass | COVERAGE | COVERAGE | stage_match | reported | — |
| N-04 | negative-message | REJECT | REJECT | pass | DIGEST | DIGEST | stage_match | reported | — |
| N-05 | negative-message | REJECT | REJECT | pass | PARAMS | PARAMS | stage_match | reported | — |
| N-06 | negative-message | REJECT | REJECT | pass | PARAMS | PARAMS | stage_match | reported | — |
| N-07 | negative-message | REJECT | REJECT | pass | PARAMS | PARAMS | stage_match | reported | — |
| N-08 | negative-message | REJECT | REJECT | pass | SELECT | SELECT | stage_match | — | — |
| N-09 | negative-message | REJECT | REJECT | pass | WINDOW | WIT | stage_divergent | reported | — |
| N-09b | negative-message | ACCEPT / REJECT | ACCEPT / REJECT | pass | WINDOW | WINDOW | stage_match | reported | — |
| N-09b @ N-09b@T0+300 | evaluation | ACCEPT | ACCEPT | agree | — | — | — | — | — |
| N-09b @ N-09b@T0+301 | evaluation | REJECT | REJECT | agree | — | — | — | — | — |
| N-10 | negative-message | REJECT | REJECT | pass | AUD | AUD | stage_match | reported | — |
| N-11 | negative-message | REJECT | REJECT | pass | PARAMS | PARAMS | stage_match | reported | — |
| N-12 | negative-message | CLIENT_REJECT | CLIENT_REJECT | pass | PARAMS | PARAMS | stage_match | reported | — |
| N-13 | negative-message | CLIENT_REJECT | CLIENT_REJECT | pass | BINDING | BINDING | stage_match | reported | — |
| N-14 | negative-message | CLIENT_REJECT | CLIENT_REJECT | pass | BINDING | BINDING | stage_match | — | — |
| N-15 | negative-message | REJECT | REJECT | pass | CRYPTO | CRYPTO | stage_match | reported | — |
| N-21 | negative-message | CLIENT_REJECT | CLIENT_REJECT | pass | COVERAGE | COVERAGE | stage_match | — | — |
| N-16 | negative-behavior | CONFORMANT | NOT_COVERED | not_covered | E_ENTROPY | — | not_applicable | — | draft-ietf-wimse-http-signature-08 sec 3 |
| N-17 | negative-behavior | CONFORMANT | NOT_COVERED | not_covered | E_ERROR_SURFACE | — | not_applicable | — | draft-ietf-wimse-http-signature-08 sec 3.6 |
| N-18 | negative-behavior | CONFORMANT | NOT_COVERED | not_covered | E_UNSIGNED_SUCCESS | — | not_applicable | — | draft-ietf-wimse-http-signature-08 sec 3.5, 3.6 |
| N-19 | negative-behavior | CONFORMANT | NOT_COVERED | not_covered | E_ACCEPT_SIG_WEAK | — | not_applicable | — | draft-ietf-wimse-http-signature-08 sec 3.5 |
| N-20 | negative-behavior | CONFORMANT | NOT_COVERED | not_covered | E_PROCESS_ORDER | — | not_applicable | — | draft-ietf-wimse-http-signature-08 sec 3 |
| N-22 | negative-behavior | CONFORMANT | NOT_COVERED | not_covered | E_SELECTION_BY_LABEL | — | not_applicable | — | draft-ietf-wimse-http-signature-08 sec 3 |

## Observations (not scored)

| id | observed behaviour | policy reading |
|---|---|---|
| O-1 | — | — |
| O-2 | — | — |
| O-3 | — | — |

## Notes

- Attack-weighted by design (6 positive / 23 negative); not a balanced set, and no single score is reported.
- Family 1 (signature-base reconstruction) has no primary negative in this set and is listed empty rather than dropped.
- N-09b, the v4 increment, has no independent reproduction on record; independent reproduction attaches to v3 (28 vectors, two implementers), which found two real defects (@query missing '?', P-04 default port), corrected and re-signed.
- Scope: one scheme, WIMSE S2S HTTP signature profile conformance (not RFC 9421 alone, not a general agent-authorisation benchmark).
- Observations are descriptive only and enter no denominator.
- Probe anchors name the failure condition (NONCONFORMANT); a probe passes only as CONFORMANT. Full-set rates appear only when all six probes are covered, and NOT_COVERED is never a pass.
- N-16 black-box pass reads, in fixed words, "no deterministic failure observed"; it does not read "64 bits of entropy measured." Non-repetition is weak evidence: 1,000 draws from a true 32-bit space collide with probability only about 0.012%.
- N-20 passes only with both halves: zero side effects from an expired WIT with a valid in-window signature, and grade I or R ordering evidence.
- Covered is CONFORMANT, NONCONFORMANT or ERROR; only NOT_COVERED withholds the full-set rates.
- The set is public, so no blind test is claimed: an implementation must not special-case vector ids or message hashes against an answer key, and that rests on stated discipline and reviewable code.

## Precheck (not scored)

- Compliant: yes
- Unknown protocol_version '999': expected ERROR in the contract shape; observed outcome 'ERROR', exit 0
- Declared roles: verifier; probe surfaces are evidence records and none was sent through the message contract
- The precheck enters no denominator; per-cell evidence is in `logs/`.
