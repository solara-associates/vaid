# MANIFEST: VAID interop vector pack (v4)

See `CHANGES.md` for what changed from v3.

Six badge documents across six scenarios, generated deterministically
against the public `solara-associates/vaid` repository (`origin/main`,
commit `abafcd9`), using only the published test-only kernel seed for
`vaid.example` and fixed, locally-declared holder seeds. No key here has
ever been used, or should ever be used, for anything outside this
interoperability vector pack.

## Files

- `valid_single_hop.json`, `valid_one_hop_delegation.json`,
  `scope_widened_on_delegation.json`, `expired_badge.json`,
  `revoked_before_action.json`, `incomplete_chain.json`: the fixtures.
- `generate_fixtures.py`: regenerates all six, deterministically.
- `verify_fixtures.py`: independently re-verifies every fixture's
  signatures and every revocation-check result, using only `cryptography`
  and `rfc8785` (never `vaid_mint`/`vaid_pop`).
- `verify_standing.py`: independently checks each badge's `expires_at`
  against both the fixed, embedded request timestamp and a caller-supplied
  live instant (see `README.md`). Byte-identical to v3.
- `revocation-list.json`: a minimal revoked-VAID-id list for exercising
  the RevocationCheck seam against this pack. Byte-identical to v3.
- `README.md`: expected verification result and revocation status for
  every fixture, and how a verifier consumes `revocation-list.json`.
- `KEYS.md`: the kernel public key and its RFC 7638 thumbprint. Byte-identical
  to v3.
- `CHANGES.md`: what changed between v3 and v4.

See `README.md` for regeneration and verification commands, and for the
full table of expected results.

## SHA-256 of every fixture file (v4)

```
9367647a706429e460f695983787ffb1083083141bf10b51622bbc7bab462d76  expired_badge.json
146a7cf7fd8a8ec1eb4ff59b51315e378ee20a28c602dea8c2bf836c69f7844c  incomplete_chain.json
b02b38c7f358601d64d0dfecef99b8825a47872cc1864134e02fa80e8301fc6c  revoked_before_action.json
6f8058c18f7223aebe358c97d0178559b05656e1a95fe8f510e86909834a6e4d  scope_widened_on_delegation.json
1899161265d5e6a317a22363ad031046e617ba601663e51589e64d4ebeaba2f6  valid_one_hop_delegation.json
652583cc5ea0741698390e4c56babcd72d29e397ba2f5eb22b3f45819e535bf7  valid_single_hop.json
```

## SHA-256 of shared, non-fixture files (v4, unchanged from v3)

```
433482b8039fb51dfacc12af0243afe04b8bdfdc57c2b812c6f3e9a2b7bde935  revocation-list.json
c421a87479ad79468b8732d7113a8e47113e3cd2d052849d41baa53bcc2ab6c1  KEYS.md
60ebae2ded359e9d5832014ca4b748531143e8897c0ab866512d6928ddd5eba0  verify_standing.py
```

Confirmed identical to the same three files in v3
(`reports/s961/shrike-pack-v3/`).

## What each fixture is

| File | Case | Documents | Verification outcome | Authority assessment | Reason |
|---|---|---|---|---|---|
| `valid_single_hop.json` | Root agent VAID, no delegation, a validly signed request. The positive control. | 1 | PASS | VALID | none |
| `valid_one_hop_delegation.json` | Root delegates one level (depth 1, the shipped default) to a sub-agent whose scope and capabilities are checked-narrower; the sub-agent's request now verifies; the root is a fresh id, not on `revocation-list.json`. | 2 | PASS | VALID | none |
| `scope_widened_on_delegation.json` | An attempted delegation whose requested scope is not contained by the parent's. `mint_child` refuses before any key work; no child VAID is ever issued. | 1 | FAIL | NOT_AUTHORISED | `scope_widened` |
| `expired_badge.json` | A validly signed root VAID presented long after its own `expires_at`. The request's own signature still verifies; only the badge's standing fails. | 1 | PASS (request), fails standing | NOT_AUTHORISED | `expired` |
| `revoked_before_action.json` | The VAID is revoked, then a request is signed. | 1 | PASS (request) | REVOKED | none |
| `incomplete_chain.json` | A genuine one-hop delegation; the pack withholds the root document on purpose, so the child's lineage cannot be assembled. | 1 shipped (child only) | FAIL | UNAVAILABLE | `incomplete_lineage` |

Total: 6 badge documents across 6 scenarios.

## Fixed inputs (for reproduction)

- Kernel seed: `0x42` repeated 32 times, the published test-only seed for
  `vaid.example` (`docs/a2a/v1/vectors/generate_vectors.py:41` in
  `solara-associates/vaid`). Never use this seed, or `vaid.example`, for
  anything beyond interoperability testing.
- Holder seeds `0x01`..`0x0e` repeated 32 times each, one per holder key
  across the 6 scenarios, declared in `generate_fixtures.py`, not
  published anywhere else. Also test-only.
- `tenant_id`: `interop-vectors-synthetic`.
- Kernel issuance TTL: `VAID_TTL_HOURS = 288` (unchanged from v3).
- All mint timestamps and request timestamps/nonces are fixed literals in
  `generate_fixtures.py`, not the wall clock; see the file for every
  value.
