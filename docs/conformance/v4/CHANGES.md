# CHANGES: v3 → v4

Fixes one defect in `valid_one_hop_delegation.json`; everything else is
byte-identical to v3. This is a fault in our v3 pack, not in Shrike's
implementation or its 8 December run.

## What was wrong

`valid_one_hop_delegation.json`'s root VAID (`vaid_id`
`80655723-6af5-5ff5-8b47-65e84d487ebe` in v1–v3) was itself one of the two
entries in `revocation-list.json`. The fixture's own
`authority_assessment` (`VALID`) reflected the issuer's posture at mint
time, before the revocation list existed as a separate artifact, but once
a verifier applies `revocation-list.json` through the `RevocationCheck`
seam (R.4), revocation is inherited down the lineage (R.4.4), so the
child's `Revoked` result was never a demonstration of correct
lineage-inherited revocation on an *otherwise-valid* vector. It was this
pack shipping a positive control whose own root was on the shared
revocation list. Habiru Abubakar's run against Shrike's verifier correctly
reported `Revocation Revoked` for this vector on 8 December; that is the
correct result for a root on the list, not a bug in Shrike's runtime.

`revoked_before_action.json` is unaffected: its root (`vaid_id`
`0a5efe0b-531a-55ad-b529-266a74ee7444`) is the *other* entry in
`revocation-list.json`, and demonstrating `Revoked` is exactly that
fixture's purpose.

## What changed

- `valid_one_hop_delegation.json`:
  - New root and child `vaid_id`s (`a340fc39-7687-57df-b3dc-5e4066148802`
    and `b81fba43-e52f-5f4f-8e4d-d4b4ae241ec2`), minted under a different
    internal scenario tag so neither collides with either entry in
    `revocation-list.json`. The fixture now resolves `NotRevoked` once the
    shared revocation list is applied, as a positive control should.
  - A signed request from the **child** added to the file, using the same
    request-signing scheme as `valid_single_hop.json` (RFC 8785
    canonicalisation, SHA-256, Ed25519 over the `RequestAuthPayload`,
    carried in `x-synthera-vaid` / `x-synthera-timestamp` /
    `x-synthera-nonce` / `x-synthera-signature`). v1–v3 shipped no
    request for this vector; Shrike's own note on the v3 run was that
    there was none to present. Signed `2026-12-07T00:15:00Z`, inside the
    validity window, nonce `request-nonce-one-hop-delegation-0001`.
  - Root and child `issued_at`/`expires_at` unchanged
    (`2026-12-07T00:00:00Z`–`2026-12-19T00:00:00Z`); scope boundaries,
    capability sets, and tenant unchanged.
- `generate_fixtures.py`: `scenario_valid_one_hop_delegation()` now mints
  under scenario tag `valid_one_hop_delegation_v4` (was
  `valid_one_hop_delegation`) so its deterministic ids move, and signs the
  child's request after minting. No other scenario function changed.
- `verify_fixtures.py`: generalised the one case-to-four-case list of which
  fixtures carry a request to verify, and which document's `vaid_id`/
  `tenant_id` the request payload is checked against, so
  `valid_one_hop_delegation` is checked against its **child** document
  (the signer), not a `vaid_document` key this multi-document fixture
  never had. No change to how any badge signature, any other request, or
  the revocation/lineage demo is checked.
- `README.md`, `MANIFEST.md`: updated expected-results table and SHA-256
  list for `valid_one_hop_delegation.json` only.

## Unchanged

- `valid_single_hop.json`, `scope_widened_on_delegation.json`,
  `expired_badge.json`, `revoked_before_action.json`,
  `incomplete_chain.json`: byte-identical to v3 (same SHA-256; see
  `MANIFEST.md`).
- `revocation-list.json`, `KEYS.md`, `verify_standing.py`: byte-identical
  to v3. `revocation-list.json`'s second entry
  (`80655723-6af5-5ff5-8b47-65e84d487ebe`) is no longer the id of any
  document in this pack; it is kept unchanged rather than edited, since
  deleting it is not needed for any vector's correctness and the list is
  shared external state Habiru's team already loaded for the 8 December
  run.
- Same issuer: same kernel seed, same `vaid.example` trust domain and
  pinned thumbprint, same `solara-associates/vaid` commit `abafcd9`,
  `sig_version` 4, `docs/spec/encoding.md` revision 3.
- Same validity window: `2026-12-07T00:00:00Z`–`2026-12-19T00:00:00Z`.

## Verification run (v4)

`verify_fixtures.py .`: 15 independent checks, all OK, 0 failures (one
more than v3's 14; the new child-signed request on
`valid_one_hop_delegation`). The revocation/lineage demo now reports:

```
REVOCATION  valid_single_hop.json:vaid_document  status=NotRevoked
REVOCATION  valid_one_hop_delegation.json:child_vaid_document  status=NotRevoked
REVOCATION  revoked_before_action.json:vaid_document  status=Revoked
REVOCATION  incomplete_chain.json:child_vaid_document  status=Unavailable
```

`verify_standing.py fixed .` and `verify_standing.py live . <instant>` at
the three window checkpoints (`2026-12-07T00:00:00Z`,
`2026-12-13T12:00:00Z`, `2026-12-19T00:00:00Z`): all OK, matching the
table below at every checkpoint. See `REPORT-s983.md` for the full pasted
output.

Reproduced twice from a clean clone of `solara-associates/vaid` at
`abafcd9`; the two `fixtures-out/` directories were byte-identical
(`diff -rq` reports no differences).
