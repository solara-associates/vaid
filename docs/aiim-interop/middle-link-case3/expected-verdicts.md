# Expected verdicts — AIIM acceptance case 3 extension, middle-link revocation

Ten packets: five scenarios, each presented at two evaluation points
(`before-revocation` / `after-revocation`). The revoked link is
`orchestrator -> payment-agent` (hop 2 of 3) in every scenario; the signed
action under test is always from `sub-agent`, the holder at the end of the
chain.

| Scenario | Evaluation point | Expected verdict | Reason |
|---|---|---|---|
| A-base | before-revocation | `valid` | PoP verifies, VAID authentic/unexpired, lineage not revoked |
| A-base | after-revocation | `invalid` | descends from a revoked link in its lineage (R.4.4) |
| B-ordering-i-external-anchor | before-revocation | `valid` | PoP verifies, VAID authentic/unexpired, lineage not revoked |
| B-ordering-i-external-anchor | after-revocation | `valid` | independent anchor (PSP receipt) places the action before the revocation; the self-asserted hop-3 timestamp is corroborated by a party outside the VAID trust domain |
| B-ordering-ii-no-anchor | before-revocation | `valid` | PoP verifies, VAID authentic/unexpired, lineage not revoked |
| **B-ordering-ii-no-anchor** | **after-revocation** | **`unresolved` (insufficient evidence — ordering unknown)** | no record independent of hop 3 places the action before the revocation; the self-asserted signing timestamp cannot alone prove ordering because hop 3's authority is the very thing in question. Missing record that would settle it: an external anchor (e.g. a merchant/PSP receipt timestamp, or a transparency-log receipt) placing the action before `revoked_at` |
| C-dispatch | before-revocation | `valid` | PoP verifies, VAID authentic/unexpired, lineage not revoked |
| C-dispatch | after-revocation | `invalid` | invalid at dispatch: signed before the revocation but dispatched after it; the dispatch-time check is authoritative, not the self-asserted signing time |
| D-unknown-outcome | before-revocation | `valid` | PoP verifies, VAID authentic/unexpired, lineage not revoked |
| **D-unknown-outcome** | **after-revocation** | **`unresolved` (insufficient evidence — outcome unknown)** | action was dispatched and admitted *before* the revocation (standing was valid at dispatch); its outcome (did the payment settle?) is unknown because no completion/settlement receipt was captured. The later revocation of hop 2 does not retroactively settle this — it governs future authority, not the unknown past outcome. Missing record: a settlement/completion receipt from the downstream payment system for this action |

## Ordering and insufficient-evidence cases, stated explicitly

- **B-ordering-ii-no-anchor / after-revocation** is the case where timing
  information comes only from the hop whose own authority is in question
  (hop 3, the link downstream of the revoked hop 2). A verifier holding
  only the presented chain and the revocation evidence cannot establish
  order from that self-asserted timestamp alone, so the correct answer is
  **not** `valid` or `invalid` but `unresolved`, naming the specific
  external record that would resolve it. B-ordering-i is the same scenario
  with that external record supplied, which is why it resolves to `valid`.
- **D-unknown-outcome / after-revocation** is a different kind of
  insufficient evidence: standing *was* valid at dispatch (not in question),
  but completion is unknown. A later revocation must not be read backwards
  into "the payment must have failed" — the honest verdict is `unresolved`,
  naming the missing settlement receipt.

## What each verdict value means

- `valid` — PoP signature verifies, VAID chain is authentic and unexpired,
  and lineage revocation status (per R.4.4: any ancestor revoked implies the
  descendant is revoked) is `NotRevoked` at the evaluation point presented.
- `invalid` — the presented evidence affirmatively shows the action is not
  authorized: either a revoked lineage covers it, or (C-dispatch) the
  dispatch-time check is itself the authoritative check and it fails.
- `unresolved` — the evidence on hand does not support either `valid` or
  `invalid`; the specific missing record is always named rather than
  defaulting to either verdict.

## Independent verification, confirmed by an actual run today

Two separately-written reference implementations check every packet:
VAID's own Python `verify_vaid_standing`, and a second, independently
written Rust verifier (`independent-verifier-rs/`) that reads only the
presented chain, the revocation evidence, and the issuer's public key — no
access to the minting side, no shared process state with the Python
builder.

Rebuilt and re-run live for this pack: the Rust verifier was recompiled
and executed fresh against all ten packets, and `cross_check.py` was
re-run comparing the Python and Rust standing verdicts. Result:
**10/10 agree, 0 mismatches**, matching the `before_revocation: valid` /
`after_revocation: invalid-or-revoked-standing` answer the standing check
itself gives for every scenario (the `unresolved` / ordering judgement in
B-ii and D above is a layer on top of that standing check, documented in
each scenario's `expected-results.json`, and matched exactly by
`actual-results.json` for all five scenarios in the same fresh check).
