# AIIM acceptance case 3 extension — middle-link revocation

Ten conformance packets and expected verdicts for a middle-link revocation
scenario, built against a real VAID delegation chain and independently
re-verified offline.

## The case

Extends OpenID AIIM `agentic-commerce.md` acceptance case 3 with a four-hop
VAID delegation chain and a revocation of the middle link.

```
user ──hop1──> orchestrator ──hop2──> payment-agent ──hop3──> sub-agent
                              ^^^^^^
                         REVOKED LINK
                    (named as "orchestrator→payment-agent"
                     in every packet and in the evidence record)
```

A signed action from **sub-agent** (the holder at the end of hop 3) is
checked before and after hop 2's revocation. Per VAID's R.4.4 lineage rule,
revoking hop 2 revokes every descendant, including sub-agent's leaf VAID,
even though sub-agent's own credential was never directly revoked.

## Scenarios (`packets/<name>/`)

| Scenario | Mirrors | Expected == actual? |
|---|---|---|
| `A-base` | — | yes |
| `B-ordering-i-external-anchor` | AMEP case 7 | yes |
| `B-ordering-ii-no-anchor` | AMEP case 7 | yes |
| `C-dispatch` | AMEP case 3 | yes |
| `D-unknown-outcome` | AMEP case 4 | yes |

Each directory holds a `packet-before-revocation.json` / `packet-after-
revocation.json` pair: the same chain (4 VAID docs, root→leaf), revocation
evidence, signed action, (B only) external anchor, and issuer public record,
with the revocation evidence present or absent so an independent offline
verifier can check both standing states without any live issuer object.

See `TOOLCHAIN.md` for exact versions, `sig_version`, issuer public key, and
the `vaid#138` flag. See `expected-verdicts.md` / `.csv` for the full
expected-verdict table, one row per packet.

## What VAID's own verifier answers vs. what each scenario's verdict needs

VAID's standing check (`verify_vaid` / `verify_vaid_standing`) answers one
question: **is this lineage currently authentic, unexpired and unrevoked?**
It has no timestamp of its own and no history — revocation is a live boolean
store, not a ledger of "revoked as of when." Both reference implementations
(Python and the independent Rust verifier here) agree exactly on that
question for every scenario: **valid before hop 2 is revoked, invalid after**
— confirmed by an independent cross-check across all ten packets, 10/10
agreement, no mismatches.

Scenarios B and D ask a question VAID's verifier does not and cannot answer
by itself:

- **B (ordering)** — did the action precede the revocation? The action's own
  `x-synthera-timestamp` is self-asserted by hop 3, the very link whose
  authority the hop-2 revocation puts in question, so it cannot alone prove
  anything. Sub-case (i) adds an external anchor (a receipt signed by a party
  outside the VAID trust domain) that resolves it; sub-case (ii) has none, and
  the record names what would settle it rather than guessing.
- **D (unknown outcome)** — the action was dispatched and admitted *before*
  the revocation (so standing-at-dispatch was genuinely `valid`), but no
  completion/settlement receipt exists. The later revocation does not
  retroactively decide whether the payment settled; the record says
  "unresolved" and names the missing receipt, not "invalid because it was
  later revoked."

**C (dispatch)** stays inside what the verifier itself answers: it is checked
at the instant of dispatch, which is after revocation, so it is simply
`invalid` — the verifier gives the right answer by construction, with no
ordering judgement layered on top.

## Contents of this pack

```
README.md                           this file
TOOLCHAIN.md                        exact versions, sig_version, issuer key, vaid#138 flag
issuer-public-key.json              the one issuer public key, shared by every scenario
expected-verdicts.md / .csv         one row per packet, expected verdict + reason
packets/<scenario>/
    packet-before-revocation.json   chain + signed action, revocation evidence absent
    packet-after-revocation.json    chain + signed action, revocation evidence present
revocation-evidence/<scenario>.json revocation evidence (and, for B-i, the external anchor)
                                     extracted standalone for each scenario
```

A verifier needs only the issuer public key, a packet, and (for the
`after-revocation` point) its revocation evidence to reach a verdict — no
access to how the chain was minted.
