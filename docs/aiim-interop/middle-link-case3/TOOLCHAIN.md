# Toolchain and reproducibility record

These packets extend OpenID AIIM `agentic-commerce.md` acceptance case 3 with
a four-hop VAID delegation chain and a middle-link (hop 2) revocation. This
file is what a second reader needs to reproduce the verdicts offline.

## Toolchain

| Component | Version | Source |
|---|---|---|
| `vaid-mint` (Python) | 0.12.0 | `vaid` repo, `python/vaid-mint`, commit `60a290429dbda0fdae4a45bf092e28d5d85e8f35` |
| `vaid-mint` (Rust crate) | 0.12.0 | `vaid` repo, `crates/vaid-mint`, same commit |
| `vaid-pop` (Python) | 0.3.0 | `vaid` repo, `python/vaid-pop`, same commit |
| `vaid-pop` (Rust crate) | 0.3.0 | `vaid` repo, `crates/vaid-pop`, same commit |

Both the mint-side packet builder (`build_scenarios.py`) and the independent
verifier (`independent-verifier-rs/`) are built against this exact commit of
the `vaid` repo, via a local path, not a published release. Two **separately
written** implementations (Python and Rust) are used deliberately so that
"an independent verifier reaches the same verdict offline" is not
Rust-calling-Python or a single code path checked twice.

## sig_version minted

**`sig_version: 4`** (`VAID_SIG_VERSION_V4`), for every VAID document in every
packet. This is the only `sig_version` either implementation's `verify_vaid` /
`verify_vaid_standing` will accept at 0.12.0 — v3 is refused outright because
the v3 and v4 canonical signing bytes differ (recomputing v4 bytes over a v3
document does not verify its v3 signature).

## Issuer / trust anchor

One issuer (`ReferenceIssuer`) mints the whole chain, from a fixed Ed25519
seed so every run reproduces the same kernel key:

- `trust_domain`: `vaid.example` (RFC 2606 reserved, same convention the
  repo's own frozen vectors use)
- kernel public key (base64, raw 32 bytes): `Xln1D+jQFWleqN3SX8FyavNZW88854eIZY2ajn+3FSo=`
- kernel key thumbprint: `urn:ietf:params:oauth:jwk-thumbprint:sha-256:awBUXrlFgXBVXCIPgEeXuwQuzdx-Z9c0KW7yeAqpFek`

A verifier needs only this public key (never the seed, which this file does
not disclose the derivation path for beyond "fixed, in `lib/common.py`,
reproducible by re-running the builder against the same commit") plus the
packet contents to reach the same verdicts.

## #138 interaction — FLAGGED, not resolved here

A separate, ongoing investigation (tracked as `vaid#138`) found that
**production currently mints `sig_version` 3**, and the `vaid-skill`
0.2.0/0.3.0 line (which depends on `vaid-mint ^0.12.0`) refuses it, because
0.12.0's verifier only accepts v4.

These packets are minted at **v4** — the version this local 0.12.0 toolchain
(and any verifier built against it, including the one here) actually accepts.
This is deliberate: a packet minted at v3 would be refused by this same
toolchain for a reason that has nothing to do with revocation, and handing
out a "revocation" packet that a verifier rejects for an unrelated version
reason would misrepresent what was tested.

**The interaction to flag:** if production is still minting v3 when this case
is reviewed, a VAID chain captured from a real production agent would NOT
verify under this toolchain at all (`UnsupportedSigVersion`/`Unparseable`
style rejection), independent of any revocation question. That is `vaid#138`,
not a defect in this acceptance case, and this case does **not** attempt to
resolve it. A reader reproducing these packets should not substitute a
production-captured chain and interpret a version rejection as a revocation
finding.

## What is normative vs. this case's own choice

Per `docs/spec/revocation.md` R.1, revocation list format, distribution and
check semantics are explicitly **outside** VAID's conformance surface — no
frozen vector governs them. Two things in these packets are therefore this
case's own, non-normative construction, documented so a second implementer
does not mistake them for part of the VAID standard:

1. **The revocation-evidence envelope** (`revocation_evidence` in each
   packet): `{revoked_vaid_id, revoked_link: {from, to}, revoked_at, reason,
   trust_domain, kernel_key_thumbprint, signature}`, JCS-canonicalized and
   signed with the issuer's kernel key. Built and verified independently in
   Python (`lib/common.py`) and Rust (`independent-verifier-rs/src/main.rs`).
2. **The external anchor** (scenario B, sub-case i only): a receipt signed by
   a party outside the VAID trust domain entirely (its own throwaway Ed25519
   key, not the issuer's), modelling a merchant/PSP receipt or
   transparency-log entry.

What IS normative and conformance-checked by both implementations: VAID
document authenticity, expiry, scope-boundary well-formedness
(`verify_vaid_standing` / `verify_vaid`), and the R.4 lineage-revocation rule
(any ancestor revoked ⇒ descendant revoked) once a revocation status is
supplied.

## Reproducing

These packets were produced by a Python builder (real `vaid-mint`/`vaid-pop`
0.12.0/0.3.0) and independently re-verified by a second, separately written
Rust verifier that reads only a packet, its revocation evidence, and the
issuer public key above — no shared process state with the builder, no
access to the minting side. Re-running both against the ten packets in this
pack gives the same result recorded in `expected-verdicts.md`: 10/10
agreement between the two implementations, with no mismatches.
