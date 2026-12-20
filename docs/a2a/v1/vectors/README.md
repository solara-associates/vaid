# A2A extension test vectors

Deterministic test vectors for `docs/a2a/v1/extension.md`, used by the
reference verifier (`python/vaid-a2a/`). Each `NN-name.json` file has:

- `description` — what the vector exercises, in plain language.
- `trust_config` — the `trustedIssuers` list a verifier under test should be
  configured with before running this vector (mirrors the extension's
  `AgentCard` `params.trustedIssuers`, §2 of the spec), carrying the raw
  `kernelPublicKey` for each accepted issuer, not a bare thumbprint.
- `requested_action` — the action the incoming A2A message is asking to
  perform, for the "action within leaf scope" check (spec §5 step 5).
- `verification_time` — the RFC 3339 UTC instant (`Z` suffix) a verifier MUST
  evaluate this vector at. A verifier must never substitute its own wall
  clock: these vectors are pinned by distance from fixed `issued_at` /
  `expires_at` values (see `generate_vectors.py`), and evaluating at a
  different instant than the one recorded here is not running the vector as
  published.
- `inputs.leaf` — the VAID document that would travel under the extension's
  `/vaid` metadata key.
- `inputs.chain` — the ancestor VAID documents that would travel under
  `/vaidChain`, in no particular order.
- `revoked_vaid_ids` — the `vaid_id`s a test harness should mark revoked in
  its `RevocationCheck` before running this vector. Empty means nothing is
  revoked.
- `expected_result` — `"pass"` or `"fail"`.
- `expected_error_code` — one of the codes below, or `null` on a pass.

## Error codes used here

These are the reference verifier's internal reason codes (see
`a2a/python/vaid_a2a/verifier.py`), chosen to match the vocabulary
`vaid_mint.verify.VaidVerdict` and `vaid_mint.chain.ChainVerification` already
use, not a new taxonomy:

| code | meaning |
|---|---|
| `not_attenuated` | a hop's scope, capabilities, tenant or expiry is not contained by its parent's |
| `expired` | the leaf (or an ancestor) has passed its own `expires_at` |
| `revoked` | some VAID in the lineage is revoked (R.4.4) |
| `out_of_scope` | the chain attenuates correctly, but the requested action is outside the leaf's own `scope_boundary` |
| `unknown_scope_kind` | some presented document carries a `scope_boundary` entry of a `kind` this verifier does not recognise, so the boundary is refused rather than evaluated from the entries it could read (ADR-0009 S.10) |
| `issuer_mismatch` | the document's issuer is not trusted **for the trust domain it claims**: either the signing kernel key is not in the verifier's `trust_config` at all (vector `06`), or it is in it but bound to a different `trustDomain` than the document claims (vector `12`) |
| `inauthentic` | the leaf's own kernel signature does not verify over its own bytes (vectors `15`, `18`) |
| `unverifiable` | an ancestor named by a signed `parent_vaid` is not present in the presented chain — fails closed, never falls back to checking the leaf alone (vector `16`) |
| `no_vaid` | no VAID is present under the extension's metadata key at all; with `requireVaid` false this is a **pass**, not a denial (vector `17`) |
| `unparseable` | the input's SHAPE is wrong, independent of any document's authenticity: `/vaid` present but not a document object, `/vaidChain` present but not a list of document objects, or `/vaidChain` present and non-empty with `/vaid` absent (spec §4; vector `19`) |

## The test key

Vectors `01` through `05` and `07` through `11` are signed by a single fixed,
**test-only** Ed25519 kernel key, generated from the 32-byte seed `bytes([0x42]) * 32` — see
`generate_vectors.py`. Its raw public key, base64url-encoded (the value each
vector's own `trust_config.trustedIssuers[0].kernelPublicKey` already
carries, per spec §2 — a verifier derives the thumbprint from this, never
from a bare thumbprint supplied separately) is:

```
IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI
```

which derives to thumbprint
`urn:ietf:params:oauth:jwk-thumbprint:sha-256:nEArpjG3kYMcxbdzInyGlBEYQUw7RfAfe3Tw1fZvAA0`.

Vectors `06` and `12` are both signed by a **second**, different test-only key
(seed `bytes([0x99]) * 32`, public key `My6-jSfLcyOzpAHBwTtd1kvMwOEOzaHCtdEaA3eaheU`,
thumbprint
`urn:ietf:params:oauth:jwk-thumbprint:sha-256:wEnpSYrYOONNWTAK44zUMPY0sU44L_FJ_pXbXdkxFZs`).
They use it for opposite purposes, and must not be collapsed into one another:

- In `06` that key is **not in the trust config at all**, so a verifier has
  never been told to trust it. That is the point of the vector.
- In `12` it **is** in the trust config, bound to a second trust domain
  (`other.example`), and the document it signs claims `vaid.example` instead.
  `12` is therefore the only vector whose `trust_config` lists **two**
  issuers, and it has to be: with a single trusted issuer there is no other
  domain for a key to be misbound against, so the defect it covers
  (GHSA-hfjh-v2x2-r58v) is invisible. Both keys are legitimately trusted and
  neither is compromised; a verifier that resolves a kernel key by
  `kernel_key_thumbprint` alone finds a trusted key, verifies the signature
  against it, and **passes** — one issuer's key vouching for another
  issuer's identity. Refusing it requires carrying the pairing
  `trustedIssuers` declares (spec §2.1) and comparing a document's claimed
  `trust_domain` against the domain bound to the key that signed it, never
  the other way round (spec §5 step 1).

  Which key signs `12` and which domain it claims are both load-bearing:
  swapping either makes the vector pass, so a verifier cannot satisfy it by
  refusing everything. Vector `01` is the standing positive control for that.

**This key is test-only.** Its private material is a fixed, published byte
pattern (`0x42` repeated 32 times); it exists so these vectors are
byte-reproducible, never for any purpose requiring secrecy.

## Vectors 13 and 14: forward compatibility and no privilege via an unused field

Requested by an outside implementer who ran the published 0.1.1 conformance
set 12/12 clean (a2aproject/A2A#2028), as the two fixture kinds that set left
untested. Both are signed by the same fixed `0x42` test kernel key as 01-05
and 07-11; neither introduces a new error code.

- **`13-unknown-scope-kind-future-compat.json`** — a ROOT leaf (no parent, no
  presented chain) whose `scope_boundary` carries a `prefix` entry that
  matches `requested_action`, plus an `amount_limit` entry of a kind this
  verifier does not recognise. Spec §5 step 2a / ADR-0009 S.10 require the
  WHOLE boundary refused, `unknown_scope_kind`, even though the other entry
  would have matched on its own. It is a root deliberately: per-hop
  attenuation (step 4) only runs where there is a parent, so a root is the
  one shape where step 2a is the only thing standing between this boundary
  and an ALLOW.
- **`14-no-privilege-via-unused-field.json`** — a correctly signed, properly
  attenuated two-hop chain carrying an extra top-level field,
  `x_elevated_scope_boundary`, shaped like a WIDER `scope_boundary`
  (`data.acme`) than the real one (`data.acme.orders`). The signature covers
  the extra field (ADR-0006: an unrecognised document member is preserved,
  not dropped, before canonicalizing), so the document is authentic, not
  inauthentic. `requested_action` (`data.acme.customers`) is outside the
  REAL `scope_boundary` but inside the fabricated one. The expected verdict
  — `out_of_scope` — is exactly what this chain gets with the extra field
  absent: nothing in spec §5's verification order ever reads a field named
  anything but `scope_boundary` for this check, so the extra field buys the
  holder nothing.

Both are exercised against deliberately careless verifiers in
`python/vaid-a2a/tests/test_vector_positive_controls.py` — one that ignores
unknown scope kinds, one that unions the extra field into the scope check —
and both careless verifiers wrongly ALLOW; only the real verifier reaches the
vector's recorded verdict. Without that, "the vector passes the reference
verifier" would be the only evidence either vector is discriminating at all.

## Vectors 15 to 18: the verification-order triad, and the case that catches the wrong order

Requested in [a2aproject/A2A#2028](https://github.com/a2aproject/A2A/issues/2028)
after @aeoess asked how VAID's extension orders a missing, unverifiable, or
invalid credential. Allan's reply
([issuecomment-6875045085](https://github.com/a2aproject/A2A/issues/2028#issuecomment-6875045085))
proposed the first three side by side; @aeoess
([issuecomment-6881408913](https://github.com/a2aproject/A2A/issues/2028#issuecomment-6881408913))
asked for the fourth, the one that actually catches a verifier that gets the
order wrong. All four are signed by the same fixed `0x42` test kernel key as
01-05 and 07-11; none introduces a new scope or capability shape — each
isolates one or two of extension.md §5's existing steps.

- **`15-invalid-leaf-signature-complete-chain.json`** — the leaf's own
  `kernel_signature` does not verify (its `scope_boundary` was rewritten
  after signing), presented with a chain that is otherwise complete and
  would attenuate cleanly on its own. Expected: `INAUTHENTIC`. Per §5 step 1,
  the leaf's own signature reaches a final verdict before any chain document
  is examined, regardless of the chain's standing.
- **`16-incomplete-chain-valid-signature.json`** — the leaf's signature is
  genuinely valid, but the chain presented is missing its middle ancestor (a
  real three-hop lineage with the middle hop withheld, the same shape
  `test_missing_ancestor_is_unverifiable` uses in
  `python/vaid-mint/tests/test_chain_verification.py`). Expected:
  `UNVERIFIABLE`. Per §5 step 3, an ancestor named by a signed `parent_vaid`
  that is absent from `/vaidChain` is unverifiable, never a reason to fall
  back to checking the leaf alone.
- **`17-missing-vaid-not-a-denial.json`** — no `/vaid` metadata key at all,
  `requireVaid` false (the default). Expected: a **pass**, with
  `expected_error_code` `no_vaid` naming the reason it passed. Per §2's
  `requireVaid` row, the extension degrades to absent rather than to a
  weaker check: a missing credential must never be treated as a chain or
  signature failure.
- **`18-invalid-signature-and-incomplete-chain-ordering-trap.json`** — both
  defects from `15` and `16` in the SAME input: a structurally valid leaf
  (correct shape, a real `parent_vaid`, a real `scope_boundary`) whose
  signature does not verify, presented with the same incomplete chain shape
  as `16`. Expected: `INAUTHENTIC`. This is the case that actually
  distinguishes the two possible orders: `15` and `16` each isolate one
  defect, so a verifier that checked chain completeness BEFORE the leaf's
  own signature would still happen to agree with the spec-required order on
  both of them. Only `18`, where both defects are present at once, makes the
  two orders disagree — chain-first reaches `UNVERIFIABLE` and stops before
  ever looking at the leaf's own signature; signature-first (§5's required
  order) reaches `INAUTHENTIC`.

`python/vaid-a2a/tests/test_vector_ordering_positive_controls.py` proves this
is not a vacuous claim: it derives a verdict for vector `18` using a
chain-completeness-first check built from the same `assemble_lineage`
primitive the reference verifier itself uses for its revocation step, and
confirms that check alone would wrongly say `UNVERIFIABLE`, while the real,
correctly-ordered reference verifier reaches `INAUTHENTIC`.

## Vector 19: a non-empty chain with no leaf is malformed, not "no VAID"

Raised by @aeoess, [solara-associates/vaid#177](https://github.com/solara-associates/vaid/issues/177)
(Q3). Distinct from vector `17`: there, BOTH `/vaid` and `/vaidChain` are
absent (or empty), and the result is a **pass** (`no_vaid`) — the extension
simply has nothing to say about a hop carrying no VAID at all. Vector `19`
presents a real, authentically signed VAID document under `/vaidChain` while
`/vaid` is absent: a document cannot be an ancestor of a leaf that was never
presented, so this is a defect in the shape of the INPUT, never a verdict
about the presented ancestor's own authenticity (which this vector
deliberately leaves genuine, to isolate the shape defect from any other).
Expected: `UNPARSEABLE`, checked before `requireVaid` is ever consulted —
this is malformed input, not "no VAID", so it refuses the request regardless
of whether `requireVaid` is set.

Before this vector existed, the reference verifier returned `NO_VAID` the
instant it saw an absent leaf, without ever inspecting what `/vaidChain`
carried — silently treating this shape as "no VAID" rather than refusing it.
`test_vectors.py::test_vector[19-nonempty-chain-no-leaf-malformed]` fails
against that prior behaviour (`allowed=True, no_vaid`) and passes against the
fix in `vaid_a2a/verifier.py`.

This is an A2A-extension-level concern, not a `vaid_mint` document shape: the
reference verifier is Python-only today (no Rust or TypeScript `vaid-a2a`
exists), so there is no second language implementation to check this vector
against yet. A future port in either language is conforming only if it passes
this vector too.

## Implementations, and reproductions, that agree

Outside parties who have run this vector set and agreed to be listed. Only a
row backed by a **separate verifier that does not import or call vaid-a2a's
reference verifier** is an independent implementation; a row that runs the
reference verifier itself is a reproduction of the reference run, and is
labelled as such below.

| implementation | vector set / version | result | report |
|---|---|---|---|
| [giskard09/argentum-core](https://github.com/giskard09/argentum-core) | 0.1.1, then main / 0.2.0 | 12/12, then 14/14 (all verdicts and error codes matching) — **reproduction of the reference verifier**, not an independent implementation (see note below) | [a2aproject/A2A#2028](https://github.com/a2aproject/A2A/issues/2028#issuecomment-6125938510) |
| [aeoess/Agent Passport System](https://github.com/solara-associates/vaid/issues/177#issuecomment-7891433636) | sig_version 4, `main` @ `e79dee2`, all 20 vectors (01-20) | 20/20 | [aps-conformance-suite @ e79dee2](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/tree/main/interop/vaid-a2a-main-e79dee2-cleanroom-14ec8164) |
| [aeoess/Agent Passport System](https://github.com/solara-associates/vaid/issues/177#issuecomment-7891433636) | sig_version 4, `main` @ `abe1448`, 18 vectors (01-18) | 18/18 | [aps-conformance-suite @ abe1448](https://github.com/Agent-Authority-Conformance/aps-conformance-suite/tree/main/interop/vaid-a2a-main-abe1448-cleanroom-fa652557) |

**Reproduction, not independence (giskard09/argentum-core).** Corrected per
giskard09's own clarification
([a2aproject/A2A#2028, issuecomment-6896207423](https://github.com/a2aproject/A2A/issues/2028#issuecomment-6896207423)):
both runs in the row above (`pip install vaid-a2a` then `main`; reported in
[issuecomment-6123679775](https://github.com/a2aproject/A2A/issues/2028#issuecomment-6123679775)
and
[issuecomment-6125938510](https://github.com/a2aproject/A2A/issues/2028#issuecomment-6125938510))
ran the vaid-a2a **reference verifier itself**, not a separate
implementation — argentum-core has no VAID verifier of its own. The row
correctly reproduces the reference verifier's own verdicts; it is not a
second check of them, and "against their own verifier" in this file never
described this row. It is tracked as a reproduction for the same reason the
APS row below is, next.

Two conditions apply to the Agent Passport System rows above, as agreed in
[solara-associates/vaid#177](https://github.com/solara-associates/vaid/issues/177#issuecomment-7891433636):

- **Scope.** The `e79dee2` row covers all 20 `sig_version` 4 vectors
  (01-20), including vector 20, the per-ancestor `unknown_scope_kind`
  ordering trap added to settle this same issue's Q2. The `abe1448` row is
  the earlier, 18-vector record from before vector 20 existed, kept on file
  rather than overwritten. Both supersede the original 0.1.1, `sig_version`
  3-only record (12/12, vectors 01-12) this table used to carry; that record
  is retired, not reproduced, since there is no `sig_version` 3 left in the
  reference verifier to check it against.
- **The `e79dee2` run is not a first-pass agreement.** Agent Passport
  System's clean-room verifier did not produce the expected result on vector
  20 on its first run; the author corrected their verifier against it, then
  all 20 matched. That correction is why vector 20 earns its keep: it
  surfaced an ordering gap on both sides, including one in this repo's own
  reference verifier (fixed in the same change that added the vector).
- **Independence.** Vectors 01 to 06 and 13 to 20 were checked by a
  clean-room verifier written from the spec, importing nothing from VAID,
  so those results are independent. Vectors 07 to 12 came from Agent
  Passport System's own proposals and report, so the results on those
  vectors are the author's own runs, not independent checks.

**The independent evidence for the verdicts in this vector set, as it
stands, is the Agent Passport System clean-room run on vectors 01 to 06 and
13 to 20**, a verifier written from the spec text, importing nothing from
this repo. Nothing else listed above is independent of the reference
verifier.

If you run these vectors against your own implementation — one that does
not call vaid-a2a's reference verifier — open a PR or issue with your
results and we will add you here.

## Reproducing

```sh
cd vaid   # repo root
PYTHONPATH=python/vaid-mint python3 docs/a2a/v1/vectors/generate_vectors.py
```

Regenerating is deterministic: the script fixes the kernel key, every
`vaid_id` (via a small-integer-to-UUID helper), and every timestamp, so a
fresh run reproduces the existing `*.json` files byte for byte. There is
nothing to "update" here short of deliberately changing a vector's shape.

Requires `vaid-mint`'s runtime dependencies (`cryptography`, `rfc8785`,
`vaid-pop`) importable — e.g. from an editable install:
`pip install -e python/vaid-pop -e python/vaid-mint`.
