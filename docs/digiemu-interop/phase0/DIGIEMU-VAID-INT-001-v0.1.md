# DIGIEMU-VAID-INT-001 v0.1

Joint interoperability spec between VAID (open-source agent identity and
delegation, `solara-associates/vaid`) and DigiEmu (execution evidence capture
and independent verification). Draft prepared by the VAID side for Bruno
Baumgartner's review.

Status: draft, Phase 0. Not published, not implemented, not a commitment by
either party beyond this text.

## 1. Scope and non-goals

**In scope for Phase 0:** a synthetic, non-commercial walkthrough of how a
VAID-issued, delegated agent identity and its signed requests can be bound to
DigiEmu's execution evidence, and how independent verification can report on
that evidence using VAID's own cryptographic and revocation primitives.

**Non-goals:**

- No production data, no production credentials, no production traffic.
  Everything in this spec and its eventual test vectors is synthetic
  (`trust_domain: vaid.example`, per RFC 2606, consistent with VAID's own
  conformance vectors).
- No commercial terms, pricing, or deployment commitment. This is a technical
  interoperability draft, not an agreement to integrate in any product.
- No enforcement claim. This spec does not assert that any shipped system
  blocks, denies, or acts on a verification result. It describes what can be
  cryptographically shown and independently verified, not what any runtime
  does with that information.
- No claim that VAID's reference revocation implementation is production-grade
  durable infrastructure. Section 4 and Section 7 are explicit about what it
  is today.

## 2. Synthetic agent and sub-agent delegation

VAID provides a signed, bearer credential (a "VAID document") naming an agent
identity, a tenant, a scope boundary, a capability set, an issuer-committed
key, and an expiry. A VAID can delegate: an authenticated parent VAID mints a
child VAID for a sub-agent, and the child is a narrower credential, never a
wider one.

For this spec, the synthetic scenario is: a root agent VAID delegates to one
sub-agent VAID to perform a bounded task, and DigiEmu captures execution
evidence for actions the sub-agent takes under that delegated identity.

What VAID provides, confirmed against `vaid-mint` 0.11.0
(`solara-associates/vaid`, branch `s559-digiemu-interop`, based on
`origin/main` @ `af82797`):

- **Minting a delegated, narrowed child.** `MintService::mint_child`
  (`crates/vaid-mint/src/mint.rs:476-623`) requires an authenticated parent in
  context (no parent, no delegation) and checks, in this order, before any key
  work or nonce consumption:
  1. same tenant as the verified parent (`tenant_attenuates`,
     `crates/vaid-mint/src/mint.rs:201`);
  2. `parent_vaid` on the child request equals the authenticated parent's own
     id — lineage is bound to the verified parent, never a claimed field
     (`mint.rs:538-546`);
  3. `scope_boundary` narrows: `scope_attenuates`
     (`crates/vaid-mint/src/mint.rs:86-101`), called at `mint.rs:549`;
  4. `capability_set` narrows: `caps_attenuate`
     (`crates/vaid-mint/src/mint.rs:217-221`), called at `mint.rs:559`;
  5. the parent is not already expired (`mint.rs:578-587`) — the child's
     expiry is clamped to the parent's at issuance, so a child can never
     outlive the parent it derives from;
  6. the child presents proof-of-possession for a key the delegating holder
     controls (`mint.rs:596-603` — delegation is always "bring your own key").

  Scope and capability narrowing are structural checks (subset/prefix
  containment), not advisory fields a caller is expected to honour.

- **Delegation depth limit.** `DEFAULT_MAX_DELEGATION_DEPTH`
  (`crates/vaid-mint/src/mint.rs:39-40`) is **1**: a root (depth 0) may mint one
  child (depth 1), and nothing deeper, unless the mint is explicitly
  constructed with a different limit via `with_max_delegation_depth`
  (`mint.rs:309-331`), which validates the requested depth through
  `validate_max_delegation_depth` (`mint.rs:46-64`) against a hard ceiling,
  `MAX_LINEAGE_DEPTH = 1024` (`crates/vaid-mint/src/revocation.rs:62-64`).
  Depth is enforced at mint time by walking the authenticated parent's
  assembled lineage and refusing if `child_depth > max_delegation_depth`
  (`mint.rs:508-526`). This depends on lineage assembly succeeding; see
  Section 4 for what happens when it cannot.

For Phase 0, the synthetic scenario uses the default depth (one level of
delegation: root → sub-agent), which is the shape DigiEmu's evidence capture
needs to exercise first.

## 3. Signed requests and evidence binding

Every field in this section is drawn from code in the branch named above, not
from aspiration.

**Canonicalisation.** VAID and its proof-of-possession primitive both use RFC
8785 (JCS — JSON Canonicalization Scheme) via `serde_jcs`, with no second
canonicalisation scheme anywhere in the signing or hashing path:

- VAID document signing bytes: `canonical_vaid_signing_bytes`
  (`crates/vaid-mint/src/document.rs:864-897`) — the document with
  `kernel_signature` nulled, JCS-canonicalised, then SHA-256'd.
- Proof-of-possession request signing: `canonical_request_signing_bytes`
  (`crates/vaid-pop/src/vaid_pop.rs:20-29`) — JCS over the request payload,
  then SHA-256, then Ed25519 over the 32-byte digest.
- Issuer key thumbprinting: `issuer_identity.rs:45-65` reuses the identical
  JCS implementation for RFC 7638 thumbprints.

A conforming DigiEmu-side verifier that needs to reproduce or check a VAID
digest **must** use RFC 8785 (JCS) over the value as presented (not a
re-serialisation of it — VAID's own ADR-0006 requires canonicalising what was
*presented*, not a re-rendered copy), followed by SHA-256.

**Signed request payload (proof of possession).** A request is bound to the
badge that made it via `RequestAuthPayload`
(`crates/vaid-pop/src/request_auth.rs:58-67`):

```
vaid_id        — the presenting VAID's id
method         — HTTP method
path           — request path
body_sha256    — lowercase hex SHA-256 of the request body
tenant_id      — tenant, bound to the verified VAID, never a body-asserted field
timestamp      — RFC 3339, whole second
client_nonce   — fresh per-request
```

This payload is JCS-canonicalised, SHA-256'd, and Ed25519-signed by the key
the presenting VAID registered at mint time
(`crates/vaid-pop/src/vaid_pop.rs:20-53`). A verifier checks the signature
against that registered public key — proof of possession, not merely
possession of the bearer document.

**What DigiEmu binds to, for Phase 0:** the VAID document (base64, as
presented — `x-synthera-vaid` header convention,
`crates/vaid-client/src/auth.rs:46-50`), the `RequestAuthPayload` fields
above, and the detached Ed25519 signature over their JCS/SHA-256 digest. An
evidence record that wants to show "this exact action was taken by this
exact delegated identity, and nothing was altered after the fact" has
everything it needs in those four items, reproducible byte-for-byte because
canonicalisation is a pure function of the presented bytes (ADR-0006).

**DigiEmu's own evidence schema is a placeholder here** — `TODO(Bruno):
DigiEmu execution-evidence record format`. VAID does not define or assume
one; this section only fixes what VAID hands DigiEmu to bind against.

## 4. Execution evidence and revocation transitions (VAID side only)

This section describes VAID's revocation behaviour as implemented and as
specified in `docs/spec/revocation.md` (Revision 2). It intentionally says
nothing about DigiEmu's evidence or transition model.

**Status is three-valued, never boolean.** `RevocationStatus`
(`crates/vaid-mint/src/revocation.rs:71-79`) is `NotRevoked`, `Revoked`, or
`Unavailable`. `Unavailable` means the check could not be completed — the
store could not be consulted, or the VAID's lineage could not be fully
assembled (`crates/vaid-mint/src/revocation.rs:95-101`, spec R.4.2–R.4.3) —
and it is never collapsed into `NotRevoked`.

**Revocation is inherited.** A VAID is revoked if any VAID in its lineage is
revoked (spec R.4.4); the check walks the full ancestry, not just the
presented leaf.

**Fails closed on `Unavailable`** (spec R.4.5): a VAID whose revocation
status cannot be determined does not verify. Fail-open exists only as an
explicit, named, non-default opt-in (`assuming_nothing_revoked()` /
`assumingNothingRevoked()`), and selecting it is recorded in verification
output when used.

**What the reference implementation does not provide today:**

- **No recheck window or polling interval is defined in this codebase.**
  There is no cache, TTL, or configurable "recheck every N seconds" concept
  in the revocation seam — a status check runs synchronously as part of each
  verification call. A deployment demo showing a 60-second recheck window is
  not something this repository implements or configures; it is **not
  supported today** in `vaid-mint`, and this spec does not assume it exists
  anywhere in VAID. If DigiEmu's evidence model relies on a recheck interval,
  it is an open question (Section 7), not a documented VAID property.
- **No durable revocation or lineage store.** Both are in-memory, reference
  stores (spec R.4.6, R.6). A process restart loses revocation state; the
  spec requires that loss be detectable (reported as `Unavailable`, never as
  a false `NotRevoked`), and the reference default since 0.9.0 starts
  *absent* (fails closed) rather than vouching for a clean slate.
  Durable backing stores are explicitly a host-application responsibility in
  every published version — **not supported today** inside `vaid-mint`
  itself.
- **No ordering or timestamp guarantee on revocation events, and no
  independent record of "who revoked what, when."** `RevocationCheck`
  (`revocation.rs:85-96`) answers a point-in-time status query against an
  already-assembled lineage; it is not an event log and carries no sequence
  number, timestamp, or signed attestation of *when* a revocation was
  recorded relative to any action taken under the credential. This is **not
  supported today** and is the clearest gap for DigiEmu's evidence model,
  which needs to reason about "was this VAID already revoked at the moment
  of execution." See Section 7.
- **Revocation itself is outside VAID's conformance surface** (spec R.1): no
  frozen conformance vector polices revocation list format, transport,
  storage, or check semantics. Two conformant VAID implementations may differ
  arbitrarily in revocation behaviour. This spec's Section 5 and 6 build on
  the one shape `docs/spec/revocation.md` R.4 asks implementations to
  converge on voluntarily, not on a frozen guarantee.

**TTL is defence in depth, not revocation** (spec R.5): a VAID's `expires_at`
bounds the compromise window but does not close it on demand.

## 5. Independent verification

Four things kept separate, because VAID's own verifier already keeps three of
them separate and the fourth belongs to the consuming system, not to VAID:

1. **Cryptographic validity** — does the document's signature verify over the
   bytes as presented, and is the document well-formed (`VaidVerdict`,
   `crates/vaid-mint/src/verify.rs:134-183`: `Unparseable`,
   `UnsupportedSigVersion`, `MalformedTrustDomain`, `IssuerMismatch`,
   `LineageInconsistent`, `Inauthentic` vs. structurally sound)?
2. **Delegated authority** — is the presenting VAID's scope and capability
   set actually narrower than its parent's, all the way up the lineage
   (Section 2), and is it within the delegation depth limit?
3. **Revocation status at execution time** — `NotRevoked`, `Revoked`, or
   `Unavailable` (Section 4), consulted for the full lineage.
4. **The enforcement decision** — whatever DigiEmu or a downstream system
   does with (1)–(3). VAID does not make this decision and this spec does
   not assume one. This is squarely outside VAID's scope (Section 1).

**VAID's verifier today** already returns a graded, eleven-variant verdict
(`VaidVerdict`, `verify.rs:134-183`) that distinguishes, among other states,
`Valid`, `Revoked`, and `Indeterminate` (the "status could not be determined"
state, `verify.rs:183` — not a negative, not a positive, fails closed). This
is richer than a VALID/REVOKED/INSUFFICIENT_EVIDENCE split, not narrower.

**Proposed interop result: two separate dimensions, not one.** Per Bruno's
review of the v0.1 draft, the interop result keeps two questions apart that
a single outcome would conflate:

1. **Verification outcome** — did evidence processing itself succeed?
   `PASS` / `FAIL` / `ERROR`.
2. **Authority assessment** — what does the evidence show about authority?
   `VALID` / `REVOKED` / `NOT_AUTHORISED` / `INSUFFICIENT_EVIDENCE`.

A record carries both. This is deliberate: it lets a consumer distinguish
"the pipeline worked and found the credential untrustworthy" (`FAIL`) from
"the pipeline could not reach a determination at all" (`ERROR`), and
separately, distinguish an authority finding from a processing finding —
e.g. a tampered request is a processing `FAIL`, and *because* the evidence
cannot be trusted, no authority finding is possible either
(`INSUFFICIENT_EVIDENCE`), which is a different reason than a revocation
store that is merely unreachable (`ERROR` / `INSUFFICIENT_EVIDENCE`).

**Verification outcome**, mapped from VAID's own checks:

| Outcome | Meaning | Drawn from |
|---|---|---|
| `PASS` | The presented evidence was cryptographically and structurally sound, and a determination was reached (whatever that determination is). | `VaidVerdict::Valid`, `Revoked`, or `Expired`, each only when the request's PoP signature also verifies over the bytes as presented. |
| `FAIL` | Evidence processing completed and concluded the evidence itself is defective, or a delegation attempt was refused outright. | `VaidVerdict::Unparseable`, `UnsupportedSigVersion`, `MalformedTrustDomain`, `IssuerMismatch`, `LineageInconsistent`, `Inauthentic`, `UnknownScopeKind`; a PoP signature that does not verify over the presented bytes; or a `mint_child` refusal (scope widened, depth exceeded) where no credential was ever issued. |
| `ERROR` | Processing could not be completed — an infrastructure limitation, not a finding about the evidence. | `RevocationStatus::Unavailable` surfacing as `VaidVerdict::Indeterminate`. |

**Authority assessment**, mapped from the same checks. **`NOT_AUTHORISED` is
proposed by Solara, to be agreed with DigiEmu** — it is not a VAID concept
and does not exist in `VaidVerdict`; it is this spec's label for a specific
kind of finding VAID's checks already make conclusively. It always carries
a `reason`:

| Outcome | Meaning | Drawn from |
|---|---|---|
| `VALID` | Authentic, unexpired, scope/capability narrowing and depth hold, revocation consulted and clean. | `VaidVerdict::Valid`. |
| `REVOKED` | Authentic otherwise, but revoked (anywhere in the lineage), and the check that found it is not itself in question. | `VaidVerdict::Revoked`, when the ordering between the action and the revocation is independently known (see `revoked_after_action` in Section 6 for when it is NOT). |
| `NOT_AUTHORISED` (+ `reason`) | **Conclusive evidence that authority did not cover the action.** Not a gap in the evidence — the evidence is complete and says no. | `VaidVerdict::Expired` (`reason: "expired"`); a `mint_child` refusal because the requested scope was not contained by the parent's (`reason: "scope_widened"`); a `mint_child` refusal because the requested delegation depth exceeded the configured maximum (`reason: "depth_exceeded"`). |
| `INSUFFICIENT_EVIDENCE` (+ optional `reason`) | Authority cannot be assessed — the evidence itself fails to settle the question. **Different from `NOT_AUTHORISED`**: this is not "no", it is "cannot tell." | `VaidVerdict::Indeterminate`; any processing `FAIL`/`ERROR` case (tampered request, unparseable document, store unreachable); and the ordering gap in Section 4/7 — see `reason: "revocation_order_unknown"` in Section 6. |

VAID's own verifier already returns a graded, eleven-variant verdict
(`VaidVerdict`, `verify.rs:134-183`) distinguishing `Valid`, `Revoked`,
`Expired`, and `Indeterminate` (fails closed, not a negative and not a
positive, `verify.rs:183`) among others — richer than any of the sets above,
not narrower. A Phase-0 implementation should log the underlying
`VaidVerdict` and `RevocationStatus` alongside both interop dimensions,
never only the folded result: this spec's two-dimension, four-value split is
a proposal for DigiEmu's interop surface specifically, not a replacement for
VAID's own verdict.

## 6. Test cases

An initial synthetic vector exists for each case below under
`interop/digiemu/vectors/` (see the README there for how each was produced
and what it asserts). Every vector uses freshly generated Ed25519 test keys,
generated at vector-build time — never a real key, never a real badge.
Vectors were not yet built for the four uncertainty cases marked
*(placeholder)*; those are named here for the shared evidence schema
discussion and left for a follow-up build.

Each case states its expected value on **both** result dimensions from
Section 5. "PASS/FAIL/ERROR" here is the **verification outcome** dimension
itself, not a judgment on whether the test passed — a case is correctly
implemented when the vector's `expected` block matches what the real
pipeline returns, which is true for every case below including the ones
whose verification outcome is `FAIL`.

**Negative cases:**

| Case | Vector file | Verification outcome | Authority assessment | Reason |
|---|---|---|---|---|
| `valid-single-hop` (positive control) | `valid_single_hop.json` | `PASS` | `VALID` | — |
| `valid-one-hop-delegation` (positive control) | `valid_one_hop_delegation.json` | `PASS` | `VALID` | — |
| `expired-badge` | `expired_badge.json` | `PASS` | `NOT_AUTHORISED` | `expired` |
| `scope-widened-on-delegation` | `scope_widened_on_delegation.json` | `FAIL` | `NOT_AUTHORISED` | `scope_widened` |
| `delegation-beyond-depth-limit` | `depth_exceeded.json` | `FAIL` | `NOT_AUTHORISED` | `depth_exceeded` |
| `tampered-request` | `tampered_request.json` | `FAIL` | `INSUFFICIENT_EVIDENCE` | — |
| `revoked-before-action` | `revoked_before_action.json` | `PASS` | `REVOKED` | — |
| `revoked-after-action` | `revoked_after_action.json` | `PASS` | `INSUFFICIENT_EVIDENCE`† | `revocation_order_unknown` |

All three `NOT_AUTHORISED` reasons, and `revocation_order_unknown`, are
**proposed by Solara, to be agreed with DigiEmu** — none of them is a VAID
concept; each names a conclusion this spec draws from a VAID check that
already exists.

† `revoked-after-action` is deliberately **not** `REVOKED`. The action is
signed while the VAID is still clean; revocation is recorded strictly
afterward. `InMemoryRevocationList::revoke` carries no timestamp at all
(`revocation.rs:181-184, 219-222`) — it is a plain set-insert — so a
verifier checking after the fact cannot distinguish this case from
`revoked-before-action`: both return `RevocationStatus::Revoked` /
`VaidVerdict::Revoked` identically. That is not a case the evidence
settles — it is the gap Section 7's open question on independent
revocation ordering is about, stated plainly here rather than resolved.
`INSUFFICIENT_EVIDENCE` with reason `revocation_order_unknown` says exactly
that: the evidence cannot tell, which is a different claim from `REVOKED`
(the evidence conclusively shows revoked-at-the-relevant-time) or
`NOT_AUTHORISED` (a conclusive negative). The vector's `_comment` and
`expected.note` spell this out.

**Uncertainty cases** *(named for the shared evidence schema discussion;
not yet built as vectors)*:

- `revocation-record-unavailable` — revocation store cannot be consulted.
  Expected: verification outcome `ERROR`, authority `INSUFFICIENT_EVIDENCE`
  (`RevocationStatus::Unavailable` → `VaidVerdict::Indeterminate`).
- `action-inside-recheck-window` — exercises whatever recheck cadence
  DigiEmu's evidence model assumes; VAID itself defines no such window
  (Section 4), so this case needs DigiEmu's side to specify what it means
  before a vector can be built.
- `clock-skew` — verifier's and issuer's system clocks disagree around an
  expiry or revocation boundary. Expected value is not fixed without a
  concrete skew fixture (direction and magnitude both matter); needs a
  pinned verifier-clock value to be deterministic.
- `revocation-ordering-unknown` — the evidence record and the revocation
  record disagree on, or cannot establish, which happened first. Expected:
  authority `INSUFFICIENT_EVIDENCE` with reason `revocation_order_unknown`
  — this is the general case `revoked-after-action` already makes concrete
  for VAID's reference revocation store specifically.

PASS / FAIL / ERROR for the *test itself* (as opposed to the verification
outcome it exercises) means: the vector's `expected` block matches what a
conforming implementation actually computes, reproducibly; a different
result is a test failure; being unable to run the case at all (a malformed
fixture, not a finding about the evidence) is a test error.

## 7. Open questions

- **How are revocation events and their order preserved outside the control
  of either system?** Neither VAID's reference revocation store (in-memory,
  no event log, no sequence numbers — Section 4) nor this spec currently
  defines a tamper-evident, independently-orderable record of revocation
  events. If DigiEmu's evidence model needs to prove "this action happened
  before/after this revocation" against a party that trusts neither VAID's
  issuer nor DigiEmu unilaterally, that requires a third mechanism (e.g. a
  transparency log or a mutually-witnessed timestamp authority) that **does
  not exist in VAID today** and is not proposed here — it needs Bruno's and
  Solara's joint design.
- What recheck cadence, if any, does DigiEmu's evidence model assume between
  an action and a revocation check? (Named in Section 6 as
  `action-inside-recheck-window`; VAID defines no such window today.)
- Should `INSUFFICIENT_EVIDENCE` further distinguish "cryptographically
  unverifiable" from "revocation status unknown" from "evidence binding
  incomplete on DigiEmu's side," or is one merged outcome sufficient for
  Phase 0?
- What is DigiEmu's execution-evidence record schema (Section 3 placeholder)?
- Does DigiEmu need VAID to expose delegation depth beyond the default (1),
  and if so, at what depth, for which synthetic scenarios?
- **What VAID does not provide today, stated plainly:** a revocation event
  log with ordering or timestamp guarantees; a durable (crash-surviving)
  revocation or lineage store in the reference implementation; any
  configurable revocation recheck interval; and any enforcement decision —
  VAID reports standing, it does not act on it.

## 8. Licensing note

This spec and any test vectors produced from it are proposed under Apache
License 2.0. This matches the VAID repository's current licence (`LICENSE`,
`NOTICE`; `Cargo.toml:16` and per-crate `Cargo.toml` files all declare
`license = "Apache-2.0"`), so no licence change is required on the VAID side
for this document to sit alongside it.

This licence covers only the agreed interoperability artefacts: this spec
document and the test vectors produced from it. Publishing those artefacts
does not extend the licence to, and grants no rights over, either party's
underlying proprietary implementation or independent verification
methodology — not VAID's non-public implementation details, and not
DigiEmu's execution-evidence capture or independent verification
methodology.

Each party keeps its own IP: VAID's code, specs, and ADRs remain
Solara Associates Ltd's; DigiEmu's execution-evidence capture and
verification methodology remain Bruno Baumgartner / DigiEmu's. This joint
spec document describes the connection points between the two and claims no
ownership over either side's implementation.

**Attribution.** Bruno Baumgartner, Baumgartner Digital Infrastructure,
DigiEmu Verification Framework, https://baumgartner.systems (DigiEmu is
the technical framework for the independent verification).
