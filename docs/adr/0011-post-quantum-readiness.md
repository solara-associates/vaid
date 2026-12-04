# ADR-0011: Post-quantum readiness for VAID signatures

**Status:** Accepted
**Date:** 4 December 2026
**Repo:** solara-associates/vaid
**Decision owner:** A. Smeyatsky
**Amends:** none. This ADR does not reopen ADR-0010; it answers, for post-quantum
algorithms specifically, the questions ADR-0010 left general.
**Related:** ADR-0010 (signature-algorithm-agility) - the mechanism this ADR
assumes and does not re-decide; ADR-0004 (v3 issuer identifier and kernel key
thumbprint); ADR-0006 (verify over presented bytes); ADR-0007 (expiry
containment); `docs/spec/encoding.md`, `docs/trust-anchor.md`,
`docs/kernel-keys.json`, `docs/capabilities.json`

---

## Scope note: what this ADR adds on top of ADR-0010

ADR-0010 already decided the general shape of a second signature algorithm in
VAID: `sig_version` is the sole discriminant and carries no absence semantics
(ADR-0010 §1); a verifier's accepted schemes are declared per key in the trust
bundle, not derived from the document (ADR-0010 §3); mixed chains are
permitted and verified hop by hop, with an unaccepted-but-known scheme
reported as `Unverifiable` rather than `Inauthentic` (ADR-0010 §2); and a
non-deterministic signature scheme needs a second *kind* of conformance
vector - verifies-under-the-frozen-key rather than
reproduces-the-frozen-signature (ADR-0010 §4).

This ADR does not re-litigate any of that. It exists because ADR-0010 was
deliberately written "before any second algorithm exists" (ADR-0010, Context)
and left open exactly the questions that require naming one: which post-quantum
primitive, at what cost, on what evidence of library maturity, in what
sequence, and with what the three existing implementations can and cannot do
today. Where this ADR and ADR-0010 appear to disagree, ADR-0010 governs the
mechanism and this ADR governs the choice of algorithm within it.

## 1. Threat model

**Harvest-now-forge-later versus live forgery.** A classical adversary who
cannot factor or solve discrete log today can still record every VAID document
and every RFC 9421-signed request it observes now, and forge against that
recorded material once a cryptographically relevant quantum computer exists
("harvest now, decrypt/forge later" - HNDL). This matters differently for the
two things VAID signs:

- **The VAID document itself** (`canonical_vaid_signing_bytes`,
 `crates/vaid-mint/src/document.rs:887`) is a durable artifact. It is
 presented, stored, forwarded through chains, and checked against revocation
 state for as long as the agent identity it names exists. A forged document
 minted against a future-broken Ed25519 key would be indistinguishable from a
 genuine one to any verifier that still trusts that key - so the exposure
 window for the *signing key* is the key's operational lifetime, which can be
 long-lived for root and intermediate issuers even though individual VAIDs
 are short-lived.
- **The RFC 9421 request signature** (`crates/vaid-pop/src/rfc9421.rs`) binds
 one HTTP request to one proof-of-possession event. It is consumed once, at
 or near the time it is produced, and is not re-verified against a stored
 copy later. A harvested RFC 9421 signature is useless to a future forger
 unless the forger can also forge a *new* request today - HNDL does not
 apply to it the way it applies to a durable document.

**What VAID's lifetimes do to real exposure.** ADR-0007 records a support
anecdote about a "24-hour VAID" (`docs/adr/0007-expiry-containment.md:74`),
and this repository's substrate consumers mint VAIDs with short default
lifetimes and renew at approximately half that lifetime. *The specific 24-hour
figure and the half-life renewal cadence are properties of the substrate's
minting policy, not of this repository* - `vaid-mint` accepts an
`expires_at` the caller supplies and enforces nothing about its length
(`crates/vaid-mint/src/mint.rs`); this repo contains no constant for it. That
distinction matters for the threat model: a short-lived **leaf** VAID has
almost no HNDL exposure on its own content (it is worthless to forge after it
expires), but it does nothing to protect the **signing key** that minted it.
The key, not the document, is what a quantum adversary attacks, and the
key's exposure window is set by issuer key rotation policy, which this
repository does not control and which is out of scope here (ADR-0010,
Scope, last bullet, draws the same boundary for the substrate's own keys).

**Net assessment.** VAID's own lifetimes reduce the *forged-document* risk for
leaf credentials to near zero, and do nothing for the *signing-key*
compromise risk that HNDL actually threatens. Root and long-lived
intermediate issuer keys are the load-bearing asset to protect. The request
proof-of-possession path (RFC 9421 / vaid-pop) has materially lower urgency
than the document-signing path, because its signatures are not stored for
later verification. This ADR treats document signing as the primary subject
and request PoP as a secondary one to be aligned once the document path is
settled, not simultaneously.

## 2. Options

Three families were evaluated: ML-DSA alone, hybrid Ed25519+ML-DSA, and
SLH-DSA for long-lived roots. All three are now finalized NIST FIPS standards:
FIPS 204 (ML-DSA, née CRYSTALS-Dilithium) and FIPS 205 (SLH-DSA, née
SPHINCS+), both final as of August 2024, alongside FIPS 203 (ML-KEM, out of
scope here - VAID does not perform key encapsulation).

### Sizes and verification cost

Figures below are from the FIPS 204 and FIPS 205 final specifications
(NIST, August 2024) and are **verified against the published standard**, not
against this repository (VAID's own Ed25519 figures are verified in-repo).

| Scheme | Public key | Signature | Verification cost vs Ed25519 |
|---|---|---|---|
| Ed25519 (current) | 32 B | 64 B | baseline |
| ML-DSA-44 (Cat. 2) | 1312 B | 2420 B | roughly 2-4x slower, still sub-millisecond |
| ML-DSA-65 (Cat. 3) | 1952 B | 3309 B | roughly 2-4x slower |
| ML-DSA-87 (Cat. 5) | 2592 B | 4627 B | roughly 2-4x slower |
| SLH-DSA-SHA2-128s (Cat. 1, "small") | 32 B | 7856 B | materially slower (hash-tree verification); signing is far slower still and is the reason "s" (small signature) parameter sets exist alongside "f" (fast) ones |
| SLH-DSA-128f (Cat. 1, "fast") | 32 B | 17088 B | faster than the "s" variant, larger signature |

Two consequences for VAID specifically:

- **ML-DSA signatures are 35-70x larger than Ed25519's 64 bytes**, and public
 keys are 40-80x larger than Ed25519's 32 bytes. Both go through
 `canonical_vaid_signing_bytes`, which JCS-serializes the *whole* document
 with no allow-list (`document.rs:871-873`, confirmed in-repo) - so every
 signed member, not just the signature, inflates the canonical bytes a
 verifier hashes, and inflates every JCS-encoded field that embeds a public
 key (e.g. anything carrying `public_key_der`). This is a document-size
 change, not merely a signature-size change.
- **SLH-DSA keeps Ed25519's 32-byte public key** (both are effectively a seed
 for the small-key variants) but its signatures are two to three orders of
 magnitude larger than Ed25519's, and SLH-DSA *signing* (not verification) is
 slow enough that it is not proposed here for anything minted per-request.

### Library maturity, by language (verified via web search, December 2026 - mark each with its source)

**Rust.**
- `ml-dsa` (RustCrypto/signatures), pure-Rust FIPS 204 final implementation,
 v0.1.2 at time of writing, MSRV 1.85.0. Source: crates.io listing for
 `ml-dsa`, accessed 4 December 2026.
- `slh-dsa` (RustCrypto/signatures), pure-Rust FIPS 205 final implementation,
 supports all 12 FIPS parameter sets, MSRV 1.75. Source: crates.io/docs.rs
 listing for `slh-dsa`, accessed 4 December 2026.
- The older `pqcrypto-mldsa` bindings (wrapping the PQClean reference C code)
 are **deprecated and unmaintained** as of RustSec advisory
 RUSTSEC-2026-0166, with users directed to migrate to `ml-dsa`. This
 repository has no dependency on `pqcrypto-mldsa` today (confirmed: no
 match in `crates/*/Cargo.toml`), so there is nothing to migrate away from,
 but it rules out that family as a starting point.
- `ml-dsa` itself has had at least one security advisory (repeated hint
 indices accepted in verification, v0.1.0-rc.2, fixed in rc.4 per
 GHSA-5x2r-hc65-25f9) - the crate is young and has already needed a
 correctness fix in exactly the function this ADR would depend on
 (signature verification). **Maturity verdict: usable, not yet
 battle-tested.**

**Python.**
- `cryptography` (pyca) shipped ML-KEM and ML-DSA support in v48.0.0,
 released 4 May 2026, backed by OpenSSL 3.5.0, funded by the Sovereign Tech
 Agency and implemented by Trail of Bits. `pip install cryptography>=48.0`
 is sufficient. Source: SparTech Software / Berigo coverage of the release,
 cross-checked against the pyca changelog pattern, accessed 4 December 2026.
 This is the **most mature** of the three ecosystems for ML-DSA: it rides on
 OpenSSL's own PQC implementation rather than a standalone pure-Python or
 bindings package.
- `cryptography` does **not** ship SLH-DSA as of this writing (search
 returned no SLH-DSA support in pyca/cryptography). `liboqs-python` is, per
 the sources found, the only Python library currently exposing SLH-DSA, via
 C bindings to `liboqs`, covering both the SHAKE and SHA2 parameter families
 matching the final FIPS 205 names (an earlier defect, corrected in liboqs,
 had the canonical SLH-DSA-* names resolve to the pre-standard
 round-3 SPHINCS+ submission rather than FIPS 205 - worth noting because a
 naive `pip install` of an older liboqs-python pin could silently reintroduce
 exactly that defect). Source: quanchain.ai and related 2026 coverage,
 accessed 4 December 2026; **not independently verified against the liboqs
 source tree in this session** - flagged as an open question below.

**TypeScript.**
- `@noble/post-quantum` implements ML-KEM, ML-DSA and SLH-DSA, is
 audited-pedigree (the noble-* family has a track record of third-party
 audits on its other packages, though this session did not verify an audit
 specifically covering this package's PQC code), and was last updated
 28 August 2026 per its npm page. Source: npm package page and GitHub
 releases for `paulmillr/noble-post-quantum`, accessed 4 December 2026.
 This is a pure-JS/TS implementation (no WASM/native dependency), which
 matters for `typescript/vaid-pop`'s current Ed25519-only-by-construction
 constraint (ADR-0010, Scope, third bullet) - unlike a P-256 add via WebCrypto,
 a pure-TS PQC library does not need a new native runtime dependency, only a
 new package dependency.
- TypeScript is the only one of the three ecosystems where this ADR identifies
 **no blocker from library maturity** - the blocker there is entirely the
 `CONTRIBUTING.md:16` policy constraint ADR-0010 already named (new runtime
 dependency requires deliberate revision of that line), which is a decision
 this repository controls, not something waiting on an external library.

**Overall maturity ranking for ML-DSA, most to least ready: Python (pyca,
OpenSSL-backed) > TypeScript (`@noble/post-quantum`, pure-TS, no audit
confirmed for this exact package) > Rust (`ml-dsa`, young, one verification
CVE already fixed).** For SLH-DSA: TypeScript (`@noble/post-quantum`) and
Rust (`slh-dsa`) both have pure-language FIPS 205 final implementations;
Python's only confirmed path is C bindings via `liboqs-python`, which is a
heavier dependency than the other two ecosystems carry for the equivalent
algorithm.

### Effect on JCS document size and RFC 9421 headers

- **JCS document size.** Because `canonical_vaid_signing_bytes` covers every
 member with no allow-list (`document.rs:887-894`, verified in-repo), adding
 an ML-DSA public key commitment (however it is carried - see §3) and
 widening `kernel_signature` from 64 to up to 4627 bytes (ML-DSA-87) inflates
 every canonical VAID document by roughly 2-7 KB depending on parameter set.
 This has no effect on *correctness* - JCS and SHA-256 are size-agnostic - 
 but it is a real transport and storage cost multiplier wherever VAIDs are
 embedded in headers, logs, or audit records, which is most places in this
 estate given `docs/adr/0001` keeps revocation and `docs/kernel-keys.json`
 keeps key material in bands adjacent to those documents.
- **RFC 9421 headers.** RFC 9421 signs a *covered-components* digest, not the
 raw request body, so the signature itself (not the request) is what grows.
 An ML-DSA-65 `Signature-Input`/`Signature` pair adds roughly 3.3 KB to every
 signed HTTP request versus Ed25519's 64 bytes. For `vaid-pop`'s
 per-request proof-of-possession model this is the more exposed cost of the
 two, because it recurs on every request rather than once per document
 mint/renewal - reinforcing §1's conclusion that the PoP path is secondary
 and should not inherit the document path's algorithm choice by default
 without separately justifying the per-request overhead.

## 3. Algorithm agility, applied

ADR-0010 already decided the mechanism (§1-§4 there). What follows is how
that mechanism's open parameters resolve for a post-quantum scheme
specifically.

**How a document declares its algorithm.** Per ADR-0010 §1, a new scheme is a
new `sig_version` value, carrying its own complete, named member set and
algorithm - not an optional `sig_alg` member. For ML-DSA this ADR recommends
`sig_version = 4` be reserved for "v3's member set, signed with ML-DSA
instead of Ed25519" (the equivalent-commitment case ADR-0010 §1a permits
for dual acceptance with v3), and a separate value for SLH-DSA if and when it
is adopted, since it is a different primitive with different operational
characteristics (§2 above), not a drop-in substitute for the same role.
**This ADR does not assign the actual integer** - that is a release-sequencing
decision for whichever PR first implements a scheme, consistent with
ADR-0010's own refusal to pre-number an algorithm that does not exist yet.

**How verifiers handle unknown algorithms.** Unchanged from ADR-0010 §3:
`UnsupportedSigVersion` is the existing, already-first-checked verdict
(`verify.rs:144,275`, verified in-repo), and it remains correct and
sufficient for a PQ `sig_version` an older verifier has not been updated to
accept. Nothing new is needed here; this is the clearest example of ADR-0010
having already done the work this ADR would otherwise have to redo.

**Mixed chains.** Unchanged from ADR-0010 §2: an Ed25519 parent delegating to
an ML-DSA child verifies hop by hop, each hop under its own named scheme, and
a verifier that does not accept ML-DSA reports `Unverifiable` for the chain,
never `Inauthentic`. This is the ordinary and expected shape of a PQ
migration - no issuer moves atomically, so mixed chains are not an edge case
to tolerate, they are the migration's main path.

**Effect on the 11 verdicts.** No new verdict variant is required. A
mixed-algorithm chain's failure modes are already covered: an unaccepted
scheme on a known key is `Unverifiable` under ADR-0010 §2 item 4 (this ADR
notes this is forward-looking - `Unverifiable` does not appear to be a
currently-implemented `VaidVerdict` variant in `verify.rs` today, which this
session confirmed holds exactly 11 variants - `Valid`, `Unparseable`,
`UnsupportedSigVersion`, `MalformedTrustDomain`, `IssuerMismatch`,
`LineageInconsistent`, `Inauthentic`, `Expired`, `UnknownScopeKind`,
`Revoked`, `Indeterminate` - none of which is literally named
`Unverifiable`). **This is flagged as an open question**: either
ADR-0010's `Unverifiable` is intended to be realized through the existing
`UnsupportedSigVersion` variant (the two ADR-0010 §3 bullet points describing
`UnsupportedSigVersion`'s dual meaning read this way), in which case no verdict
count changes and this ADR's "11 members" fact holds through the PQ
transition unmodified; or a 12th variant is still pending from ADR-0010 and
this ADR should not be read as deciding it. This ADR takes the conservative
reading - **no new verdict, `UnsupportedSigVersion` already serves this
purpose** - and defers to ADR-0010 if that reading is wrong.

**Trust bundle shape.** Per ADR-0010 §3, a key entry becomes "a key and its
scheme." `docs/kernel-keys.json` today encodes only OKP/Ed25519 keys as
`{"kty": "OKP", "crv": "Ed25519", "x": ...}` (verified in-repo,
`docs/kernel-keys.json`). There is, to this session's knowledge, no finalized
IANA/JOSE/COSE registration this ADR can cite with confidence for an ML-DSA
or SLH-DSA JWK `kty`/`alg` shape as of December 2026 - **this is marked
unverified** and is exactly the kind of external-standard dependency §4's
migration plan should resolve before, not during, implementation.

## 4. Migration plan

**Phase 0 - standards and dependency lock-in (no code).** Confirm the actual
JOSE/COSE key representation for ML-DSA (and SLH-DSA if adopted) that
`kernel_key_thumbprint`'s RFC 7638 preimage will hash, before writing any
thumbprint code - ADR-0010 §Context item 2 already requires the algorithm to
be an explicit argument to thumbprint computation, not inferred, so this
phase supplies that argument's actual shape. Pin exact dependency versions in
all three languages (`ml-dsa`/`slh-dsa` crates, `cryptography>=48.0`,
`@noble/post-quantum`) and record them in `CONTRIBUTING.md` alongside the
existing Ed25519 commitment, per ADR-0010's Scope note that
`CONTRIBUTING.md:16` is "ours to revise and it should be revised deliberately
rather than discovered in a pull request."

**Phase 1 - document signing only, Rust reference implementation, ML-DSA-65.**
Implement `sig_version = 4` (or whatever integer Phase 0's sequencing
assigns) for the document-signing path only (`vaid-mint`), not the
request-PoP path, consistent with §1's priority ordering. ML-DSA-65
(Category 3) is the recommended parameter set - ML-DSA-44 trades security
margin for a size this ADR judges not worth it given VAID documents are
already JCS-inflated by every other signed member, and ML-DSA-87's extra
margin is disproportionate for a *leaf* credential whose HNDL exposure is
already near-zero per §1. Rust is the reference implementation because it
is this repository's canonical implementation order (the existing codebase
treats Rust as primary, Python and TypeScript as mirrors needing byte-identical
behavior per `CONTRIBUTING.md:13`).

**Phase 2 - Python and TypeScript mirrors.** Port Phase 1's scheme to
`python/vaid-mint` and `typescript/vaid-mint`, using `cryptography>=48.0`
and `@noble/post-quantum` respectively. Because ML-DSA verification (per NIST
FIPS 204 and the implementations surveyed in §2) is deterministic-enough for
a given message and key under the standard's own signing procedure in the
sense that matters for VAID's existing conformance shape - this needs
confirming against each library's actual determinism guarantees before
Phase 2 is declared complete, and is marked **unverified** pending that check
 - the existing reproduce-the-frozen-signature vector shape (ADR-0010 §4) may
still apply; if it does not (e.g. because a library introduces randomized
signing by default per FIPS 204's hedged-signature option), Phase 2 adopts
ADR-0010 §4's verifies-under-the-frozen-key shape instead, exactly as
ADR-0010 anticipates for a non-reproducible scheme.

**Phase 3 - root/intermediate key rotation guidance (no code in this repo).**
Publish guidance (not code - rotation is a substrate/deployment operation
out of scope per ADR-0010's Scope, last bullet) for migrating long-lived
root and intermediate issuer keys to ML-DSA or, where signature size is
immaterial and maximum conservatism is wanted for a root that is rarely
re-verified in bulk, SLH-DSA-128s. SLH-DSA is recommended **only** for roots,
never for frequently-minted leaves, because of its signing cost and signature
size (§2).

**Phase 4 - request proof-of-possession (vaid-pop), if and only if justified
separately.** Given §1's finding that RFC 9421 request signatures carry
negligible HNDL exposure, this phase is explicitly **not committed** by this
ADR. It is listed so that a future decision to add PQ to `vaid-pop` is made
deliberately, against its own cost (§2's RFC 9421 header-size finding), rather
than inherited automatically because the document path got a PQ scheme.

**Test-vector strategy, each phase.** New vectors are new files under the
scheme's own `sig_version`, which `scripts/verify-vector-freeze.mjs` already
treats as "new since `<tag>`" and passes (confirmed in-repo,
`scripts/verify-vector-freeze.mjs` header comment) - no existing vector is
touched at any phase, and the freeze checker's hard-failure path is never
exercised by this migration. Each phase's conformance suite asserts
whichever of ADR-0010 §4's two shapes Phase 2's determinism finding selects,
consistently across all three languages for that phase - a phase is not
complete until Rust, Python and TypeScript vectors for it agree, mirroring
the discipline `CONTRIBUTING.md:13` already states for Ed25519.

## 5. Recommendation

Adopt **ML-DSA-65 (FIPS 204, Category 3) for VAID document signing**, as a
new `sig_version` value additive to v3, with Python (`cryptography>=48.0`)
treated as the most mature reference for library behavior and Rust
(`ml-dsa` crate) as this repository's primary implementation despite being
the least mature of the three by this session's library survey - because
Rust is already this repository's primary implementation for every other
scheme and switching that convention for one algorithm would create exactly
the "improvised three times in three languages" outcome ADR-0010 was written
to prevent. Reserve **SLH-DSA-128s for root and long-lived intermediate
issuer keys only**, as a deployment-time choice outside this repository's
code, not as a second `sig_version` this repository must implement on the
same timeline. **Do not extend PQ to the RFC 9421 request-PoP path in this
phase of work**; revisit it, as its own decision, once the document-signing
path has shipped and real request-overhead numbers exist.

## Non-goals

- This ADR does not assign a `sig_version` integer. That is Phase 0/1's task.
- It does not implement anything. No code, dependency, or CI change
 accompanies this ADR.
- It does not revise `CONTRIBUTING.md:16` itself, only names that Phase 0
 must.
- It does not specify the JOSE/COSE key representation for ML-DSA or
 SLH-DSA keys. That is marked an open question below and must be settled,
 cited, and dated before Phase 0 can close.
- It does not commit to SLH-DSA parameter-set names beyond "128s as a
 starting recommendation for roots"; a root-key rotation decision is a
 substrate/deployment matter out of scope here.
- It does not change the operator key's algorithm or `OperatorSigningPort`'s
 typed signature (ADR-0010's non-goal, carried forward unchanged).
- It does not rank Ed25519 against ML-DSA in a general strength lattice;
 ADR-0010 §2 item 2 already declines to define one and this ADR does not
 reopen that.

## Open questions

1. **JOSE/COSE key representation for ML-DSA and SLH-DSA.** This session
 found no standard this ADR can cite with a verified date for the
 `kty`/`crv`/`alg` shape an ML-DSA or SLH-DSA JWK should use in
 `docs/kernel-keys.json`. Must be resolved before Phase 0 closes.
 **Unverified.**
2. **liboqs-python's current SLH-DSA naming correctness.** A source found in
 this session's search describes a past defect where canonical SLH-DSA-*
 names resolved to pre-standard SPHINCS+ round-3 mechanisms rather than
 FIPS 205 final, and states it as corrected; this session did not
 independently verify the correction against the liboqs source tree.
 **Unverified** - re-check before Python SLH-DSA work, if any, begins.
3. **ML-DSA determinism across the three target libraries.** §4 Phase 2
 assumes but does not verify that `ml-dsa` (Rust), `cryptography`'s ML-DSA
 (Python/OpenSSL), and `@noble/post-quantum`'s ML-DSA (TypeScript) all sign
 deterministically (or all support disabling FIPS 204's optional hedged
 randomization) in a way that lets the existing reproduce-the-signature
 vector shape apply unmodified. If any one of the three defaults to
 randomized signing with no deterministic mode, Phase 2 must use
 ADR-0010 §4's weaker verifies-under-the-frozen-key shape for *all three*,
 per ADR-0010 §4's own rule that the assertion shape must not be smoothed
 over to the weaker one for some implementations while others get the
 stronger one silently. **Unverified.**
4. **Whether `Unverifiable` is a pending 12th `VaidVerdict` variant or is
 intended to be realized via the existing `UnsupportedSigVersion`.** §3
 above takes the conservative reading (no new variant). If ADR-0010's
 author intended a literal new variant, this ADR's claim that "VaidVerdict
 has 11 members" remains true only until that variant lands, and this ADR's
 migration plan would need a verdict-change step added. **Flagged, not
 resolved, by this ADR** - it is ADR-0010's open item, not a new one this
 ADR creates.
5. **Whether an audit has been performed specifically on
 `@noble/post-quantum`'s PQC code**, as distinct from the noble-* family's
 general audit track record on its other packages. This session did not
 find a source confirming or denying this for the post-quantum package
 specifically. **Unverified.**
6. **The 24-hour-credential and half-life-renewal figures cited in §1** are
 taken from this ADR's brief and from ADR-0007's anecdotal reference
 (`docs/adr/0007-expiry-containment.md:74`); this repository contains no
 constant enforcing either figure (lifetimes are caller-supplied), so both
 figures describe substrate-level minting policy that this session did not
 verify against the substrate codebase, which is out of scope for this
 session. **Unverified against substrate code; accepted as given context.**
