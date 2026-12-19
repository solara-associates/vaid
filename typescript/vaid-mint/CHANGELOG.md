# Changelog

All notable changes to the npm `vaid-mint` package are documented here. This
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This package is a **separate, hand-written TypeScript implementation — not a build
or mirror of the Rust crate or the Python package**. All three are versioned
independently and their numbers legitimately diverge; a shared version number is a
coincidence, not a guarantee. At the time of writing this package is at 0.4.1 while
the Rust crate is at 0.4.2, and that is correct rather than drift. Byte-identity
between the three is asserted by the frozen conformance vectors, never by the
version number.

## [0.12.0]

### Changed — depends on `vaid-pop` `^0.7.0`

npm `vaid-pop` 0.7.0 is published. The in-tree range was corrected to `^0.7.0`
when that version was chosen, but **published `vaid-mint` 0.11.0 still declares
`^0.3.0`**, so a consumer installing it does not get the new leaf. This release
is what carries the corrected range to the registry.

No API change, no wire change, no vector change in this package.

### Why 0.12.0

0.11.0 is published. `npm-vaid-mint-v0.12.0` does not exist and neither does
the legacy bare `npm-v0.12.0` (bare `npm-v*` stops at 0.6.0), so nothing
shadows it. Matches the Rust crate's 0.12.0 on the same change, which is a
coincidence of the number and not a guarantee — see the independent-versioning
note at the top of this file.

## [0.11.0] — UNRELEASED

Published as [GHSA-3664-9ghr-pjqc](https://github.com/solara-associates/vaid/security/advisories/GHSA-3664-9ghr-pjqc).

### Changed: `mintRoot`'s default `AuthorizationGate` is deny-by-default, not `PermitAll` (SECURITY, BREAKING)

`MintService`'s constructor defaulted its `authz` parameter to `new
PermitAll()`: anyone who could reach a mint constructed without an explicit
gate could issue a root VAID, with no opt-in required.

**Fix:** the default gate is now `new DenyAll()` — `mintRoot` refuses every
request until a real `AuthorizationGate` is passed. `PermitAll` is renamed to
`InsecurePermitAll`, an explicit, clearly-named opt-in for local
self-hosting, tests, and demos, documented as insecure and never for
production use. `mintChild` is unaffected: it was never routed through this
gate (attenuation is its own authorization).

**This is a breaking behavior change**: any caller that constructed a
`MintService` without an explicit `authz` argument and relied on `mintRoot`
succeeding must now pass `new InsecurePermitAll()` (to keep the old, insecure
behavior) or a real gate (to get an actual authorization decision). See
`'MintService denies root mint by default (no explicit authz)'` and
`'InsecurePermitAll opt-in still permits root mint'`.

### Fixed: `mintChild` enforces a configurable maximum delegation depth (SECURITY)

Same defect as the Rust crate's entry: `mintChild` never checked whether
the authenticated parent was itself already a delegated child, so a
holder of a validly-minted child VAID could mint a grandchild.

**Fix:** limiting delegation depth is issuer / mint policy, not a protocol
rule (spec `docs/spec/delegation.md`). `MintService`'s constructor now
takes an optional `maxDelegationDepth`, defaulting to 1 (`DEFAULT_MAX_DELEGATION_DEPTH`).
`mintChild` refuses whenever minting the requested child would exceed it,
checked before any other attenuation, so a refused delegation never
consumes a PoP nonce or reaches the issuer. There is no value meaning
"unlimited": an invalid depth (zero, negative, `NaN`, `Infinity`, or
non-integer, or above the lineage-depth bound) is rejected at construction
via the new `validateMaxDelegationDepth`, throwing `ConfigError`, so a
misconfigured mint never starts minting. This supersedes the hard depth-1
check added earlier in this same unreleased cycle; verification is
unchanged either way: a verifier accepts any well-formed chain
regardless of what minted it, and the frozen conformance vectors
(including the depth-2 A2A vector) are unaffected. See 'default depth
mints a root child but refuses a grandchild', 'depth 2 mints a grandchild
but refuses a great-grandchild', and `delegation_depth_validation.test.ts`.

### No `try_record` here, and why

The Rust crate adds `LineageStore::try_record`, a fallible counterpart to
`record` for a durable store whose write can fail. See
`crates/vaid-mint/CHANGELOG.md`. Not mirrored here: the gap it closes does
not exist in TypeScript. `record` is an ordinary method that can already
throw, and `#buildAndSign` already returns the signed document only after
that call returns normally, so a database-backed store already fails the
mint closed, by TypeScript's own exception semantics, with no signature
change required. The version bump to 0.11.0 is otherwise required by
`scripts/verify-release-version.mjs`, which pins the Rust, Python and
TypeScript `vaid-mint` implementations to one version number at release
time.

## [0.10.0] — released 2026-10-13

> **Read this before upgrading. This is a BREAKING WIRE CHANGE and `sig_version`
> moves to `4`.** Every `scope_boundary` entry becomes a typed object rather than a
> bare string, so the canonical bytes of every document with a non-empty boundary
> move, and a v3 credential does not verify under a v4 verifier. Credentials carry a
> one hour default TTL, so the in-flight population expires on its own; there is no
> dual-acceptance path and there is deliberately none to add. Taken pre-1.0 on
> purpose. See `docs/adr/0009-typed-extensible-scope-boundary.md` and
> `docs/spec/scope.md` revision 2.

### Changed (BREAKING)

- **`scope_boundary` entries are typed.** `["orders/123/"]` becomes
  `[{"kind": "prefix", "value": "orders/123/"}]`. `kind` names the sort of boundary
  and `value`'s type is fixed by the kind; an entry carries no other member, and one
  that does makes the document **unparseable** (spec S.8). This revision defines
  exactly one kind, `prefix`, whose containment rule is ADR-0005's, unchanged: the
  typing changes the envelope and not the rule, so the segment-bounded matcher and
  every case in `scope_v1.json` are carried over as they were.
- **The shape rule is enforced at the PRODUCER and the LOCAL VERIFIER too, not
  only at the wire parser, and the checks are at RUNTIME.** `mintRoot` and
  `mintChild` refuse a seed whose `scopeBoundary` is not a well-formed S.8
  boundary (a `MintError`, thrown before the authorization seam and before any
  key work), and `ReferenceIssuer.verifyVaid` denies a document whose boundary is
  malformed. Both use the one predicate `isWellFormedScopeBoundary`, so there is
  a single rule and no mint-time copy of it.

  Runtime rather than type-level because the types are not the gate here. `tsc`
  already rejects the pre-0.10.0 `scopeBoundary: ['data.acme']` spelling, but a
  plain JavaScript caller gets no such gate, and neither does typed code that
  parsed JSON and asserted a shape with `as`. Without these checks such a
  boundary was carried through the mint, signed, and accepted by `verifyVaid`,
  and refused only by `parseVaidDocument` off the wire.

  An **absent** `scopeBoundary` is still legitimate and still normalises to `[]`
  (unrestricted). An explicit `null` is now refused: the guard tests
  `=== undefined` rather than using `??`, because collapsing `null` into "absent"
  made a caller passing `null` mint the WIDEST possible boundary from a value the
  specification calls malformed, and did so in this language only. A well-formed
  entry of an **unrecognised kind** still mints and still parses, and is refused
  at verify as `unknown_scope_kind` (S.10).
- **`sig_version` moves from `3` to `4`**, and `VAID_SIG_VERSION_V3` is REMOVED
  rather than retained, as the v2 constant was before it: every use site becomes a
  compile error (or an import error), so none is missed. ADR-0010 makes
  `sig_version` the discriminant for the required member set and forbids accepting
  two values that do not require the same members, so `{3, 4}` is forbidden rather
  than merely unwise.
- **Three signed structures are affected**: the VAID document, `MintPopPayload` (as
  `scopeBoundary`), and the detached consent attestation.
- **An empty boundary is unchanged.** `[]` still means unrestricted, and a document
  with an empty `scope_boundary` is byte-identical to its v3 self apart from
  `sig_version`.

### Added

- **`unknown_scope_kind`**, a new verdict on both the standing and the attenuation
  surface, and the point of the whole change. A verifier REFUSES a credential
  carrying a boundary kind it does not recognise, rather than skipping the entry it
  cannot read (spec S.10). That is what makes a future kind additive: because old
  verifiers refuse what they have never heard of, a constraint that NARROWS
  authority cannot be silently dropped by the verifiers that most need it, and a new
  kind arrives as a minor version instead of a 2.0.
  - It is **not** `unparseable`. The entry's shape is well formed and only its
    `kind` is unknown, so the document parses and its signature verifies; reporting
    it as malformed bytes would accuse a correctly signed future-version credential
    of being forged.
  - It is **not** `scope_escalation`. The verifier has formed no opinion about
    width; it cannot read the boundary at all.
  - An unreadable entry refuses the WHOLE boundary, even when another entry already
    matched. "At least one matched" is the natural implementation of a union and it
    returns true here, granting authority the signer withheld.
  - Standing order is now parse, `sig_version`, `trust_domain`, thumbprint,
    `lineage_hash`, signature, expiry, unknown scope kind, revocation. No
    pre-existing case's reason changes.
- `scope_attenuation_reason` alongside `scope_attenuates_within`, which is now
  `== Attenuated` over it. One rule, two readers, and each language's conformance
  gate asserts the two agree.
- `scope_kinds_v1.json`, a new conformance vector pinning three surfaces over one
  recognised-kind registry: containment, attenuation, and the boundary shape gate.
  It declares the recognised KIND SET and is checked against each implementation's
  registry in both directions.
- `RECOGNISED_SCOPE_KINDS`, `SCOPE_KIND_PREFIX`, and the boundary-entry
  constructors and predicates, exported from all three implementations.
- `scripts/unknown_scope_kind_agreement.sh`, which diffs the unknown-kind verdict
  across Rust, Python and TypeScript directly rather than inferring agreement from
  three separate vector assertions. S.10 is where the three are least alike: Rust
  gets its boundary shape gate from `serde`, the other two hand-roll theirs, and an
  implementation that refused an unknown kind at PARSE would return `unparseable`
  where the others return `unknown_scope_kind` — two refusals, identical booleans,
  different accusations.
- Generators for `chain_expiry_v1`, `roundtrip_v1` and `verdict_v1`, which had none.
  Eighteen, four and thirty-two signed documents respectively could previously only
  be re-frozen by hand, which is how a signature gets edited into agreement with
  bytes nobody recomputed.
- `python/vaid-mint/scripts/emit_encoding_wrong_choice_digests.py`, which recomputes
  the `docs/spec/encoding.md` E.13 tables. E.13 says its digests are computed values
  and that a stale row is a documentation defect; until now there was no way to
  recompute them.

### Re-frozen vectors

`mint_v1`, `mint_pop_v1`, `chain_v1`, `chain_expiry_v1`, `attestation_v1` and
`roundtrip_v1` carry new digests and signatures. `verdict_v1` and `scope_v1` are
re-issued because their case tables were written in the old wire form; `verdict_v1`
also gains a case carrying a real v3 credential verbatim, which a v4 verifier
refuses as `unparseable`. `scope_kinds_v1` is new.

## [0.9.0]

> **Read this before upgrading. A bare `ReferenceIssuer` no longer verifies what
> it just minted.** The default revocation posture changes from fail-open to
> fail-closed: an issuer with no revocation backend now reports `Unavailable` and
> refuses, where it previously vouched `NotRevoked`. This is a security fix
> (`GHSA-p336-fc9m-vcq4`), and it is a behaviour change that no type signature
> will warn you about.
>
> **PyPI users, pin this.** `pip install vaid-mint` and `vaid-mint>=0.8.0` both
> resolve straight onto this release. Cargo's `"0.8"` and npm's `^0.8.0` do not,
> because both read a `0.x` caret as pinning the minor; pip has no equivalent
> convention. Use `~=0.9.0` or `==0.9.0`.
>
> Remedies, in the order most people want them: inject a durable backend with
> `with_revocation_backend`; load revocation state before verifying; or ask for
> the old posture by name with `assuming_nothing_revoked()`.

### BREAKING — the reference issuer now fails closed out of the box

`ReferenceIssuer`'s default revocation store was `assumeNothingRevoked()`: it
vouched `NotRevoked` over an empty set, so a fresh issuer verified immediately.
Because the store is non-durable it could not detect its own restart, so a VAID
revoked before a restart verified clean afterwards. That is a **fail-open posture**,
and it was the **default**.

It is now **absent**: `revocationStatus` reports `Unavailable` and `verifyVaid`
returns `false` until revocation state is loaded. Verification fails closed (R.4.5).

R.4.5 requires that fail-open *"MUST NOT be the default"* and *"MUST be named to
state what it does rather than obscure it."* R.6 argued the old default sat outside
that requirement, being a development default rather than a verifier setting. The
argument was sound and it was a **carve-out** — one that existed only because the
posture was a default. It is no longer one.

**Blast radius, measured rather than estimated** — the flip was applied, all three
suites run, and the tree restored:

- **16 test failures across three languages, all one class**: *a bare issuer no
  longer verifies what it just minted*. There is no second failure mode.
- **Minting, attenuation and scope containment are unaffected.** `MintService` never
  calls `verifyVaid`.
- **Authenticity is unaffected.** `verifyVaidAuthenticity` never consults
  revocation (R.7), so third-party, offline and cross-organisation verification —
  the portable property that is the point of a VAID — does not change.
- **No conformance vector is affected.** Revocation is outside the conformance
  surface (R.1) and `verdict_v1.json` takes revocation status as an *input* rather
  than deriving it.

  The freeze check now covers this release rather than skipping it. Until
  `verify-vector-freeze` was extended in this changeset it had no opinion on a
  version with no release tag, so vaid-mint's own 24 vectors were the ones it did
  not examine: the run reported 11 frozen and 24 NOT CHECKED. An earlier draft of
  this entry read "the vector freeze reports 32 vectors unchanged", which was
  wrong twice over, in the count and in what had been looked at. The check now
  compares an in-flight version against the previous release tag and reports
  **11 vectors unchanged under their released versions, and vaid-mint's 24
  carried forward unchanged from the 0.8.0 tags, 0 moved**.

You are affected only if you call `ReferenceIssuer.verifyVaid` or
`revocationStatus` on an issuer you have not given a revocation backend.

### BREAKING — `withRevocationCheck` is removed

It replaced one of the two durable stores R.4.6 requires and left the other in
memory. That configuration is not a degraded mode, it is an outage: after a restart
every **child** credential fails closed while every **root** keeps verifying (see
below). It was deprecated in the same breath as `RevocationBackend` landed and is
removed here rather than kept through a deprecation window, because a window is a
period during which the reachable failure stays reachable.

Replace with `withRevocationBackend(new RevocationBackend(check, lineage))`. To
keep an in-memory resolver deliberately, pass `InMemoryLineageStore` as the second
half — the same behaviour, named at the call site.

### Added — `assumingNothingRevoked()`

The pre-0.9.0 posture, asked for by name:

```ts
const issuer = ReferenceIssuer.ephemeral(24).assumingNothingRevoked();
```

Identical behaviour to the old default — a vouching in-memory revoked set, with the
lineage store untouched and still in-memory. It is a fail-open posture and this
spelling says so where it is chosen. Fine for local development, quickstarts and
tests; not for anything that must survive a restart. This is what R.4.5 permits:
fail-open as an explicit configuration.

### Added — durable revocation is TWO stores, and the seam now says so (spec R.4.6)

`RevocationBackend`, `LineageStore` and `InMemoryLineageStore`, plus
`ReferenceIssuer.withRevocationBackend`. `withRevocationCheck` is removed (above).

R.4.6 has always required **two** durable stores — the revoked set and the lineage
resolver — and until now the crate offered an injection point for exactly one of
them. `withRevocationCheck` replaced the revoked set; the resolver was a private `Map`
on `ReferenceIssuer` with no way to substitute it and, more decisively, no write
half at all. A self-hoster following the documented path could only build
the half-configuration, and the half-configuration is an outage:

| Persisted | Child credential | Revoked root |
|---|---|---|
| both | verifies | refused |
| lineage only | verifies | **verifies — the revocation is gone** |
| revoked set only | **`Unavailable` — outage** | refused |

Persist the revoked set alone and every **child** VAID fails closed after a
restart (its `parent_vaid` no longer resolves, so assembly is incomplete → R.4.2
`Unavailable` → R.4.5 fails closed) while every **root** VAID keeps verifying,
because a root is trivially complete and never consults the resolver. Total for
delegated credentials, invisible for root ones, arriving at restart rather than at
deploy, and — since nothing was revoked — first diagnosed as a signing or clock
problem. The behaviour is correct; reaching it by omitting an argument is not.

The `RevocationBackend` constructor takes both halves and there is no single-half
constructor, so that state is no longer reachable **by omission**. It stays
reachable by explicitly naming `InMemoryLineageStore` as the second half, which is
a legitimate single-process choice and is visible at the call site. The two halves
remain separate objects rather than one interface with both methods: R.4.1 requires
that the check "does not perform lookups and is not given the means to", and a
combined interface hands one object both jobs.

`LineageStore.record` is the write half the resolver never had. Without it an
injected durable resolver would be permanently empty — the same outage with extra
steps — because the issuer wrote every mint into its own map.

**Proven by a restart, not by a round trip.** `test/durable_restart.test.ts` (and its
Rust and Python mirrors) spawns real child processes: one mints and revokes
into file-backed stores and exits, a second rebuilds the issuer from the persisted
seed and the persisted files. Both mutations — lineage dropped, revoked set
vouching-when-absent — are asserted positively, so the suite measures the outage
and the security hole rather than merely asserting the happy path. The file-backed
stores are **test doubles**; durable hash-chained revocation remains deliberately
outside the open package.

**No conformance impact.** Revocation is outside the conformance surface (R.1),
`verdict_v1.json` takes revocation status as an *input* rather than deriving it,
and no vector changed. The same seam lands in all three implementations
simultaneously — Rust `RevocationBackend`/`LineageStore`, Python
`RevocationBackend`/`LineageStore`, TypeScript `RevocationBackend`/`LineageStore`.

**The reference default changed in the same release** — see the first BREAKING
entry above. The seam and the default were decided separately and shipped together:
the seam makes durable revocation implementable, and the flip stops the
non-durable one from vouching.

## [0.8.0] — released 2026-09-22

### Fixed — BREAKING: a child VAID can no longer outlive its parent (vaid#79)

`mint_child` enforced four containment properties — tenant, lineage, scope,
capabilities — and not the fifth. A child's `expires_at` was never compared to its
parent's, and `expires = now + ttl` is evaluated afresh at every mint, so **any**
child minted after its parent expired later than its parent, by exactly the
delegation delay. `verify_chain` then reported `Attenuated` over a chain whose root
had already expired: a third party holding only the kernel public key — the party
detached-chain presentation exists to serve (ADR-0003) — was told the delegation was
legitimately derived, when the authority it derived from no longer existed.

Enforced now in two places from **one matcher**, as scope and capability containment
already are, so the two cannot drift:

- **At mint.** The delegating parent's `expires_at` is passed to the issuer as a
  ceiling and the child is issued with the earlier of that and the issuer's own TTL.
  A delegation from a parent that has **already expired** is refused with
  `Unauthorized` before the proof-of-possession, so it burns no nonce; an unreadable
  parent expiry is expired and refused by the same rule. The mint then checks the
  document the issuer actually returned and withholds a child that still exceeds its
  parent — a ceiling an issuer may ignore is not a guarantee.
- **At verify.** `verify_chain_at` refuses a chain in which any child's `expires_at`
  exceeds its parent's (`NotAttenuated`, true at every instant), and one in which any
  **ancestor** has lapsed at the verification instant (`Expired`, a new verdict). The
  leaf's own standing is still not consulted — that is vaid#76, open.

Clamping rather than refusing was measured, not assumed: refusing an over-long child
leaves an issuer with a fixed TTL unable to delegate at all beyond the whole second
in which the parent was minted.

This matches `draft-niyikiza-oauth-attenuating-agent-tokens-01` §4.4 invariant **I3**
(TTL monotonicity) on the `exp` half. `iat` monotonicity is not enforced.

**No signed field changes, no new member, no `sig_version` bump.** The break is
behavioural: documents that verified as attenuated yesterday may now verify as
`Expired` or `NotAttenuated`, and delegated children are shorter-lived than the
issuer's TTL alone would give them.

### Added — the clamp is visible to the caller, not only in a shorter `expires_at`

A delegated child is **clamped** to its parent's expiry rather than refused for
exceeding it, and the objection to clamping is that an issuer handing back a
credential shorter than its stated policy is a surprise the caller cannot see:
`expires_at` alone looks like an ordinary expiry, and a caller would have to know
the issuer's TTL and subtract to notice. So the mint says it outright.

The mint response carries **`expiry_bounded_by_parent`** — true exactly when the
issued `expires_at` equals the parent's, false for a root mint — and
**`parent_expires_at`**, so the caller can see the bound itself and not only that
one applied. The delegated audit entry records both alongside the issued expiry, so
a caller that ignores the response still leaves a trail explaining why a credential
was short-lived.

### Changed — BREAKING: `MintVaidResponse` has two new fields

`expiry_bounded_by_parent` and `parent_expires_at`. Code that constructs the struct
literally must set them; code that only reads `.vaid` is unaffected.

### Added — `chain_expiry_v1.json`, a predicate conformance vector

Two surfaces, byte-identical across Rust, Python and TypeScript: `expiry_containment`
pins the matcher (equality permitted, one second later refused, comparison by parsed
instant rather than by string, absent or unreadable fails closed) and `cases` pins the
walk (an expired root, an expired intermediate, a child outliving its parent, and two
positive controls). Every chain case states the instant its verdict is asserted at.

### Changed — `chain_v1.json` states its verification instant

The vector's three documents expired on 2026-06-05 and its verdict was asserted
against the wall clock, so from that date it was pinning `attenuated` over a chain
whose every ancestor was dead — and all three implementations agreed with it. It now
carries `expected.verification_instant`, which is normative. **No document in it
moved**: every per-hop digest and signature is unchanged, and only the top-level
contract digest, which covers the expectation, differs.

### Changed — BREAKING: the issuer seam takes an expiry ceiling

`issue_vaid_with_key` / `issueVaidWithKey` and `issue_vaid_with_lineage` /
`issueVaidWithLineage` take a `not_after` upper bound on the issued `expires_at`
(`None`/absent on the root path — a root has no parent to be contained by).
Third-party issuer implementations must add the parameter; in Rust and TypeScript
this is a compile error rather than a silent behaviour change.

### Added — `is_expired_at` / `Vaid::is_expired_at` / `isExpired(vaid, now)`

The standing predicate against a stated instant rather than the wall clock, so a
chain's verdict is reproducible (BACKLOG B9, on the verify side). `is_expired`
remains the wall-clock convenience.


## [0.7.0]

### Fixed — a verifier canonicalizes the member VALUES it was presented (BACKLOG B7)

ADR-0006 closed re-projection for unrecognised *members*. It stayed open for
recognised members whose **values** have more than one spelling, and the three
implementations disagreed on eight classes of document as a result. All eight now
return the same verdict and the same reason; the differential probe that found
them reports zero divergences across thirty-four inputs, and each class is pinned
by a case in `verdict_v1.json`.

Normative, in `docs/spec/encoding.md`: **E.1a** (values are canonicalized as
presented; absent and present-null are different documents; parse permissively and
verify strictly) and **E.7a** (a duplicate member name at any depth is not a
document). E.6's stated rationale was corrected — it claimed verifiers re-serialize
timestamps into the profile, which described one implementation and was never true
of the other two. E.6 binds **producers**; a non-conforming timestamp still
verifies, because the signature covers the bytes actually carried.

### Fixed — duplicate member names are refused (spec E.7a)

`serde` refused a repeated struct field while `json.loads` and `JSON.parse` kept
the last occurrence silently, so the same bytes were unparseable to one
implementation and authentic to two. All three now refuse, at any depth, scanning
the raw text — the only place the evidence survives, since every parser resolves
the collision before returning.

### Added — mint-side E.6 conformance gate

Asserts that a freshly minted document carries whole-second `Z` timestamps
(`docs/spec/encoding.md` E.6).

**This implementation was not affected** by the defect that prompted it — the
Rust mint emitted sub-second timestamps (BACKLOG B8) while this one formats the
profile explicitly at the point the timestamp becomes a string. The gate is added
here anyway, for the reason the roundtrip gate already gives for testing the
implementation that happened to be right: that is the one that silently
regresses, because nobody is watching it.

No behaviour change.

## [0.6.0]

### Fixed — a verifier canonicalizes the bytes it was PRESENTED (SECURITY / correctness)

**Rust only.** Python and TypeScript were already correct and are unchanged.

Rust `vaid-mint` returned **the wrong verdict** on a valid document. Given a
conforming VAID plus one additive extension field, signed by its issuer over the
bytes as presented:

| implementation | behaviour | verdict |
|---|---|---|
| Python | canonicalizes the raw dict | correct — verifies |
| TypeScript | spreads the object as received | correct — verifies |
| **Rust (before 0.6.0)** | **projects through the typed `Vaid`** | **wrong — rejects** |

`Vaid` is a typed struct and serde's default is to ignore unknown fields, so
deserializing discarded every member the struct did not name and
`canonical_vaid_signing_bytes` hashed what survived. **The digest was over a
document nobody sent.** It failed closed, so nothing was accepted that should not
have been — but the verdict was about different bytes.

Tolerant parsing is right for a consumer and wrong for a canonicalizer, whose
whole job is to reproduce the bytes the signer signed. One type served both needs
and the parsing need won silently.

**Fix** (ADR-0006): unrecognised members are captured and preserved, so
canonicalization covers the presented key set.

```rust
#[serde(flatten)]
unknown_fields: BTreeMap<String, serde_json::Value>,
```

Chosen over `deny_unknown_fields` because the standard's extension rule permits
additive fields, and a verifier that rejects every extension makes that rule
unusable. Rejecting remains a **conforming** choice — what is now forbidden is
silently dropping a member and reporting a verdict as though it had not been
there.

### Added — `roundtrip_v1.json`, a verify-only vector

Every other vector pins **one implementation's output for a given input**. This
one pins **a verdict over given bytes** — the only shape that catches
cross-implementation disagreement, because the defect appears only when one
implementation *mints* and another *verifies*.

Four cases, and it discriminates in **both** directions: a dropping
implementation fails the extension case as a false negative *and* wrongly accepts
the not-covered-by-the-signature case. Its own checks assert that, so it cannot
decay into cases every implementation passes regardless of behaviour.

Checked before writing it: across all five existing mint-side vectors, **zero
documents carry an unknown field**. The gap was structural, not an oversight.

### Breaking

An implementation relying on Rust silently dropping unknown members will now see
them in the digest. That reliance was on a defect. **Minted documents are
unchanged** — a document minted by this crate has an empty capture map and is
byte-identical to one minted by 0.5.0, and `mint_v1.json` still reproduces.

### Note

The same defect exists in the Solara substrate (`synthera-types`), which projects
through its own typed `Vaid`, and it is in production. Tracked separately; this
release is the normative statement that fix will cite.

## [0.5.0]

### Fixed — scope containment is segment-bounded (SECURITY)

**Bare prefix matching decided scope containment, so a sibling counted as a child.**

```
boundary  data.governance
resource  data.governance-secret     ->  CONTAINED (0.4.x)
                                     ->  NOT CONTAINED (0.5.0)
```

`data.governance-secret` shares a textual prefix with `data.governance` and nothing
else. No hierarchy relates them.

That predicate decides two things, and both are inside the conformance surface
(ADR-0001 §2): **mint-time attenuation**, and **third-party chain verification**
(ADR-0003). So a holder of a VAID scoped to `data.governance` could mint a child
scoped to `data.governance-secret`, and a conforming third-party verifier would
confirm that child as a legitimate attenuation of its parent. Privilege escalation
across a delegation boundary, and it verified.

**The new rule** (spec [`docs/spec/scope.md`](../../docs/spec/scope.md) S.3, ADR-0005):
an entry `P` contains a resource `R` iff `R == P`, or `P` ends with a separator and
`R` starts with `P`, or `R` starts with `P` followed by a separator. An empty
boundary list remains unrestricted.

**Separators are `/` and `.`, both always honoured, and now normative.** A scope
segment MUST NOT contain either — that constraint is what makes honouring both safe
rather than widening, and it is why the set is fixed by the specification instead of
being a deployment setting. A configurable set would break ADR-0003 outright: a third
party recomputing containment from a presented chain has only the documents, and
could not know which rule the mint applied.

### Breaking

Some delegations that succeeded under 0.4.x now fail. That is the fix presenting
itself. Concretely, a child scope is now rejected unless it sits at or below a
segment boundary of a parent scope.

**Nothing else changes.** The rule is *strictly narrower* — verified exhaustively
over a generated corpus, not asserted — so it denies cases the old rule allowed and
permits nothing the old rule denied:

- no previously-rejected delegation becomes possible;
- **no document bytes change** — containment is a predicate computed over a document
  and never appears inside one;
- **no existing frozen vector's verdict changes.** `chain_v1.json` was checked
  specifically, as the one vector whose verification runs containment: its scopes are
  properly dot-nested and both rules accept every hop. `mint_v1`, `mint_pop_v1` and
  `attestation_v1` are untouched and are not re-frozen.

### Added — `scope_v1.json`, the first vector to police the matcher

The matcher had no vector until now, and that is how bare prefix matching survived in
Rust, Python and TypeScript simultaneously: three mirrored ports of one wrong rule
agreed with each other perfectly, and nothing else was asking. Across all 23 scope
literals in the three test suites, every one was either equal or properly dot-nested
— the bug was not weakly tested, it was untested.

`scope_v1.json` carries **no digest and no signature**, because there are no bytes to
pin — it pins verdicts. It is byte-identical across all three packages (CI `cmp`s
them), it is registered in each packaged firewall, and its own checks assert that it
still disagrees with bare prefix matching in at least five places, so it cannot
quietly decay into cases both rules accept.

### Known limitation

The segment constraint is normative on producers and **not enforced** by the matcher
in this release (spec S.6). Enforcing it would reject documents 0.5.0 accepts, which
is a second breaking change; it is deferred to its own revision. No escaping
mechanism is defined for a literal separator inside a segment — encode it before it
reaches `scope_boundary`.

## [0.4.1]

### Fixed — the packaged firewall checked two of four vectors and printed PASS

`vaid-mint-conformance` is what the quickstart tells a consumer to run. In 0.4.0 it
named a fixed set of vectors — `mint_v1` and `mint_pop_v1` — so it verified neither
`chain_v1` nor `attestation_v1`, the two vectors 0.4.0 existed to ship, and printed
PASS regardless. **The artifact was correct; the check that vouched for it was not.**
A consumer-facing check that overstates what it verified is worse than no check,
because it is indistinguishable from coverage.

The firewall now **enumerates the vectors actually present in the installed
package** and dispatches through a filename → checker table, failing in BOTH
directions: a vector present with no checker is a blocker, and a checker whose
vector is absent is a blocker. It cannot verify a vector nobody has written a
checker for; what it guarantees is that such a vector cannot ship *quietly*.

The output now names every vector with its digest and states the count, so what was
actually checked is answerable from the output rather than from the source.

**No format change and no vector change:** every frozen vector is byte-identical to
0.4.0, and no public API moved.

## [0.4.0]

### Added — third-party end-to-end lineage verification (ADR-0003)

A third party holding only the issuer's kernel **public** key and the ancestor
documents a presenter supplies can verify a full delegation chain end to end. **No
format change:** no new field in the VAID document, no `sig_version` bump, no
`mint_v1.json` re-freeze.

- `PresentedBundle` — a new implementation of the existing `LineageResolver` over
  the documents a presenter supplies, so `assembleLineage`, cycle detection and the
  depth bound are reused rather than reimplemented.
- `verifyChain` — authenticate every document, pin each hop against the signed
  `parent_vaid`, fail closed on any gap, then check containment at every hop using
  the **mint-time** matchers, so verify-time cannot drift from the check that gated
  issuance.
- `ChainVerification` keeps its failure states apart. `Unverifiable` means
  attenuation could not be established — never that it was satisfied.

### Added — tenant containment at verification time

Checked at every hop as the qualified `(trust_domain, tenant_id)` pair, sharing
`tenantAttenuates` with `mintChild` so the two cannot drift. `tenant_id` alone is
not globally meaningful (ADR-0004), so bare equality would be correct today and
wrong the moment chains cross kernel keys.

`trust_domain` is issuer-stamped and inside the signed bytes, but **self-asserted**:
this is defence against operator error, not against a hostile issuer.

### Added — detached consent attestations and multi-key verification

Nothing in a VAID document proves the parent *consented* to a delegation. Under one
kernel key that is invisible and sound; across keys an issuer B can mint a document
naming issuer A's root `vaid_id` as `parent_vaid` and have it verify while A
delegated nothing.

- `ConsentAttestation` — a separate signed object over the same
  JCS → SHA-256 → Ed25519 discipline, with its own `att_version` independent of
  `sig_version`. Frozen as `attestation_v1.json`.
- `KernelKeyResolver` / `SingleKernelKey` / `KernelKeyMap` — per-document key
  selection by `kernel_key_thumbprint`. **Lands strictly behind consent:** a
  cross-key hop without a valid attestation is `Inauthentic`, never `Attenuated`.
- Time-bounded consent — `issued_at` and `expires_at`, `expires_at` **required with
  no default**, and a fifth verdict `ConsentExpired`. Expiry is exact; the opening
  edge tolerates `MINT_POP_FRESHNESS_SECS` of clock skew.
- `verifyChainAt` takes an explicit instant; `verifyChainWith` is the system-clock
  wrapper.

**A time bound is a mitigation, not withdrawal.** `expires_at` bounds how long stale
consent stays usable and does nothing about consent retracted inside its window.
Retraction needs durable revocation, and durable revocation does not exist in this
implementation. Consent is time-bounded, not revocable.

### Added — two frozen vectors, both additive

`chain_v1.json` pins the walk (assembled lineage order and verdict);
`attestation_v1.json` pins `att_version` 1. Neither re-freezes `mint_v1.json` or
`mint_pop_v1.json`, and `sig_version` is unchanged.

### Not changed

Document expiry is still not consulted by chain verification. An attestation may
outlive the parent VAID it delegates from.

## [0.3.0]

**The first release published to npm.**

Contents at publication, read from the published package rather than recalled: the
open, self-hostable reference mint — mint a root VAID and mint attenuated child
VAIDs with scope and capability containment — shipping `mint_v1.json` and
`mint_pop_v1.json`, plus the `vaid-mint-conformance` executable so a consumer with
only `npm install vaid-mint` can prove the mint they received reproduces those
vectors without a checkout.

Anything below this version in git predates publication to npm. The repository
history is the record for it; it is deliberately not reconstructed here, because
entries written from a diff after the fact produce a plausible history rather than a
recorded one.
