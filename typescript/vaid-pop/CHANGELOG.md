# Changelog

All notable changes to the npm `vaid-pop` package are documented here. This project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This package is a **separate, hand-written TypeScript implementation — not a build
or mirror of the Rust crate or the Python package**. All three are versioned
independently and their numbers legitimately diverge; a shared version number is a
coincidence, not a guarantee. Byte-identity between the three is asserted by the
frozen conformance vectors, never by the version number.

## [0.7.0]

### Added — RFC 9421 is now the per-request signing scheme

- **`rfc9421`**: RFC 9421 HTTP Message Signatures with RFC 9530
  `Content-Digest`, Ed25519. Mirrors `crates/vaid-pop/src/rfc9421.rs` rule for
  rule; the two are held in agreement by the vector, not by review.
- **`contentDigestSha256` / `verifyContentDigest`.** The s941 supply-chain gate
  passed `http-message-signatures` (dhensby) 1.1.1 for TypeScript with exactly
  one caveat: it has **no Content-Digest support at all** — it covers a
  `content-digest` header the caller supplies but neither computes nor validates
  one. Without these helpers a partner's body digest would be three lines of
  their own `crypto` code, which is precisely the kind of encoding step that
  diverges silently. Closed here with a vector case behind it, rather than in
  prose in a handover document.
- **`vectors/request_sig_rfc9421_v1.json`** (byte-identical to the Rust and
  Python copies, enforced by a CI `cmp`), with three firewall checks. One case
  is **RFC 9421 Appendix B.2.6** — the standard's own published signature bytes
  over its own key. The firewall treats the ABSENCE of that case as a BLOCKER:
  a vector that lost its external anchor still passes every self-check, which is
  exactly when a drift goes unseen.
- The firewall's PASS line now names the RFC 9421 cases it checked.

### Why 0.7.0, and not 0.4.0 as first proposed

This is a breaking wire-format change and must be a version a consumer opts
into. Choosing WHICH version took two attempts, and the reason is worth
recording because it is not guessable from the manifest.

`0.4.0` was the obvious next minor after `0.3.1`. It is **unusable**. This
repository carries LEGACY UNSCOPED npm tags — `npm-v0.3.0`, `npm-v0.4.0`,
`npm-v0.4.1`, `npm-v0.5.0`, `npm-v0.6.0` — from before each npm package had
its own scoped tag, and `scripts/verify-package-versions.mjs` lists
`npm/vaid-pop` among the packages whose bare tags resolve (because `npm-v0.3.0`
genuinely WAS a joint vaid-pop/vaid-mint/vaid-client release, and its tag
message says so). `npm-v0.4.0` through `npm-v0.6.0`, by that same file's
documentation, are **vaid-mint-only** bumps.

So publishing npm `vaid-pop` at any of 0.4.0, 0.4.1, 0.5.0 or 0.6.0 produces a
package whose "release tag" resolves to a commit that bumped a DIFFERENT
package — and registry-parity reports it as *"TAGGED as released but NOT on the
registry — the release half-happened"*. Not a false positive: the tag really
does exist and really does not describe this release.

`0.7.0` is the first minor above every legacy bare tag, so it is shadowed by
nothing. It is a larger jump than the change warrants and that is the lesser
cost; the alternative was editing a verification script to accommodate a
version number.

The three packages are versioned independently and their numbers legitimately
diverge — Rust and Python took 0.3.0 for this same change. Byte-identity is
asserted by the frozen vectors, never by the version number.

### Not changed

`vaidPop.ts` and its JCS->SHA-256->Ed25519 pipeline. **VAID minting and
completion records are separate schemes and still use it**; `operator_pop_v1`
and `completion_v1` are untouched and still pass, as the control proving so.

### The one trap worth reading first

RFC 9421 with `alg="ed25519"` signs **the signature base string itself**, with
no pre-hash. Signing `SHA-256(base)`, as `vaidPop.ts` does for its own
payloads, produces a perfectly valid Ed25519 signature over the wrong bytes — a
failure indistinguishable from a wrong key.

## [0.3.1]

No code changes. This release exists to publish once through npm trusted
publishing — the 0.3.0 release above predates the trusted publisher being
configured on this package and used a classic npm token instead. `0.3.1` is the
first `vaid-pop` publish carrying automatic npm provenance (a signed attestation
binding the published tarball to the workflow, repository and commit that built
it — see `.github/workflows/release.yml`), and the publish itself is what
confirms the trusted publisher configured on npmjs.com for this package actually
works, which until now had been configured but never exercised.

## [0.3.0]

**The first release published to npm**, and the only one to date.

The package sat at `0.2.0` in the repository before this and was never published at
that version — `0.3.0` is where it entered the registry. The tree records the
version numbers but not the reasoning for starting there, so no rationale is
offered here; `git log typescript/vaid-pop/package.json` is the record.

Contents at publication, read from the published package rather than recalled: the
VAID proof-of-possession signing primitive — RFC 8785 (JCS) → SHA-256 → Ed25519,
byte-identical to the Rust and Python implementations against the frozen vectors —
plus the `vaid-pop-conformance` executable, so a consumer with only
`npm install vaid-pop` can prove the primitive they received reproduces those
vectors without a checkout.
