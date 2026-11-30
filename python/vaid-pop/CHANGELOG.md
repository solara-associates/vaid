# Changelog

All notable changes to the Python `vaid-pop` package are documented here. This
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This package is a **separate, hand-written Python implementation — not a build or
mirror of the Rust crate or the npm package**. All three are versioned
independently and their numbers legitimately diverge; a shared version number is a
coincidence, not a guarantee. Byte-identity between the three is asserted by the
frozen conformance vectors, never by the version number.

## [0.3.0]

### Added — RFC 9421 is now the per-request signing scheme

- **`vaid_pop.rfc9421`**: RFC 9421 HTTP Message Signatures with RFC 9530
  `Content-Digest`, Ed25519. Mirrors `crates/vaid-pop/src/rfc9421.rs` rule for
  rule; the two are held in agreement by the vector, not by review.
- **`vectors/request_sig_rfc9421_v1.json`** (byte-identical to the Rust and
  TypeScript copies, enforced by a CI `cmp`), with three firewall checks. One
  case is **RFC 9421 Appendix B.2.6** — the standard's own published signature
  bytes over its own key — so this package is now measured against RFC 9421 and
  not only against itself.
- The firewall's PASS line now names the RFC 9421 cases it checked. A PASS that
  is silent about a vector invites the reader to assume it was not checked.

### Why this is 0.3.0 and not 0.2.1

The Python API is purely additive. The **wire format** a signer built on it
produces is not, and a consumer must opt into a new request scheme rather than
drift onto it.

### Not changed

`vaid_pop.signer` and its JCS->SHA-256->Ed25519 pipeline. **VAID minting and
completion records are separate schemes and still use it**; `operator_pop_v1`
and `completion_v1` are untouched and still pass, as the control proving so.

### The one trap worth reading first

RFC 9421 with `alg="ed25519"` signs **the signature base string itself**, with
no pre-hash. Signing `SHA-256(base)`, as `signer.py` does for its own payloads,
produces a perfectly valid Ed25519 signature over the wrong bytes — a failure
indistinguishable from a wrong key.

## [0.2.0]

### Added — public-key-only verification

`verify_signed_payload` joins the public API. A holder of the signer's **public**
key can check a proof-of-possession offline — no service, no private key, no issuer
instance. This is the property the standard's positioning rests on, and until this
release the Python package could produce a PoP but not check one.

`tests/test_verify.py` covers it.

### Fixed

- Packaging: the `Author` metadata field was empty on PyPI. PEP 621 routes any
  author entry carrying an email entirely into `Author-email`, leaving `Author`
  unpopulated, so a name-only entry is needed alongside the one with the address.

## [0.1.0]

Initial release: the canonical Python proof-of-possession request signer.

Read from the package as published rather than described from memory, it exposes
`RequestSigner`, `canonical_request_signing_bytes`, `build_request_auth_payload`,
`utc_whole_second_rfc3339`, the completion-record pair `AssuranceTier` and
`build_completion_record`, and the four wire header constants (`HEADER_VAID`,
`HEADER_TIMESTAMP`, `HEADER_NONCE`, `HEADER_SIGNATURE`).

The signing primitive is RFC 8785 (JCS) → SHA-256 → Ed25519, byte-identical to the
Rust and TypeScript implementations against the frozen vectors.
