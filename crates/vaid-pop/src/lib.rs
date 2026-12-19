//! # vaid-pop
//!
//! The proof-of-possession (PoP) signing primitive: the minimal, self-contained
//! surface an external client needs to authenticate a VAID-bound request. It
//! carries the canonicalization primitive, the per-request payload, the VAID
//! identity newtypes, and the operator-signing port, and nothing else.
//!
//! ## Contents
//!
//! - [`rfc9421`] — **the request-signing scheme as of 0.3.0**: RFC 9421 HTTP
//!   Message Signatures with RFC 9530 `Content-Digest`, Ed25519 over the
//!   signature base itself. Asserted against RFC 9421 Appendix B.2.6's own
//!   published signature bytes.
//! - [`vaid_pop`] — the canonical signing primitive: RFC 8785 (JCS) → SHA-256 →
//!   pure Ed25519 over the 32-byte digest. One implementation, so a signer and a
//!   conforming verifier derive identical bytes by construction. **Retained for
//!   VAID minting and completion records, which are separate schemes; it is no
//!   longer the per-request scheme.**
//! - [`request_auth`] — [`request_auth::RequestAuthPayload`]: the exact camelCase
//!   payload a holder signs per request, plus the `x-synthera-*` header names.
//! - [`request_completion`] — [`request_completion::CompletionRecord`]: a signed
//!   statement that a VAID-authorized action finished (status + result hash),
//!   over the same pipeline. Self-signed declared metadata — see its docs for the
//!   [`request_completion::AssuranceTier`] "declared, not proven" caveat.
//! - [`VaidId`] / [`TenantId`] — the VAID identity newtypes the payload binds.
//! - [`ports::OperatorSigningPort`] — the signing port for keys held in external
//!   custody (sign the digest without the private key leaving its keystore), with
//!   its own minimal [`OperatorSigningError`].

pub mod identity;
pub mod ports;
pub mod rfc9421;
pub mod request_auth;
pub mod request_completion;
pub mod vaid_pop;

pub use identity::{TenantId, VaidId};
pub use ports::{OperatorSigningError, OperatorSigningPort};
pub use request_completion::{AssuranceTier, CompletionRecord};
