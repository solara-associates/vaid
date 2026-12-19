//! Packaged cross-language PoP conformance check — the firewall, shipped in the crate.
//!
//! Rust counterpart of `vaid_pop.conformance` (Python) and
//! `vaid-pop/src/bin/conformance.ts` (TypeScript). Those two ship an executable so a
//! consumer with only `pip install vaid-pop` / `npm install vaid-pop` can prove the
//! primitive they installed reproduces the frozen vectors byte-for-byte. Rust had no
//! equivalent: its gates were `#[test]`s under `tests/`, and `cargo test` needs a
//! checkout, so the only Rust answer was "clone our repository and trust that it is
//! the source your crate was built from". That is a strictly weaker claim than the
//! other two languages make, and this binary closes it:
//!
//! ```console
//! $ cargo install vaid-pop            # builds the binary from the crate you fetched
//! $ vaid-pop-conformance              # exit 0 = PASS, 1 = BLOCKER
//! ```
//!
//! The vectors ship inside the published `.crate` tarball. Because `cargo install`
//! compiles from that tarball, the bytes checked here are the bytes you received
//! from crates.io — not a copy in our repository, and not this comment. That is the
//! whole point of a firewall: it is only real if it runs against the artifact in
//! your hands.
//!
//! # It enumerates; it does not name a fixed set
//!
//! The vectors are embedded by `build.rs`, which scans `tests/vectors/` **at build
//! time** and emits one `include_str!` per file. This binary previously named two
//! literal paths, which is the same shape that let `chain_v1` and `attestation_v1`
//! ship unchecked in `vaid-mint` 0.4.0 — its firewall printed PASS having verified
//! neither of the vectors that release existed for. A third vector added here would
//! have gone the same way.
//!
//! So this fails in **both** directions:
//!
//! - a vector embedded in the crate with no entry in [`VECTOR_CHECKS`] is a BLOCKER;
//! - an entry in [`VECTOR_CHECKS`] whose vector is not embedded is a BLOCKER — a
//!   checker that quietly checks nothing is the same defect wearing the other hat;
//! - and no embedded vectors at all is a BLOCKER, because a firewall that checked
//!   nothing must never report PASS.
//!
//! It cannot verify a vector nobody has written a checker for; nothing can. What it
//! guarantees is that such a vector cannot ship *quietly*.
//!
//! WHAT IS AND IS NOT COVERED HERE. This crate is the signing *primitive*; the
//! request *signer* lives in `vaid-client`, which depends on this crate, so checking
//! the signer from here would invert the dependency. This binary therefore asserts
//! the primitive's contract — canonical digest, deterministic Ed25519 signature,
//! derived public key, and the completion-record vector including the `AssuranceTier`
//! enum-string drift guard. The signer path is asserted by
//! `cargo test -p vaid-client --test conformance`. Python's firewall covers both
//! because its signer ships in the same package; that is a packaging difference, not
//! a coverage gap in the standard.

use std::collections::BTreeSet;
use std::process::ExitCode;

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value;

use vaid_pop::request_auth::RequestAuthPayload;
use vaid_pop::rfc9421::{
    self, content_digest_sha256, signature_base, RequestContext, SignatureParams,
};
use vaid_pop::request_completion::{AssuranceTier, CompletionRecord};
use vaid_pop::vaid_pop::canonical_request_signing_bytes;

// Vendored copies, byte-identical to every other language's (a CI `cmp` enforces
// that). They ship in the crate so this runs with no checkout and no network, and
// are enumerated at build time rather than named here — see the module docs.
include!(concat!(env!("OUT_DIR"), "/embedded_vectors.rs"));

/// A cross-language byte-identity divergence — a hard BLOCKER, never ship-anyway.
#[derive(Debug)]
struct ConformanceError(String);

impl std::fmt::Display for ConformanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

type Check = Result<(), ConformanceError>;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("vector hex is well-formed"))
        .collect()
}

fn base64_standard(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.encode(bytes)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.decode(s).ok()
}

fn assert_hex(label: &str, got: &str, want: &str) -> Check {
    if got != want {
        return Err(ConformanceError(format!(
            "{label} diverged from the frozen vector — BLOCKER\n  got    = {got}\n  vector = {want}"
        )));
    }
    Ok(())
}

fn parse(label: &str, json: &str) -> Result<Value, ConformanceError> {
    serde_json::from_str(json)
        .map_err(|e| ConformanceError(format!("{label} vector does not parse — BLOCKER: {e}")))
}

fn seed_keypair(v: &Value) -> Result<Ed25519KeyPair, ConformanceError> {
    let seed = unhex(
        v["ed25519"]["private_key_seed_hex"]
            .as_str()
            .ok_or_else(|| ConformanceError("vector missing ed25519 seed — BLOCKER".into()))?,
    );
    Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|e| ConformanceError(format!("frozen seed is not a valid key — BLOCKER: {e}")))
}

/// JCS + SHA-256 over the REAL camelCase `RequestAuthPayload` reproduces the frozen
/// digest. Deserializing into the actual struct (rather than hashing the raw JSON)
/// is deliberate: it proves the field names and encodings this crate serializes are
/// the ones the vector froze, which is where cross-language drift actually happens.
fn check_operator_digest(v: &Value) -> Check {
    let payload: RequestAuthPayload = serde_json::from_value(v["input"].clone()).map_err(|e| {
        ConformanceError(format!(
            "vector input does not deserialize into a real RequestAuthPayload — BLOCKER: {e}"
        ))
    })?;
    let digest = canonical_request_signing_bytes(&payload);
    if digest.len() != 32 {
        return Err(ConformanceError(format!(
            "digest is {} bytes, expected 32 — BLOCKER",
            digest.len()
        )));
    }
    assert_hex(
        "operator canonical digest",
        &to_hex(&digest),
        v["digest_sha256_hex"].as_str().unwrap_or_default(),
    )
}

/// From the frozen seed, derive the same public key and the same deterministic
/// signature, then verify it. Ed25519 is deterministic (RFC 8032), so a divergence
/// here is a real contract break and never flakiness.
fn check_operator_signature(v: &Value) -> Check {
    let kp = seed_keypair(v)?;
    assert_hex(
        "operator public key",
        &to_hex(kp.public_key().as_ref()),
        v["ed25519"]["public_key_hex"].as_str().unwrap_or_default(),
    )?;
    let payload: RequestAuthPayload = serde_json::from_value(v["input"].clone())
        .map_err(|e| ConformanceError(format!("vector input invalid — BLOCKER: {e}")))?;
    let digest = canonical_request_signing_bytes(&payload);
    let sig = kp.sign(&digest);
    assert_hex(
        "operator signature",
        &to_hex(sig.as_ref()),
        v["ed25519"]["signature_hex"].as_str().unwrap_or_default(),
    )
}

/// The completion-record vector: same digest/signature discipline over a real
/// `CompletionRecord`.
fn check_completion(v: &Value) -> Check {
    let rec: CompletionRecord = serde_json::from_value(v["input"].clone()).map_err(|e| {
        ConformanceError(format!(
            "vector input does not deserialize into a real CompletionRecord — BLOCKER: {e}"
        ))
    })?;
    let digest = canonical_request_signing_bytes(&rec);
    assert_hex(
        "completion digest",
        &to_hex(&digest),
        v["digest_sha256_hex"].as_str().unwrap_or_default(),
    )?;
    let kp = seed_keypair(v)?;
    let sig = kp.sign(&digest);
    assert_hex(
        "completion signature",
        &to_hex(sig.as_ref()),
        v["ed25519"]["signature_hex"].as_str().unwrap_or_default(),
    )
}

/// THE ENUM DRIFT GUARD: every `AssuranceTier` must serialize to exactly the frozen
/// string, in order. Enum strings travel inside signed bytes, so a rename that looks
/// cosmetic in one language silently breaks byte-identity with the other two.
fn check_assurance_tiers(v: &Value) -> Check {
    let frozen: Vec<String> = v["assurance_tier_strings"]
        .as_array()
        .ok_or_else(|| ConformanceError("vector missing assurance_tier_strings — BLOCKER".into()))?
        .iter()
        .map(|s| s.as_str().unwrap_or_default().to_string())
        .collect();
    let serialized: Vec<String> = [
        AssuranceTier::SelfReported,
        AssuranceTier::CounterSigned,
        AssuranceTier::ThirdPartyAttested,
    ]
    .iter()
    .map(|t| {
        serde_json::to_value(t)
            .ok()
            .and_then(|x| x.as_str().map(str::to_string))
            .unwrap_or_default()
    })
    .collect();
    if serialized != frozen {
        return Err(ConformanceError(format!(
            "AssuranceTier strings diverged from the frozen vector — BLOCKER\n  got    = {serialized:?}\n  vector = {frozen:?}"
        )));
    }
    Ok(())
}


// ── RFC 9421 request-signing vector ──────────────────────────────────────────

/// Rebuild one case's [`RequestContext`] and [`SignatureParams`] from the vector.
fn rfc9421_case(case: &Value) -> Result<(Vec<String>, RequestContext, SignatureParams), ConformanceError> {
    let components: Vec<String> = case["covered_components"]
        .as_array()
        .ok_or_else(|| ConformanceError("case missing covered_components — BLOCKER".into()))?
        .iter()
        .map(|c| c.as_str().unwrap_or_default().to_string())
        .collect();

    let req = &case["request"];
    let mut ctx = RequestContext::new(
        req["method"].as_str().unwrap_or_default(),
        req["authority"].as_str().unwrap_or_default(),
        req["path"].as_str().unwrap_or_default(),
        // `null` and `""` are DIFFERENT messages under §2.2.7; as_str() on null
        // yields None, which is the absent-query case the vector means.
        req["query"].as_str().map(str::to_string),
    );
    for pair in req["headers"].as_array().into_iter().flatten() {
        let name = pair[0].as_str().unwrap_or_default();
        let value = pair[1].as_str().unwrap_or_default();
        ctx = ctx.with_header(name, value);
    }

    let p = &case["signature_params"];
    let params = SignatureParams {
        created: p["created"]
            .as_i64()
            .ok_or_else(|| ConformanceError("case missing created — BLOCKER".into()))?,
        nonce: p["nonce"].as_str().map(str::to_string),
        keyid: p["keyid"].as_str().map(str::to_string),
        alg: p["alg"].as_str().map(str::to_string),
    };
    Ok((components, ctx, params))
}

/// THE SIGNATURE BASE, byte for byte, for every case.
///
/// Checked separately from the signature and BEFORE it, because a signature
/// mismatch names no cause: it cannot distinguish a wrong `@query` rule from a
/// wrong parameter order from a wrong key. A base-string diff names the line.
fn check_rfc9421_bases(v: &Value) -> Check {
    let cases = v["cases"]
        .as_object()
        .ok_or_else(|| ConformanceError("vector has no cases — BLOCKER".into()))?;
    if cases.is_empty() {
        return Err(ConformanceError("vector has zero cases — BLOCKER".into()));
    }
    for (name, case) in cases {
        let (components, ctx, params) = rfc9421_case(case)?;
        let refs: Vec<&str> = components.iter().map(String::as_str).collect();
        let got = signature_base(&refs, &ctx, &params)
            .map_err(|e| ConformanceError(format!("{name}: no signature base — BLOCKER: {e}")))?;
        let want = case["signature_base"].as_str().unwrap_or_default();
        if got != want {
            return Err(ConformanceError(format!(
                "{name}: signature base diverged from the frozen vector — BLOCKER\n  got    = {got:?}\n  vector = {want:?}"
            )));
        }
    }
    Ok(())
}

/// The deterministic Ed25519 signature over each base, from the case's own seed.
///
/// For `rfc9421_appendix_b26` the expected bytes are the RFC's own, so this is
/// the one check here that measures us against the standard rather than against
/// our own encoder.
fn check_rfc9421_signatures(v: &Value) -> Check {
    let cases = v["cases"]
        .as_object()
        .ok_or_else(|| ConformanceError("vector has no cases — BLOCKER".into()))?;
    let mut saw_appendix = false;
    for (name, case) in cases {
        let (components, ctx, params) = rfc9421_case(case)?;
        let refs: Vec<&str> = components.iter().map(String::as_str).collect();
        let seed = unhex(
            case["ed25519"]["private_key_seed_hex"]
                .as_str()
                .ok_or_else(|| ConformanceError(format!("{name}: no seed — BLOCKER")))?,
        );
        let want_pub = case["ed25519"]["public_key_hex"].as_str().unwrap_or_default();
        let kp = Ed25519KeyPair::from_seed_and_public_key(&seed, &unhex(want_pub)).map_err(|e| {
            ConformanceError(format!(
                "{name}: frozen seed and public key disagree — BLOCKER: {e}"
            ))
        })?;
        assert_hex(
            &format!("{name} public key"),
            &to_hex(kp.public_key().as_ref()),
            want_pub,
        )?;

        let base = signature_base(&refs, &ctx, &params)
            .map_err(|e| ConformanceError(format!("{name}: no signature base — BLOCKER: {e}")))?;
        // Over the base ITSELF. Pre-hashing produces a valid signature over the
        // wrong bytes; that is the whole reason this vector exists.
        let sig = kp.sign(base.as_bytes());

        if let Some(want_hex) = case["ed25519"]["signature_hex"].as_str() {
            assert_hex(&format!("{name} signature"), &to_hex(sig.as_ref()), want_hex)?;
        } else if let Some(want_b64) = case["ed25519"]["signature_b64"].as_str() {
            saw_appendix = true;
            let got_b64 = base64_standard(sig.as_ref());
            if got_b64 != want_b64 {
                return Err(ConformanceError(format!(
                    "{name}: signature diverged from the RFC's own bytes — BLOCKER\n  got    = {got_b64}\n  vector = {want_b64}"
                )));
            }
        } else {
            return Err(ConformanceError(format!(
                "{name}: case carries no expected signature — BLOCKER"
            )));
        }
    }
    if !saw_appendix {
        // A vector that lost its external anchor still passes every self-check,
        // which is exactly the state in which a drift from RFC 9421 goes unseen.
        return Err(ConformanceError(
            "no case carried the RFC 9421 appendix signature — the vector's only external \
             anchor is gone — BLOCKER"
                .into(),
        ));
    }
    Ok(())
}

/// RFC 9530 `Content-Digest` agrees with the body each case carries.
fn check_rfc9421_content_digest(v: &Value) -> Check {
    let cases = v["cases"]
        .as_object()
        .ok_or_else(|| ConformanceError("vector has no cases — BLOCKER".into()))?;
    for (name, case) in cases {
        let req = &case["request"];
        let body: Vec<u8> = if let Some(b64) = req["body_b64"].as_str() {
            base64_decode(b64).ok_or_else(|| {
                ConformanceError(format!("{name}: body_b64 does not decode — BLOCKER"))
            })?
        } else if let Some(utf8) = req["body_utf8"].as_str() {
            utf8.as_bytes().to_vec()
        } else {
            continue;
        };
        let declared = req["headers"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p[0].as_str() == Some(rfc9421::HEADER_CONTENT_DIGEST))
            .and_then(|p| p[1].as_str());
        if let Some(declared) = declared {
            let computed = content_digest_sha256(&body);
            if declared != computed {
                return Err(ConformanceError(format!(
                    "{name}: Content-Digest does not match the case's own body — BLOCKER\n  header   = {declared}\n  computed = {computed}"
                )));
            }
        }
    }
    Ok(())
}

/// One vector's filename paired with the checks that say what it means.
type VectorCheck = (&'static str, &'static [fn(&Value) -> Check]);

/// Every vector this firewall knows how to check, by filename.
///
/// The embedded set is enumerated by `build.rs`; this table says what each one
/// means. A vector in one and not the other is a BLOCKER, both ways — see [`run`].
const VECTOR_CHECKS: &[VectorCheck] = &[
    (
        "operator_pop_v1.json",
        &[check_operator_digest, check_operator_signature],
    ),
    (
        "completion_v1.json",
        &[check_completion, check_assurance_tiers],
    ),
    (
        "request_sig_rfc9421_v1.json",
        &[
            check_rfc9421_bases,
            check_rfc9421_signatures,
            check_rfc9421_content_digest,
        ],
    ),
];

/// Run every check against every embedded vector, returning `(name, digest)` pairs.
fn run() -> Result<Vec<(String, String)>, ConformanceError> {
    let embedded: BTreeSet<&str> = EMBEDDED_VECTORS.iter().map(|(n, _)| *n).collect();
    let known: BTreeSet<&str> = VECTOR_CHECKS.iter().map(|(n, _)| *n).collect();

    // A firewall that checked nothing must never report PASS.
    if embedded.is_empty() {
        return Err(ConformanceError(
            "no conformance vectors are embedded in this build — the crate was built \
             without tests/vectors/, so this binary can vouch for nothing"
                .into(),
        ));
    }

    let unchecked: Vec<&str> = embedded.difference(&known).copied().collect();
    if !unchecked.is_empty() {
        return Err(ConformanceError(format!(
            "vector(s) ship in this crate but no firewall check covers them: {} — add a \
             checker to VECTOR_CHECKS. A shipped-but-unchecked vector makes a PASS mean \
             less than it appears to.",
            unchecked.join(", ")
        )));
    }

    let missing: Vec<&str> = known.difference(&embedded).copied().collect();
    if !missing.is_empty() {
        return Err(ConformanceError(format!(
            "firewall expects vector(s) that are not in this crate: {} — the packaging \
             dropped them, or the check is stale.",
            missing.join(", ")
        )));
    }

    let mut checked = Vec::new();
    for (name, json) in EMBEDDED_VECTORS {
        let value = parse(name, json)?;
        let checks = VECTOR_CHECKS
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, c)| *c)
            .expect("membership proved above");
        for check in checks {
            check(&value)?;
        }
        checked.push((
            (*name).to_string(),
            value["digest_sha256_hex"]
                .as_str()
                .unwrap_or("(no digest)")
                .to_string(),
        ));
    }
    checked.sort();
    Ok(checked)
}

fn main() -> ExitCode {
    match run() {
        Err(e) => {
            // Report on stderr so a mismatch is visible even when stdout is piped,
            // and exit non-zero so CI and `set -e` scripts stop.
            eprintln!("CROSS-LANGUAGE PoP FIREWALL: MISMATCH — BLOCKER\n{e}");
            ExitCode::FAILURE
        }
        Ok(checked) => {
            println!(
                "CROSS-LANGUAGE PoP FIREWALL: PASS — installed signer == {} frozen \
                 vector(s), byte-for-byte",
                checked.len()
            );
            // Every vector named with its digest. The COUNT is the point: a release
            // that adds a vector visibly adds a line here, so "did the firewall look
            // at the thing this release was about" is answerable from the output.
            for (name, digest) in &checked {
                println!("  {name:22} {digest}");
            }
            ExitCode::SUCCESS
        }
    }
}
