//! RFC 9421 HTTP Message Signatures, with RFC 9530 `Content-Digest`, Ed25519.
//!
//! This is the **replacement** for the custom JCS→SHA-256→Ed25519 request
//! scheme in [`crate::vaid_pop`], not an alternative to it. It lives in this
//! leaf crate for the same reason that one does: the leaf is the single home of
//! canonicalization, so a signer and a conforming verifier derive identical
//! bytes by construction rather than by agreement between two copies.
//!
//! ## The one behavioural difference that matters
//!
//! The custom scheme signs `SHA-256(JCS(payload))` — a 32-byte digest — with
//! pure Ed25519. **RFC 9421 with `alg="ed25519"` signs the signature base
//! string itself**, with no pre-hash: Ed25519 is already a hash-then-sign
//! construction internally (SHA-512 over the message), so pre-hashing produces
//! a perfectly valid Ed25519 signature over the wrong bytes. That failure is
//! indistinguishable from a wrong key and has no diagnostic signal.
//!
//! The RFC's own Appendix B.2.6 vector is what makes that detectable here, and
//! it is asserted in this module's tests against the RFC's published signature
//! bytes — not against our own encoder's output. A vector minted by the
//! implementation it verifies proves no format agreement.
//!
//! ## What is deliberately hand-written, and why
//!
//! The RFC 8941 structured-field surface this needs is a String Item, an Inner
//! List, and Integer/String parameters — the subset serialized in §2.5's
//! `signature-base` ABNF and nothing more. It is written out here rather than
//! taken from a dependency because the s941 supply-chain gate assessed the four
//! *partner* languages and explicitly did not assess a Rust RFC 9421 library;
//! adding an unvetted dependency to the estate's most security-critical
//! primitive to avoid ~60 lines of serialization is the wrong trade. The
//! partner SDKs do take vetted libraries, and the frozen cross-language vector
//! is what holds them in agreement with this.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};

/// Signature algorithm label this module implements. The only one.
pub const ALG_ED25519: &str = "ed25519";

/// `Signature-Input` header name (RFC 9421 §4.1).
pub const HEADER_SIGNATURE_INPUT: &str = "signature-input";
/// `Signature` header name (RFC 9421 §4.2).
pub const HEADER_SIGNATURE: &str = "signature";
/// `Content-Digest` header name (RFC 9530 §2).
pub const HEADER_CONTENT_DIGEST: &str = "content-digest";

/// Derived component: the request method (§2.2.1).
pub const C_METHOD: &str = "@method";
/// Derived component: the request authority (§2.2.3).
pub const C_AUTHORITY: &str = "@authority";
/// Derived component: the absolute path (§2.2.6).
pub const C_PATH: &str = "@path";
/// Derived component: the query string including its leading `?` (§2.2.7).
pub const C_QUERY: &str = "@query";

/// The SYNTHERA covered-component set, in signing order (ADR-0046 §3).
///
/// Named here, in the leaf, so the substrate verifier, the client signer and
/// every test harness refer to ONE list. A second spelling of it elsewhere
/// would be a covered set that can drift from the one actually verified.
pub const SYNTHERA_COMPONENTS: &[&str] = &[
    C_METHOD,
    C_AUTHORITY,
    C_PATH,
    C_QUERY,
    HEADER_CONTENT_DIGEST,
    "x-synthera-vaid",
    "x-synthera-tenant",
];

/// Anything that prevents a signature base from being produced. Every one of
/// these fails the algorithm immediately and outputs no base, as §2.5 requires:
/// a partial base must never be signed or verified.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Rfc9421Error {
    /// §2.5 step 2.1 — the same component identifier appears twice.
    #[error("component identifier {0:?} appears more than once in the covered components")]
    DuplicateComponent(String),
    /// A covered component names a header the message does not carry. Signing
    /// or verifying over an absent field would otherwise silently cover `""`.
    #[error("covered component {0:?} names a field that is not present on the message")]
    MissingField(String),
    /// A derived component this module does not implement (`@target-uri`,
    /// `@scheme`, `@request-target`, `@status`, or a typo).
    #[error("unsupported derived component {0:?}")]
    UnsupportedComponent(String),
    /// A component name, keyid or nonce that cannot appear in an RFC 8941
    /// sf-string (non-ASCII, or a control character).
    #[error("value for {0} is not representable as an RFC 8941 sf-string")]
    NotSerializable(&'static str),
    /// The caller passed a path that is not in RFC 3986 normal form. We refuse
    /// rather than normalize it for them — see [`normalise_path`].
    #[error("path {presented:?} is not in normal form; its normal form is {normal:?}")]
    PathNotNormalForm { presented: String, normal: String },
}

/// The RFC 9421 signature parameters this module emits, in the order it emits
/// them: `created`, `keyid`, `alg`, `nonce`.
///
/// **The order is wire-visible and therefore frozen.** The parameters are
/// serialized into the `@signature-params` line, which is signed, so
/// reordering them changes every signature.
///
/// ─── WHY THIS ORDER, AND NOT THE ONE THE PROPOSAL DREW ──────────────────────
/// RFC 9421 does not mandate an order, so the deciding criterion is
/// interoperability with the libraries a partner will actually use. Measured,
/// not assumed:
///
/// - **Python `http-message-signatures` (pyauth) 3.0.0 emits exactly this
///   order and gives the caller no way to change it.**
/// - TypeScript `http-message-signatures` (dhensby) 1.1.1 takes the order as
///   an explicit `params` list, so it can emit any order asked of it.
///
/// One library is fixed and the other is flexible, so the fixed one decides.
/// #260 §3.3 drew `created;nonce;keyid;alg` illustratively; signing in that
/// order would mean no partner could use the recommended Python library
/// without reaching inside it, which would defeat the entire reason for
/// adopting a standard. The published order was checked against the library
/// and reproduces its signature **byte for byte**.
///
/// All four are `Option` and absent ones emit nothing at all — that is what
/// lets this same code reproduce RFC 9421 Appendix B.2.6, whose vector carries
/// `created` and `keyid` and neither `alg` nor `nonce`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureParams {
    /// `created` — an integer UNIX timestamp (§2.3). Replaces the custom
    /// scheme's whole-second RFC 3339 string, and with it the chrono
    /// parse/re-serialise round-trip hazard that string existed to survive.
    pub created: i64,
    /// `keyid` — the presented VAID's id.
    pub keyid: Option<String>,
    /// `alg` — `"ed25519"`, or absent where the verifier derives it from the
    /// key (as Appendix B.2.6 does).
    pub alg: Option<String>,
    /// `nonce` — our per-request replay nonce. Covered by the signature, so
    /// every nonce the substrate records is one the holder demonstrably signed.
    pub nonce: Option<String>,
}

impl SignatureParams {
    /// The parameter set a SYNTHERA request carries: all four, `alg` fixed.
    pub fn synthera(created: i64, nonce: impl Into<String>, keyid: impl Into<String>) -> Self {
        Self {
            created,
            keyid: Some(keyid.into()),
            alg: Some(ALG_ED25519.to_string()),
            nonce: Some(nonce.into()),
        }
    }
}

/// The parts of a request the derived components are read from.
///
/// `headers` holds **lowercased** field names. Multiple instances of one field
/// are combined per §2.1: each value trimmed, then joined with `", "`.
#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    /// The method, used verbatim — §2.2.1 performs no case transformation.
    pub method: String,
    /// The authority, normalized per RFC 9110 §4.2.3 (lowercase host, default
    /// port omitted). [`RequestContext::new`] does not normalize it for you.
    pub authority: String,
    /// The absolute path, with no query and no trailing `?`.
    pub path: String,
    /// The query string **without** its leading `?`. `None` and `Some("")` are
    /// different messages and produce different component values.
    pub query: Option<String>,
    /// Lowercased field name → one field value per instance, in message order.
    pub headers: Vec<(String, String)>,
}

impl RequestContext {
    /// A request context with no headers.
    pub fn new(
        method: impl Into<String>,
        authority: impl Into<String>,
        path: impl Into<String>,
        query: Option<String>,
    ) -> Self {
        Self {
            method: method.into(),
            authority: authority.into(),
            path: path.into(),
            query,
            headers: Vec::new(),
        }
    }

    /// Add one field instance. Call it twice for a field sent twice.
    pub fn with_header(mut self, name: impl AsRef<str>, value: impl Into<String>) -> Self {
        self.headers
            .push((name.as_ref().to_ascii_lowercase(), value.into()));
        self
    }

    /// The §2.1 component value for a field: every instance, each trimmed of
    /// leading and trailing whitespace, joined with a comma and a single space.
    /// `None` when the message carries no instance of the field at all — which
    /// is an error for a covered component, never an empty string.
    fn field_value(&self, name: &str) -> Option<String> {
        let mut parts = self
            .headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.trim())
            .peekable();
        parts.peek()?;
        Some(parts.collect::<Vec<_>>().join(", "))
    }
}

/// RFC 3986 §6.2.2 syntax-based normal form of a path, for `@path` (§2.2.6).
///
/// Two things this does **not** do, both deliberate:
///
/// - **It does not percent-decode.** §2.2.6 takes path components "before
///   decoding any percent-encoded octets", under the simple string comparison
///   rules of RFC 3986 §6.2.1. Decoding here would make `%2F` and `/` the same
///   covered value, which they are not.
/// - **It does not collapse `//`.** An empty path segment is significant in RFC
///   3986. GCP's external ALB *does* collapse it, which is a property of that
///   hop and is recorded as such; a signer that pre-collapsed to match it would
///   hand the caller a signature over a path they did not ask for.
///
/// What it does: removes `.` and `..` segments per §5.2.4, and maps an empty
/// path to `/` as §2.2.6 requires.
pub fn normalise_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }

    // Split on '/' KEEPING empty segments, so `//a` stays `//a`.
    let segments: Vec<&str> = path.split('/').collect();
    if !segments.iter().any(|s| *s == "." || *s == "..") {
        // Nothing to remove. Returning the input unchanged is what keeps
        // percent-encoding and empty segments untouched.
        return path.to_string();
    }

    let last = segments.len() - 1;
    let mut out: Vec<&str> = Vec::with_capacity(segments.len());
    for (i, seg) in segments.iter().enumerate() {
        match *seg {
            "." => {
                // Contributes nothing, except that a trailing "." leaves the
                // path ending in a slash (RFC 3986 §5.2.4 step 2B).
                if i == last {
                    out.push("");
                }
            }
            ".." => {
                // Step 2C: remove the preceding segment. `out[0]` is the empty
                // segment before the leading '/' of an absolute path and is
                // never popped, so a path cannot climb above the root.
                if out.len() > 1 {
                    out.pop();
                }
                if i == last {
                    out.push("");
                }
            }
            other => out.push(other),
        }
    }

    let joined = out.join("/");
    if joined.is_empty() {
        "/".to_string()
    } else {
        joined
    }
}

/// True iff `path` is already in the normal form [`normalise_path`] produces.
pub fn is_normal_form_path(path: &str) -> bool {
    normalise_path(path) == path
}

/// RFC 8941 sf-string serialization: the value in double quotes, with `\` and
/// `"` escaped. Rejects anything that cannot appear in an sf-string — non-ASCII
/// and control characters — rather than lossily encoding it.
fn sf_string(value: &str, what: &'static str) -> Result<String, Rfc9421Error> {
    if !value.is_ascii() || value.chars().any(|c| c.is_ascii_control()) {
        return Err(Rfc9421Error::NotSerializable(what));
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// The value of the `Signature-Input` header for one label, and — identically —
/// the component value of the `@signature-params` line (§2.3). One function, so
/// the header a signer sends and the bytes it signed cannot disagree.
pub fn signature_params_value(
    components: &[&str],
    params: &SignatureParams,
) -> Result<String, Rfc9421Error> {
    let mut inner = Vec::with_capacity(components.len());
    for c in components {
        inner.push(sf_string(c, "component name")?);
    }
    let mut out = format!("({})", inner.join(" "));
    // Frozen order: created, keyid, alg, nonce. See SignatureParams.
    out.push_str(&format!(";created={}", params.created));
    if let Some(k) = &params.keyid {
        out.push_str(&format!(";keyid={}", sf_string(k, "keyid")?));
    }
    if let Some(a) = &params.alg {
        out.push_str(&format!(";alg={}", sf_string(a, "alg")?));
    }
    if let Some(n) = &params.nonce {
        out.push_str(&format!(";nonce={}", sf_string(n, "nonce")?));
    }
    Ok(out)
}

/// Build the RFC 9421 §2.5 signature base: one line per covered component,
/// each terminated by LF, then the `@signature-params` line with **no**
/// trailing LF.
pub fn signature_base(
    components: &[&str],
    ctx: &RequestContext,
    params: &SignatureParams,
) -> Result<String, Rfc9421Error> {
    let mut seen: Vec<&str> = Vec::with_capacity(components.len());
    let mut out = String::new();

    for name in components {
        if seen.contains(name) {
            return Err(Rfc9421Error::DuplicateComponent((*name).to_string()));
        }
        seen.push(name);

        let value = match *name {
            C_METHOD => ctx.method.clone(),
            C_AUTHORITY => ctx.authority.clone(),
            C_PATH => normalise_path(&ctx.path),
            C_QUERY => match &ctx.query {
                // §2.2.7: the entire query including the leading '?'; absent
                // from the message, the value is the '?' alone.
                Some(q) => format!("?{q}"),
                None => "?".to_string(),
            },
            other if other.starts_with('@') => {
                return Err(Rfc9421Error::UnsupportedComponent(other.to_string()))
            }
            field => ctx
                .field_value(field)
                .ok_or_else(|| Rfc9421Error::MissingField(field.to_string()))?,
        };

        out.push_str(&sf_string(name, "component name")?);
        out.push_str(": ");
        out.push_str(&value);
        out.push('\n');
    }

    out.push_str("\"@signature-params\": ");
    out.push_str(&signature_params_value(components, params)?);
    Ok(out)
}

/// The RFC 9530 §2 `Content-Digest` field value for a body: `sha-256=:<b64>:`.
///
/// Always emitted for a request that has a body, including an empty one — the
/// digest of an empty body is a real digest, and omitting the field for an
/// empty body would let a body be added to a signed request whose covered
/// components did not mention one.
pub fn content_digest_sha256(body: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(body);
    format!("sha-256=:{}:", B64.encode(h.finalize()))
}

/// Verify an RFC 9530 `Content-Digest` field value against the body actually
/// received. Only `sha-256` is accepted; a field naming any other algorithm —
/// or carrying extra members — is **not** a pass.
///
/// This is a separate check from the signature. The signature covers the
/// `content-digest` *field value*; only this function ties that value to the
/// bytes. A verifier that checks the signature and not the digest has bound
/// itself to a claim about the body rather than to the body.
pub fn verify_content_digest(field_value: &str, body: &[u8]) -> bool {
    let expected = content_digest_sha256(body);
    // Single-member, exact serialization. A dictionary with more than one
    // member, or different whitespace, is refused rather than parsed loosely:
    // loose parsing here is how a second digest member gets ignored.
    field_value.trim() == expected
}

/// Sign a request under RFC 9421 with Ed25519, returning
/// `(signature_input_value, signature_value)` — the two header values, ready to
/// send under the given label.
///
/// `label` names the signature within both headers (`sig1`, `sig-b26`, …).
pub fn sign_request(
    label: &str,
    components: &[&str],
    ctx: &RequestContext,
    params: &SignatureParams,
    key_pair: &Ed25519KeyPair,
) -> Result<(String, String), Rfc9421Error> {
    let base = signature_base(components, ctx, params)?;
    // Ed25519 over the signature base ITSELF — no pre-hash. See the module docs.
    let sig = key_pair.sign(base.as_bytes()).as_ref().to_vec();
    let params_value = signature_params_value(components, params)?;
    Ok((
        format!("{label}={params_value}"),
        format!("{label}=:{}:", B64.encode(sig)),
    ))
}

/// Verify an RFC 9421 Ed25519 signature over a reconstructed signature base.
///
/// The caller passes the covered component set and parameters it **expects**,
/// and this recomputes the base from the message it actually received. It does
/// not read the covered component list out of the presented `Signature-Input`
/// and trust it: a verifier that signs whatever the presenter says it signed
/// verifies nothing. Use [`parse_signature_input`] to read the presented values
/// and compare them against policy before calling this.
///
/// No error surface for cryptographic failure: a forged signature, a malformed
/// key and a wrong-length signature are all `Ok(false)`, never a fault.
pub fn verify_request(
    components: &[&str],
    ctx: &RequestContext,
    params: &SignatureParams,
    public_key_raw: &[u8],
    signature: &[u8],
) -> Result<bool, Rfc9421Error> {
    let base = signature_base(components, ctx, params)?;
    let key = UnparsedPublicKey::new(&ED25519, public_key_raw);
    Ok(key.verify(base.as_bytes(), signature).is_ok())
}

/// The parameters read off a presented `Signature-Input`, before any of them is
/// trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedSignatureInput {
    /// The label this signature was sent under.
    pub label: String,
    /// The covered component identifiers, in presented order.
    pub components: Vec<String>,
    /// The presented parameters.
    pub params: SignatureParams,
}

/// Parse a single-signature `Signature-Input` field value.
///
/// Deliberately narrow: exactly one signature, the four parameters this module
/// emits, no component parameters. A message carrying anything else is refused
/// rather than partially understood — the covered set is a security decision
/// and a parser that skips what it does not recognise makes it silently.
pub fn parse_signature_input(field_value: &str) -> Option<PresentedSignatureInput> {
    let (label, rest) = field_value.trim().split_once('=')?;
    let rest = rest.trim();
    let close = rest.find(')')?;
    if !rest.starts_with('(') {
        return None;
    }
    let inner = &rest[1..close];
    let mut components = Vec::new();
    for tok in inner.split_whitespace() {
        let unquoted = tok.strip_prefix('"')?.strip_suffix('"')?;
        if unquoted.contains('"') || unquoted.contains('\\') {
            return None;
        }
        components.push(unquoted.to_string());
    }

    let mut created = None;
    let mut nonce = None;
    let mut keyid = None;
    let mut alg = None;
    for part in rest[close + 1..].split(';').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=')?;
        match k {
            "created" => created = Some(v.parse::<i64>().ok()?),
            "nonce" => nonce = Some(v.strip_prefix('"')?.strip_suffix('"')?.to_string()),
            "keyid" => keyid = Some(v.strip_prefix('"')?.strip_suffix('"')?.to_string()),
            "alg" => alg = Some(v.strip_prefix('"')?.strip_suffix('"')?.to_string()),
            _ => return None,
        }
    }

    Some(PresentedSignatureInput {
        label: label.trim().to_string(),
        components,
        params: SignatureParams {
            created: created?,
            nonce,
            keyid,
            alg,
        },
    })
}

/// Decode a single-signature `Signature` field value (`label=:base64:`) to the
/// raw signature bytes, checking it carries the expected label.
pub fn parse_signature(field_value: &str, expect_label: &str) -> Option<Vec<u8>> {
    let (label, rest) = field_value.trim().split_once('=')?;
    if label.trim() != expect_label {
        return None;
    }
    let b64 = rest.trim().strip_prefix(':')?.strip_suffix(':')?;
    B64.decode(b64).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::KeyPair;

    // ── RFC 9421 Appendix B.1.4, test-key-ed25519 ────────────────────────────
    //
    // Sourced from https://www.rfc-editor.org/rfc/rfc9421.txt (sha256
    // 612655786bf4293bfc486e4177571467fbb3de6e6f0eea90cb74c346a34fdf3c), the
    // PKCS#8 and SPKI PEM bodies of B.1.4 decoded to their raw 32-byte halves.
    //
    // These are read from the RFC, not recalled. s941 nearly recorded a false
    // gate result from a literal it remembered instead of sourcing; the whole
    // value of an appendix vector is that it is the RFC's bytes and not ours.
    const B26_SEED_HEX: &str = "9f8362f87a484a954e6e740c5b4c0e84229139a20aa8ab56ff66586f6a7d29c5";
    const B26_PUB_HEX: &str = "26b40b8f93fff3d897112f7ebc582b232dbd72517d082fe83cfb30ddce43d1bb";
    const B26_SIGNATURE_B64: &str = "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==";
    const B26_BASE: &str = concat!(
        "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n",
        "\"@method\": POST\n",
        "\"@path\": /foo\n",
        "\"@authority\": example.com\n",
        "\"content-type\": application/json\n",
        "\"content-length\": 18\n",
        "\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" ",
        "\"content-type\" \"content-length\");created=1618884473",
        ";keyid=\"test-key-ed25519\""
    );

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The RFC's test request (Appendix B.2), as a context.
    fn b26_ctx() -> RequestContext {
        RequestContext::new("POST", "example.com", "/foo", Some("param=Value&Pet=dog".into()))
            .with_header("date", "Tue, 20 Apr 2021 02:07:55 GMT")
            .with_header("content-type", "application/json")
            .with_header("content-length", "18")
    }

    fn b26_components() -> Vec<&'static str> {
        vec![
            "date",
            C_METHOD,
            C_PATH,
            C_AUTHORITY,
            "content-type",
            "content-length",
        ]
    }

    fn b26_params() -> SignatureParams {
        SignatureParams {
            created: 1618884473,
            nonce: None,
            keyid: Some("test-key-ed25519".to_string()),
            alg: None,
        }
    }

    #[test]
    fn appendix_b26_signature_base_is_byte_identical_to_the_rfc() {
        let base = signature_base(&b26_components(), &b26_ctx(), &b26_params()).unwrap();
        assert_eq!(
            base, B26_BASE,
            "our signature base must equal the one RFC 9421 B.2.6 prints"
        );
    }

    #[test]
    fn appendix_b26_verifies_the_rfcs_own_signature_bytes() {
        // THE instrument. This is the only test here whose expected value was
        // produced by something other than this crate: a pass means we agree
        // with the RFC, not with ourselves.
        let sig = B64.decode(B26_SIGNATURE_B64).unwrap();
        let ok = verify_request(
            &b26_components(),
            &b26_ctx(),
            &b26_params(),
            &hex(B26_PUB_HEX),
            &sig,
        )
        .unwrap();
        assert!(ok, "RFC 9421 B.2.6's published signature must verify");
    }

    #[test]
    fn appendix_b26_signature_is_reproduced_from_the_rfcs_own_key() {
        // Signing direction, same vector: proves we are not merely lenient in
        // verification. Ed25519 is deterministic, so the bytes must match.
        let seed = hex(B26_SEED_HEX);
        let kp = Ed25519KeyPair::from_seed_and_public_key(&seed, &hex(B26_PUB_HEX)).unwrap();
        let (input, signature) =
            sign_request("sig-b26", &b26_components(), &b26_ctx(), &b26_params(), &kp).unwrap();
        assert_eq!(signature, format!("sig-b26=:{B26_SIGNATURE_B64}:"));
        assert_eq!(
            input,
            "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \
             \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
        );
    }

    #[test]
    fn a_pre_hashed_signature_does_not_verify() {
        // The specific mistake the module docs name: signing SHA-256 of the
        // base, as the custom scheme does, instead of the base itself. It
        // produces a valid Ed25519 signature and must still be refused.
        let seed = hex(B26_SEED_HEX);
        let kp = Ed25519KeyPair::from_seed_and_public_key(&seed, &hex(B26_PUB_HEX)).unwrap();
        let base = signature_base(&b26_components(), &b26_ctx(), &b26_params()).unwrap();
        let mut h = Sha256::new();
        h.update(base.as_bytes());
        let pre_hashed = kp.sign(&h.finalize()).as_ref().to_vec();
        assert!(
            !verify_request(
                &b26_components(),
                &b26_ctx(),
                &b26_params(),
                &hex(B26_PUB_HEX),
                &pre_hashed
            )
            .unwrap(),
            "a signature over SHA-256(base) must not verify as RFC 9421"
        );
    }

    // ── The SYNTHERA covered set ─────────────────────────────────────────────

    fn fresh() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    const SYN: &[&str] = &[
        C_METHOD,
        C_AUTHORITY,
        C_PATH,
        C_QUERY,
        "content-digest",
        "x-synthera-vaid",
        "x-synthera-tenant",
    ];

    fn syn_ctx(body: &[u8], path: &str, query: Option<&str>) -> RequestContext {
        RequestContext::new("POST", "edge.example", path, query.map(|q| q.to_string()))
            .with_header("content-digest", content_digest_sha256(body))
            .with_header("x-synthera-vaid", "eyJ2YWlkIjoidGVzdCJ9")
            .with_header("x-synthera-tenant", "tenant-a")
    }

    #[test]
    fn the_synthera_set_round_trips_and_names_all_four_params_in_order() {
        let kp = fresh();
        let pk = kp.public_key().as_ref().to_vec();
        let body = br#"{"action":"x"}"#;
        let ctx = syn_ctx(body, "/policy/evaluate", Some("tenant=a"));
        let params = SignatureParams::synthera(1764500000, "nonce-1", "vaid-123");

        let (input, sig) = sign_request("sig1", SYN, &ctx, &params, &kp).unwrap();
        assert!(
            input.ends_with(
                ";created=1764500000;keyid=\"vaid-123\";alg=\"ed25519\";nonce=\"nonce-1\""
            ),
            "frozen parameter order (the one pyauth emits), got: {input}"
        );
        let raw = parse_signature(&sig, "sig1").unwrap();
        assert!(verify_request(SYN, &ctx, &params, &pk, &raw).unwrap());
    }

    #[test]
    fn query_is_covered_so_a_signature_does_not_transfer_across_query_strings() {
        // #260 §1.2: the custom scheme covered neither query nor authority. A
        // decision endpoint whose selector is in the query (`?event_type=…`)
        // was signed over identically whatever the query said.
        let kp = fresh();
        let pk = kp.public_key().as_ref().to_vec();
        let body = b"{}";
        let params = SignatureParams::synthera(1764500000, "n", "v");
        let signed = syn_ctx(body, "/audit", Some("event_type=mine"));
        let (_, sig) = sign_request("sig1", SYN, &signed, &params, &kp).unwrap();
        let raw = parse_signature(&sig, "sig1").unwrap();

        let swapped = syn_ctx(body, "/audit", Some("event_type=everyones"));
        assert!(!verify_request(SYN, &swapped, &params, &pk, &raw).unwrap());
        let dropped = syn_ctx(body, "/audit", None);
        assert!(!verify_request(SYN, &dropped, &params, &pk, &raw).unwrap());
    }

    #[test]
    fn authority_is_covered_so_a_signature_does_not_transfer_across_hosts() {
        let kp = fresh();
        let pk = kp.public_key().as_ref().to_vec();
        let params = SignatureParams::synthera(1764500000, "n", "v");
        let ctx = syn_ctx(b"{}", "/policy/evaluate", None);
        let (_, sig) = sign_request("sig1", SYN, &ctx, &params, &kp).unwrap();
        let raw = parse_signature(&sig, "sig1").unwrap();

        let mut elsewhere = ctx.clone();
        elsewhere.authority = "staging.elsewhere.example".to_string();
        assert!(!verify_request(SYN, &elsewhere, &params, &pk, &raw).unwrap());
    }

    #[test]
    fn a_tampered_body_breaks_the_digest_even_though_the_signature_still_verifies() {
        // The division of labour, pinned: the signature covers the digest
        // FIELD, and only verify_content_digest ties that field to the bytes.
        let kp = fresh();
        let pk = kp.public_key().as_ref().to_vec();
        let body = br#"{"amount":1}"#;
        let ctx = syn_ctx(body, "/policy/evaluate", None);
        let params = SignatureParams::synthera(1764500000, "n", "v");
        let (_, sig) = sign_request("sig1", SYN, &ctx, &params, &kp).unwrap();
        let raw = parse_signature(&sig, "sig1").unwrap();

        // Signature still verifies — the covered components did not change.
        assert!(verify_request(SYN, &ctx, &params, &pk, &raw).unwrap());
        // The digest is what refuses the swapped body.
        let digest = ctx.field_value("content-digest").unwrap();
        assert!(verify_content_digest(&digest, body));
        assert!(!verify_content_digest(&digest, br#"{"amount":9999}"#));
    }

    #[test]
    fn content_digest_of_an_empty_body_is_a_real_digest() {
        let d = content_digest_sha256(b"");
        assert_eq!(
            d, "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
            "SHA-256 of the empty string, RFC 9530 serialized"
        );
        assert!(verify_content_digest(&d, b""));
        assert!(!verify_content_digest(&d, b"x"));
    }

    #[test]
    fn a_second_digest_member_is_refused_rather_than_ignored() {
        let d = content_digest_sha256(b"{}");
        let smuggled = format!("{d}, sha-512=:AAAA:");
        assert!(!verify_content_digest(&smuggled, b"{}"));
    }

    // ── Structural refusals ──────────────────────────────────────────────────

    #[test]
    fn a_duplicate_covered_component_is_an_error_not_a_base() {
        let err = signature_base(
            &[C_METHOD, C_PATH, C_METHOD],
            &syn_ctx(b"{}", "/x", None),
            &SignatureParams::synthera(1, "n", "v"),
        )
        .unwrap_err();
        assert_eq!(err, Rfc9421Error::DuplicateComponent("@method".into()));
    }

    #[test]
    fn a_covered_field_the_message_lacks_is_an_error_not_an_empty_value() {
        // Otherwise the base silently covers "" and a verifier that also lacks
        // the field agrees with the signer about nothing.
        let ctx = RequestContext::new("POST", "h", "/x", None);
        let err = signature_base(
            &["content-digest"],
            &ctx,
            &SignatureParams::synthera(1, "n", "v"),
        )
        .unwrap_err();
        assert_eq!(err, Rfc9421Error::MissingField("content-digest".into()));
    }

    #[test]
    fn an_unimplemented_derived_component_is_refused() {
        let err = signature_base(
            &["@target-uri"],
            &syn_ctx(b"{}", "/x", None),
            &SignatureParams::synthera(1, "n", "v"),
        )
        .unwrap_err();
        assert_eq!(err, Rfc9421Error::UnsupportedComponent("@target-uri".into()));
    }

    #[test]
    fn multiple_instances_of_a_field_are_combined_with_comma_space() {
        let ctx = RequestContext::new("GET", "h", "/x", None)
            .with_header("x-multi", "  a  ")
            .with_header("x-multi", "b");
        let base = signature_base(
            &["x-multi"],
            &ctx,
            &SignatureParams {
                created: 1,
                keyid: None,
                alg: None,
                nonce: None,
            },
        )
        .unwrap();
        assert!(base.starts_with("\"x-multi\": a, b\n"), "got: {base:?}");
    }

    // ── @path normal form ────────────────────────────────────────────────────

    #[test]
    fn dot_segments_are_removed_and_an_empty_path_becomes_a_slash() {
        assert_eq!(normalise_path("/a/b/../c"), "/a/c");
        assert_eq!(normalise_path("/a/./b"), "/a/b");
        assert_eq!(normalise_path("/a/b/."), "/a/b/");
        assert_eq!(normalise_path("/a/b/../../c"), "/c");
        assert_eq!(normalise_path(""), "/");
        assert_eq!(normalise_path("/policy/evaluate"), "/policy/evaluate");
    }

    #[test]
    fn a_dot_dot_cannot_climb_above_the_root() {
        // Otherwise a signer and a verifier could disagree about whether
        // "/.." names the root or something above it.
        assert_eq!(normalise_path("/.."), "/");
        assert_eq!(normalise_path("/a/../"), "/");
        assert_eq!(normalise_path("/../../etc/passwd"), "/etc/passwd");
    }

    #[test]
    fn a_double_slash_is_preserved_because_an_empty_segment_is_significant() {
        // The ALB collapses these; we do not. A signer that pre-collapsed to
        // match one hop would sign a path the caller never asked for.
        assert_eq!(normalise_path("//policy//evaluate"), "//policy//evaluate");
        assert!(is_normal_form_path("//policy//evaluate"));
    }

    #[test]
    fn percent_encoding_is_not_decoded() {
        // %2F is not '/', and @path compares as a simple string (§2.2.6).
        assert_eq!(normalise_path("/a%2Fb"), "/a%2Fb");
        assert!(is_normal_form_path("/a%2Fb"));
    }

    #[test]
    fn a_non_normal_form_path_is_detectable_rather_than_silently_rewritten() {
        assert!(!is_normal_form_path("/a/b/../c"));
        assert!(is_normal_form_path("/a/c"));
    }

    // ── Presented-input parsing ──────────────────────────────────────────────

    #[test]
    fn signature_input_round_trips_through_the_parser() {
        let params = SignatureParams::synthera(1764500000, "nonce-9", "vaid-7");
        let value = signature_params_value(SYN, &params).unwrap();
        let parsed = parse_signature_input(&format!("sig1={value}")).unwrap();
        assert_eq!(parsed.label, "sig1");
        assert_eq!(parsed.components, SYN.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(parsed.params, params);
    }

    #[test]
    fn b26_signature_input_parses_with_its_two_parameters_only() {
        let parsed = parse_signature_input(
            "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \
             \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"",
        )
        .unwrap();
        assert_eq!(parsed.params.created, 1618884473);
        assert_eq!(parsed.params.keyid.as_deref(), Some("test-key-ed25519"));
        assert_eq!(parsed.params.nonce, None);
        assert_eq!(parsed.params.alg, None);
    }

    #[test]
    fn an_unknown_signature_parameter_is_refused_not_skipped() {
        assert!(parse_signature_input(
            "sig1=(\"@method\");created=1;expires=2;keyid=\"k\""
        )
        .is_none());
    }

    #[test]
    fn a_signature_input_with_no_created_is_refused() {
        assert!(parse_signature_input("sig1=(\"@method\");keyid=\"k\"").is_none());
    }

    #[test]
    fn parse_signature_requires_the_expected_label() {
        let sig = "sig1=:AAAA:";
        assert!(parse_signature(sig, "sig1").is_some());
        assert!(
            parse_signature(sig, "sig-other").is_none(),
            "a signature sent under a different label must not be accepted"
        );
    }

    #[test]
    fn a_nonce_that_cannot_be_an_sf_string_is_refused() {
        let params = SignatureParams::synthera(1, "nonce\u{00ff}", "v");
        assert_eq!(
            signature_params_value(&[C_METHOD], &params).unwrap_err(),
            Rfc9421Error::NotSerializable("nonce")
        );
    }
}
