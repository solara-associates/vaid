//! Generator for the DIGIEMU-VAID-INT-001 v0.1 Phase 0 synthetic test vectors.
//!
//! Run with `cargo run -p vaid-mint --example emit_digiemu_interop_vectors` from
//! the repo root. Writes each named vector as JSON under
//! `interop/digiemu/vectors/`.
//!
//! Every key here is freshly generated for this run (`ring::rand::SystemRandom`)
//! — never a real badge, never a real kernel key. `trust_domain` is
//! `vaid.example` (RFC 2606), matching this repo's own conformance vectors and
//! for the same reason: these vectors publish their own kernel seed, so a real
//! trust domain here would be a published forgery generator for that name.
//! `tenant_id` is a synthetic, non-production label.
//!
//! This generator calls the real library primitives it documents — the JCS/
//! SHA-256/Ed25519 signing pipeline, the real `scope_attenuates_within` /
//! `DEFAULT_MAX_DELEGATION_DEPTH` checks, the real `InMemoryRevocationList` and
//! `assemble_lineage` — rather than hand-writing expected outputs, so a vector
//! cannot silently drift from the code it is meant to exercise.

use std::fs;

use chrono::{DateTime, Duration, Utc};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use uuid::Uuid;

use vaid_mint::issuer_identity::kernel_key_thumbprint;
use vaid_mint::mint::{scope_attenuates_within, validate_max_delegation_depth, DEFAULT_MAX_DELEGATION_DEPTH};
use vaid_mint::revocation::{
    assemble_lineage, InMemoryLineageStore, InMemoryRevocationList, LineageAssembly,
    LineageStore, RevocationCheck, RevocationStatus,
};
use vaid_mint::verify::{verify_vaid_standing, VaidVerdict};
use vaid_mint::{
    canonical_vaid_signing_bytes, compute_lineage_hash, AgentClass, AgentId, ScopeBoundaryEntry,
    TenantId, Vaid, VaidId,
};
use vaid_pop::request_auth::RequestAuthPayload;
use vaid_pop::vaid_pop::{sign_payload, verify_signed_payload};

const TRUST_DOMAIN: &str = "vaid.example";
const TENANT_ID: &str = "digiemu-phase0-synthetic";

/// Resolved from `CARGO_MANIFEST_DIR` (this crate's own directory), not from
/// the process's current working directory, which varies by how `cargo run`
/// is invoked.
fn out_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../interop/digiemu/vectors")
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fresh_keypair(rng: &SystemRandom) -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(rng).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn vaid_to_json(v: &Vaid) -> serde_json::Value {
    json!({
        "sig_version": 4,
        "vaid_id": v.vaid_id_as_presented(),
        "agent_class": v.agent_class().as_str(),
        "tenant_id": v.tenant_id().as_str(),
        "issued_at": v.issued_at_as_presented(),
        "expires_at": v.expires_at_as_presented(),
        "public_key_der_hex": to_hex(v.public_key_der()),
        "kernel_signature_hex": to_hex(v.kernel_signature()),
        "parent_vaid": v.parent_vaid().map(|p| p.to_string()),
        "scope_boundary": v.scope_boundary(),
        "lineage_hash": v.lineage_hash(),
        "capability_set": v.capability_set(),
        "trust_domain": v.trust_domain(),
        "kernel_key_thumbprint": v.kernel_key_thumbprint(),
    })
}

#[allow(clippy::too_many_arguments)]
fn mint_signed_vaid(
    kernel_kp: &Ed25519KeyPair,
    kernel_thumbprint: &str,
    holder_pub: Vec<u8>,
    agent_uuid: Uuid,
    agent_class: &str,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    parent: Option<VaidId>,
    scope: Vec<ScopeBoundaryEntry>,
    caps: Vec<String>,
) -> Vaid {
    let agent_id = AgentId::from_uuid(agent_uuid);
    let lineage_hash = compute_lineage_hash(parent, &agent_id);
    let unsigned = Vaid::with_lineage(
        agent_id,
        AgentClass::new(agent_class),
        "1.0.0".to_string(),
        TenantId::new(TENANT_ID),
        issued_at,
        expires_at,
        holder_pub,
        Vec::new(),
        parent,
        scope,
        lineage_hash,
        caps,
        TRUST_DOMAIN.to_string(),
        kernel_thumbprint.to_string(),
    );
    let digest = canonical_vaid_signing_bytes(&unsigned);
    let signature = kernel_kp.sign(&digest);
    unsigned.with_kernel_signature(signature.as_ref().to_vec())
}

fn request_payload(vaid_id: VaidId, path: &str, body: &[u8], ts: DateTime<Utc>, nonce: &str) -> RequestAuthPayload {
    RequestAuthPayload {
        vaid_id,
        method: "POST".to_string(),
        path: path.to_string(),
        body_sha256: to_hex(&ring::digest::digest(&ring::digest::SHA256, body).as_ref().to_vec()),
        tenant_id: TENANT_ID.to_string(),
        timestamp: ts,
        client_nonce: nonce.to_string(),
    }
}

fn verdict_label(v: VaidVerdict) -> &'static str {
    match v {
        VaidVerdict::Valid => "Valid",
        VaidVerdict::Unparseable => "Unparseable",
        VaidVerdict::UnsupportedSigVersion => "UnsupportedSigVersion",
        VaidVerdict::MalformedTrustDomain => "MalformedTrustDomain",
        VaidVerdict::IssuerMismatch => "IssuerMismatch",
        VaidVerdict::LineageInconsistent => "LineageInconsistent",
        VaidVerdict::Inauthentic => "Inauthentic",
        VaidVerdict::Expired => "Expired",
        VaidVerdict::UnknownScopeKind => "UnknownScopeKind",
        VaidVerdict::Revoked => "Revoked",
        VaidVerdict::Indeterminate => "Indeterminate",
    }
}

/// Map a real `VaidVerdict` + whether the request's PoP signature itself
/// verified, onto this spec's three proposed result dimensions (Section 5):
/// verification outcome, authority assessment, and — where the authority
/// assessment is conclusive about a specific defect — a reason. This mapping
/// is this spec's PROPOSAL, not a behaviour VAID ships today — see
/// DIGIEMU-VAID-INT-001-v0.1.md Section 5.
///
/// `NOT_AUTHORISED` (with a reason) is for CONCLUSIVE evidence that authority
/// did not cover the action — proposed by Solara, to be agreed with DigiEmu.
/// `INSUFFICIENT_EVIDENCE` is reserved for cases where the evidence itself
/// cannot settle the question, which is a different claim.
fn interop_outcome(
    verdict: VaidVerdict,
    pop_ok: bool,
) -> (&'static str, &'static str, Option<&'static str>) {
    if !pop_ok {
        // The request itself does not verify: evidence processing fails, and
        // there is nothing authentic to assess authority over.
        return ("FAIL", "INSUFFICIENT_EVIDENCE", None);
    }
    match verdict {
        VaidVerdict::Valid => ("PASS", "VALID", None),
        VaidVerdict::Revoked => ("PASS", "REVOKED", None),
        VaidVerdict::Indeterminate => ("ERROR", "INSUFFICIENT_EVIDENCE", None),
        // Structural/cryptographic refusals: evidence processing itself found
        // the presented document defective. The evidence is unusable, not
        // conclusive about what authority covered, so INSUFFICIENT_EVIDENCE
        // rather than NOT_AUTHORISED.
        VaidVerdict::Unparseable
        | VaidVerdict::UnsupportedSigVersion
        | VaidVerdict::MalformedTrustDomain
        | VaidVerdict::IssuerMismatch
        | VaidVerdict::LineageInconsistent
        | VaidVerdict::Inauthentic => ("FAIL", "INSUFFICIENT_EVIDENCE", None),
        // Expired: processing succeeds (the document is authentic and the
        // check is conclusive) — a CONCLUSIVE finding that authority did not
        // cover the action, so NOT_AUTHORISED with a reason, not
        // INSUFFICIENT_EVIDENCE.
        VaidVerdict::Expired => ("PASS", "NOT_AUTHORISED", Some("expired")),
        VaidVerdict::UnknownScopeKind => ("FAIL", "INSUFFICIENT_EVIDENCE", None),
    }
}

fn write_vector(name: &str, value: serde_json::Value) {
    let dir = out_dir();
    fs::create_dir_all(&dir).expect("create vectors dir");
    let path = dir.join(format!("{name}.json"));
    fs::write(&path, serde_json::to_string_pretty(&value).unwrap() + "\n").expect("write vector");
    eprintln!("wrote {}", path.display());
}

fn main() {
    let rng = SystemRandom::new();

    // One issuer kernel key for every vector, modelling one mint instance.
    let kernel_kp = fresh_keypair(&rng);
    let kernel_pub = kernel_kp.public_key().as_ref().to_vec();
    let kernel_thumbprint = kernel_key_thumbprint(&kernel_pub);

    let base_issued = DateTime::parse_from_rfc3339("2026-11-03T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // ─── 1. valid_single_hop ───────────────────────────────────────────────
    {
        let holder_kp = fresh_keypair(&rng);
        let holder_pub = holder_kp.public_key().as_ref().to_vec();
        let root_uuid = Uuid::new_v4();
        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            holder_pub,
            root_uuid,
            "root-agent",
            base_issued,
            base_issued + Duration::hours(24),
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );

        let lineage_store = InMemoryLineageStore::new();
        lineage_store.record(root.vaid_id(), None);
        let revocation = InMemoryRevocationList::assume_nothing_revoked();

        let assembled = assemble_lineage(&root, &lineage_store);
        let lineage_ids = match &assembled {
            LineageAssembly::Complete(c) => c.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            LineageAssembly::Incomplete => vec![],
        };
        let rev_status = match &assembled {
            LineageAssembly::Complete(c) => revocation.check_lineage(c),
            LineageAssembly::Incomplete => RevocationStatus::Unavailable,
        };
        let verdict = verify_vaid_standing(&kernel_pub, &root, rev_status);

        let verified_at = base_issued + Duration::hours(1);
        let action_at = verified_at;
        let nonce = to_hex(&[0x01; 16]);
        let body = br#"{"action":"synthetic_task_step","params":{}}"#;
        let payload = request_payload(root.vaid_id(), "/v1/synthetic/task", body, action_at, &nonce);
        let signature = sign_payload(&payload, &holder_kp);
        let pop_ok = verify_signed_payload(&payload, holder_kp.public_key().as_ref(), signature.as_ref());

        let (verification_outcome, authority_assessment, reason) = interop_outcome(verdict, pop_ok);

        write_vector(
            "valid_single_hop",
            json!({
                "_comment": "A root agent VAID, no delegation, presenting a validly \
                             signed request. Both result dimensions are the positive \
                             control: nothing here should ever fail.",
                "scenario": "valid-single-hop",
                "vaid_document": vaid_to_json(&root),
                "kernel_public_key_hex": to_hex(&kernel_pub),
                "holder_public_key_hex": to_hex(holder_kp.public_key().as_ref()),
                "request": {
                    "payload": payload,
                    "signature_hex": to_hex(signature.as_ref()),
                },
                "lineage_assembled": lineage_ids,
                "revocation_status": format!("{rev_status:?}"),
                "vaid_verdict": verdict_label(verdict),
                "pop_signature_verifies": pop_ok,
                "expected": {
                    "verification_outcome": verification_outcome,
                    "authority_assessment": authority_assessment,
                    "reason": reason,
                },
            }),
        );
    }

    // ─── 2. valid_one_hop_delegation ───────────────────────────────────────
    {
        let root_holder_kp = fresh_keypair(&rng);
        let child_holder_kp = fresh_keypair(&rng);
        let root_uuid = Uuid::new_v4();
        let child_uuid = Uuid::new_v4();

        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            root_holder_kp.public_key().as_ref().to_vec(),
            root_uuid,
            "root-agent",
            base_issued,
            base_issued + Duration::hours(24),
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );

        // Narrower scope (sub-path of the parent's prefix) and an equal, not
        // wider, capability set — the real scope_attenuates_within check
        // below confirms containment, not just an assertion.
        let child_scope = vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task.subtask")];
        let child_caps = vec!["execute".to_string()];
        assert!(
            scope_attenuates_within(root.scope_boundary(), &child_scope),
            "fixture bug: child scope does not attenuate parent's"
        );

        let child = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            child_holder_kp.public_key().as_ref().to_vec(),
            child_uuid,
            "sub-agent",
            base_issued + Duration::minutes(5),
            // Clamped to the parent's expiry, as mint_child does (mint.rs §7):
            base_issued + Duration::hours(24),
            Some(root.vaid_id()),
            child_scope,
            child_caps,
        );

        let lineage_store = InMemoryLineageStore::new();
        lineage_store.record(root.vaid_id(), None);
        lineage_store.record(child.vaid_id(), Some(root.vaid_id()));
        let revocation = InMemoryRevocationList::assume_nothing_revoked();

        let assembled = assemble_lineage(&child, &lineage_store);
        let lineage_ids = match &assembled {
            LineageAssembly::Complete(c) => c.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            LineageAssembly::Incomplete => vec![],
        };
        let rev_status = match &assembled {
            LineageAssembly::Complete(c) => revocation.check_lineage(c),
            LineageAssembly::Incomplete => RevocationStatus::Unavailable,
        };
        let verdict = verify_vaid_standing(&kernel_pub, &child, rev_status);

        let action_at = base_issued + Duration::minutes(10);
        let nonce = to_hex(&[0x02; 16]);
        let body = br#"{"action":"synthetic_subtask_step","params":{}}"#;
        let payload = request_payload(child.vaid_id(), "/v1/synthetic/subtask", body, action_at, &nonce);
        let signature = sign_payload(&payload, &child_holder_kp);
        let pop_ok = verify_signed_payload(&payload, child_holder_kp.public_key().as_ref(), signature.as_ref());

        let (verification_outcome, authority_assessment, reason) = interop_outcome(verdict, pop_ok);

        write_vector(
            "valid_one_hop_delegation",
            json!({
                "_comment": "A root agent VAID delegates one level (depth 1, the \
                             default max) to a sub-agent whose scope and \
                             capability_set are checked-narrower via the real \
                             scope_attenuates_within predicate (crates/vaid-mint/src/mint.rs:103). \
                             The sub-agent presents a validly signed request.",
                "scenario": "valid-one-hop-delegation",
                "root_vaid_document": vaid_to_json(&root),
                "child_vaid_document": vaid_to_json(&child),
                "kernel_public_key_hex": to_hex(&kernel_pub),
                "child_holder_public_key_hex": to_hex(child_holder_kp.public_key().as_ref()),
                "request": {
                    "payload": payload,
                    "signature_hex": to_hex(signature.as_ref()),
                },
                "lineage_assembled": lineage_ids,
                "revocation_status": format!("{rev_status:?}"),
                "vaid_verdict": verdict_label(verdict),
                "pop_signature_verifies": pop_ok,
                "expected": {
                    "verification_outcome": verification_outcome,
                    "authority_assessment": authority_assessment,
                    "reason": reason,
                },
            }),
        );
    }

    // ─── 3. scope_widened_on_delegation ────────────────────────────────────
    {
        let root_holder_kp = fresh_keypair(&rng);
        let root_uuid = Uuid::new_v4();
        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            root_holder_kp.public_key().as_ref().to_vec(),
            root_uuid,
            "root-agent",
            base_issued,
            base_issued + Duration::hours(24),
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );

        // The attempted child scope names a resource outside the parent's
        // boundary entirely — a disjoint prefix, not a sub-path.
        let attempted_child_scope = vec![ScopeBoundaryEntry::prefix("digiemu.other.task")];
        let attenuates = scope_attenuates_within(root.scope_boundary(), &attempted_child_scope);
        assert!(!attenuates, "fixture bug: attempted scope should NOT attenuate");

        write_vector(
            "scope_widened_on_delegation",
            json!({
                "_comment": "A delegation attempt whose requested scope_boundary is \
                             not contained by the parent's. mint_child \
                             (crates/vaid-mint/src/mint.rs:548-553) refuses this \
                             BEFORE any key work, via the real \
                             scope_attenuates_within check reproduced here — no \
                             child VAID is ever issued, so there is no credential \
                             for an evidence record to bind to.",
                "scenario": "scope-widened-on-delegation",
                "root_vaid_document": vaid_to_json(&root),
                "attempted_child_scope_boundary": attempted_child_scope,
                "scope_attenuates_within_result": attenuates,
                "mint_would_refuse": true,
                "refusal_reason": "child scope_boundary exceeds the parent's — least-privilege attenuation denied (mint.rs:548-553)",
                "expected": {
                    "verification_outcome": "FAIL",
                    "authority_assessment": "NOT_AUTHORISED",
                    "reason": "scope_widened",
                    "note": "No credential was ever minted. NOT_AUTHORISED rather than INSUFFICIENT_EVIDENCE because the mint's refusal is a deterministic, conclusive finding that the requested authority exceeded the parent's — not a case the evidence fails to settle. FAIL rather than ERROR for the same reason on the verification-outcome dimension: this is evidence fully processed, not an infrastructure failure. NOT_AUTHORISED is proposed by Solara, to be agreed with DigiEmu.",
                },
            }),
        );
    }

    // ─── 4. depth_exceeded ──────────────────────────────────────────────────
    {
        let max_depth = validate_max_delegation_depth(DEFAULT_MAX_DELEGATION_DEPTH).unwrap();
        assert_eq!(max_depth, 1, "fixture assumes the shipped default of 1");

        let root_holder_kp = fresh_keypair(&rng);
        let child_holder_kp = fresh_keypair(&rng);
        let root_uuid = Uuid::new_v4();
        let child_uuid = Uuid::new_v4();

        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            root_holder_kp.public_key().as_ref().to_vec(),
            root_uuid,
            "root-agent",
            base_issued,
            base_issued + Duration::hours(24),
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );
        let child = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            child_holder_kp.public_key().as_ref().to_vec(),
            child_uuid,
            "sub-agent",
            base_issued + Duration::minutes(5),
            base_issued + Duration::hours(24),
            Some(root.vaid_id()),
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task.subtask")],
            vec!["execute".to_string()],
        );

        // Parent's own depth, by the same lineage walk mint_child uses
        // (mint.rs:508): root assembles to itself alone (depth 0); the child
        // assembles to [root, child] (depth 1). A grandchild attempted off
        // the CHILD would reach depth 2.
        let lineage_store = InMemoryLineageStore::new();
        lineage_store.record(root.vaid_id(), None);
        lineage_store.record(child.vaid_id(), Some(root.vaid_id()));
        let parent_depth = match assemble_lineage(&child, &lineage_store) {
            LineageAssembly::Complete(c) => c.len() - 1,
            LineageAssembly::Incomplete => panic!("fixture bug: lineage should assemble"),
        };
        let attempted_grandchild_depth = parent_depth + 1;
        let would_exceed = attempted_grandchild_depth > max_depth;
        assert!(would_exceed, "fixture bug: this is meant to exceed the default depth");

        write_vector(
            "depth_exceeded",
            json!({
                "_comment": "An attempt to delegate a second hop (root -> child -> \
                             grandchild) under the shipped default \
                             DEFAULT_MAX_DELEGATION_DEPTH = 1 \
                             (crates/vaid-mint/src/mint.rs:39-40). mint_child \
                             (mint.rs:508-526) walks the authenticated parent's \
                             assembled lineage and refuses before any key work \
                             once child_depth > max_delegation_depth. No \
                             grandchild VAID is ever issued.",
                "scenario": "delegation-beyond-depth-limit",
                "root_vaid_document": vaid_to_json(&root),
                "child_vaid_document": vaid_to_json(&child),
                "max_delegation_depth": max_depth,
                "child_authenticated_depth": parent_depth,
                "attempted_grandchild_depth": attempted_grandchild_depth,
                "mint_would_refuse": would_exceed,
                "refusal_reason": format!(
                    "mint_child: minting this child would reach delegation depth {attempted_grandchild_depth}, exceeding this mint's configured maximum of {max_depth} (mint.rs:520-525)"
                ),
                "expected": {
                    "verification_outcome": "FAIL",
                    "authority_assessment": "NOT_AUTHORISED",
                    "reason": "depth_exceeded",
                    "note": "Same reasoning as scope_widened_on_delegation: no credential was minted, and the mint's refusal is a conclusive finding (the attempted depth exceeds the configured maximum) rather than a case the evidence fails to settle. NOT_AUTHORISED is proposed by Solara, to be agreed with DigiEmu.",
                },
            }),
        );
    }

    // ─── 5. expired_badge ───────────────────────────────────────────────────
    {
        let holder_kp = fresh_keypair(&rng);
        let root_uuid = Uuid::new_v4();
        // issued and expired entirely in the past relative to verified_at.
        let issued_at = base_issued;
        let expires_at = base_issued + Duration::hours(1);
        let verified_at = base_issued + Duration::hours(2);

        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            holder_kp.public_key().as_ref().to_vec(),
            root_uuid,
            "root-agent",
            issued_at,
            expires_at,
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );
        assert!(root.is_expired_at(verified_at));

        let lineage_store = InMemoryLineageStore::new();
        lineage_store.record(root.vaid_id(), None);
        let revocation = InMemoryRevocationList::assume_nothing_revoked();
        let assembled = assemble_lineage(&root, &lineage_store);
        let rev_status = match &assembled {
            LineageAssembly::Complete(c) => revocation.check_lineage(c),
            LineageAssembly::Incomplete => RevocationStatus::Unavailable,
        };
        // verify_vaid_standing checks expiry against Utc::now() internally via
        // Vaid::is_expired(); this fixture's clock is in the past relative to
        // "now" by construction (base_issued is a fixed historical instant),
        // so the real is_expired() path is what actually fires here, not a
        // simulated clock.
        let verdict = verify_vaid_standing(&kernel_pub, &root, rev_status);
        assert_eq!(verdict, VaidVerdict::Expired, "fixture bug: expected Expired verdict");

        let nonce = to_hex(&[0x05; 16]);
        let body = br#"{"action":"synthetic_task_step","params":{}}"#;
        let payload = request_payload(root.vaid_id(), "/v1/synthetic/task", body, verified_at, &nonce);
        let signature = sign_payload(&payload, &holder_kp);
        let pop_ok = verify_signed_payload(&payload, holder_kp.public_key().as_ref(), signature.as_ref());

        let (verification_outcome, authority_assessment, reason) = interop_outcome(verdict, pop_ok);

        write_vector(
            "expired_badge",
            json!({
                "_comment": "A validly-signed root VAID presented after its own \
                             expires_at. The request's proof-of-possession \
                             signature itself still verifies (the holder key is \
                             fine); only the badge's own expiry fails, via the \
                             real Vaid::is_expired_at (document.rs:487-491) and \
                             verify_vaid_standing (verify.rs:341-...).",
                "scenario": "expired-badge",
                "vaid_document": vaid_to_json(&root),
                "kernel_public_key_hex": to_hex(&kernel_pub),
                "holder_public_key_hex": to_hex(holder_kp.public_key().as_ref()),
                "verified_at": verified_at.to_rfc3339(),
                "request": {
                    "payload": payload,
                    "signature_hex": to_hex(signature.as_ref()),
                },
                "vaid_verdict": verdict_label(verdict),
                "pop_signature_verifies": pop_ok,
                "expected": {
                    "verification_outcome": verification_outcome,
                    "authority_assessment": authority_assessment,
                    "reason": reason,
                    "note": "VaidVerdict::Expired is a conclusive, non-ambiguous finding in VAID's own 11-state verdict -- exactly the kind of case NOT_AUTHORISED exists for, with reason 'expired'. NOT_AUTHORISED is proposed by Solara, to be agreed with DigiEmu.",
                },
            }),
        );
    }

    // ─── 6. tampered_request ────────────────────────────────────────────────
    {
        let holder_kp = fresh_keypair(&rng);
        let root_uuid = Uuid::new_v4();
        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            holder_kp.public_key().as_ref().to_vec(),
            root_uuid,
            "root-agent",
            base_issued,
            base_issued + Duration::hours(24),
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );

        let lineage_store = InMemoryLineageStore::new();
        lineage_store.record(root.vaid_id(), None);
        let revocation = InMemoryRevocationList::assume_nothing_revoked();
        let assembled = assemble_lineage(&root, &lineage_store);
        let rev_status = match &assembled {
            LineageAssembly::Complete(c) => revocation.check_lineage(c),
            LineageAssembly::Incomplete => RevocationStatus::Unavailable,
        };
        let verdict = verify_vaid_standing(&kernel_pub, &root, rev_status);

        let action_at = base_issued + Duration::minutes(10);
        let nonce = to_hex(&[0x06; 16]);
        let original_body = br#"{"action":"synthetic_task_step","params":{"amount":1}}"#;
        let payload = request_payload(root.vaid_id(), "/v1/synthetic/task", original_body, action_at, &nonce);
        let signature = sign_payload(&payload, &holder_kp);

        // Tamper AFTER signing: a different body, same signature, same
        // declared body_sha256 field left untouched in the payload struct —
        // i.e. the request as re-presented to a verifier now carries a body
        // that does not match what was signed.
        let tampered_body = br#"{"action":"synthetic_task_step","params":{"amount":1000}}"#;
        let tampered_payload = request_payload(root.vaid_id(), "/v1/synthetic/task", tampered_body, action_at, &nonce);
        let pop_ok = verify_signed_payload(&tampered_payload, holder_kp.public_key().as_ref(), signature.as_ref());
        assert!(!pop_ok, "fixture bug: tampered payload must not verify");

        let (verification_outcome, authority_assessment, reason) = interop_outcome(verdict, pop_ok);

        write_vector(
            "tampered_request",
            json!({
                "_comment": "A request originally signed over one body, then \
                             re-presented with a different body (and therefore a \
                             different body_sha256) but the SAME detached \
                             signature. verify_signed_payload \
                             (crates/vaid-pop/src/vaid_pop.rs:42-53) recomputes \
                             the JCS/SHA-256 digest of the payload AS PRESENTED \
                             and the Ed25519 check fails. The VAID document \
                             itself is untouched and authentic -- the defect is \
                             in the request, not the badge.",
                "scenario": "tampered-request",
                "vaid_document": vaid_to_json(&root),
                "kernel_public_key_hex": to_hex(&kernel_pub),
                "holder_public_key_hex": to_hex(holder_kp.public_key().as_ref()),
                "original_request": { "payload": payload, "signature_hex": to_hex(signature.as_ref()) },
                "presented_request": { "payload": tampered_payload, "signature_hex": to_hex(signature.as_ref()) },
                "vaid_verdict": verdict_label(verdict),
                "pop_signature_verifies": pop_ok,
                "expected": {
                    "verification_outcome": verification_outcome,
                    "authority_assessment": authority_assessment,
                    "reason": reason,
                },
            }),
        );
    }

    // ─── 7. revoked_before_action ───────────────────────────────────────────
    {
        let holder_kp = fresh_keypair(&rng);
        let root_uuid = Uuid::new_v4();
        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            holder_kp.public_key().as_ref().to_vec(),
            root_uuid,
            "root-agent",
            base_issued,
            base_issued + Duration::hours(24),
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );

        let lineage_store = InMemoryLineageStore::new();
        lineage_store.record(root.vaid_id(), None);
        let revocation = InMemoryRevocationList::new();
        // Revoked before the action is attempted.
        revocation.revoke(root.vaid_id());

        let action_at = base_issued + Duration::hours(1);
        let assembled = assemble_lineage(&root, &lineage_store);
        let rev_status = match &assembled {
            LineageAssembly::Complete(c) => revocation.check_lineage(c),
            LineageAssembly::Incomplete => RevocationStatus::Unavailable,
        };
        assert_eq!(rev_status, RevocationStatus::Revoked);
        let verdict = verify_vaid_standing(&kernel_pub, &root, rev_status);

        let nonce = to_hex(&[0x07; 16]);
        let body = br#"{"action":"synthetic_task_step","params":{}}"#;
        let payload = request_payload(root.vaid_id(), "/v1/synthetic/task", body, action_at, &nonce);
        let signature = sign_payload(&payload, &holder_kp);
        let pop_ok = verify_signed_payload(&payload, holder_kp.public_key().as_ref(), signature.as_ref());

        let (verification_outcome, authority_assessment, reason) = interop_outcome(verdict, pop_ok);

        write_vector(
            "revoked_before_action",
            json!({
                "_comment": "The VAID is revoked in InMemoryRevocationList \
                             (crates/vaid-mint/src/revocation.rs:219-222) BEFORE \
                             the action it signs a request for. A verifier \
                             consulting revocation at or after action_at sees \
                             RevocationStatus::Revoked and VaidVerdict::Revoked.",
                "scenario": "revoked-before-action",
                "vaid_document": vaid_to_json(&root),
                "kernel_public_key_hex": to_hex(&kernel_pub),
                "holder_public_key_hex": to_hex(holder_kp.public_key().as_ref()),
                "revoked_at_relative_to_action": "before",
                "action_at": action_at.to_rfc3339(),
                "request": { "payload": payload, "signature_hex": to_hex(signature.as_ref()) },
                "revocation_status": format!("{rev_status:?}"),
                "vaid_verdict": verdict_label(verdict),
                "pop_signature_verifies": pop_ok,
                "expected": {
                    "verification_outcome": verification_outcome,
                    "authority_assessment": authority_assessment,
                    "reason": reason,
                },
            }),
        );
    }

    // ─── 8. revoked_after_action ────────────────────────────────────────────
    {
        let holder_kp = fresh_keypair(&rng);
        let root_uuid = Uuid::new_v4();
        let root = mint_signed_vaid(
            &kernel_kp,
            &kernel_thumbprint,
            holder_kp.public_key().as_ref().to_vec(),
            root_uuid,
            "root-agent",
            base_issued,
            base_issued + Duration::hours(24),
            None,
            vec![ScopeBoundaryEntry::prefix("digiemu.synthetic.task")],
            vec!["execute".to_string()],
        );

        let lineage_store = InMemoryLineageStore::new();
        lineage_store.record(root.vaid_id(), None);
        let revocation = InMemoryRevocationList::assume_nothing_revoked();

        // The action happens first, while the VAID is still clean.
        let action_at = base_issued + Duration::hours(1);
        let nonce = to_hex(&[0x08; 16]);
        let body = br#"{"action":"synthetic_task_step","params":{}}"#;
        let payload = request_payload(root.vaid_id(), "/v1/synthetic/task", body, action_at, &nonce);
        let signature = sign_payload(&payload, &holder_kp);
        let pop_ok_at_action_time = verify_signed_payload(&payload, holder_kp.public_key().as_ref(), signature.as_ref());

        // Revocation is recorded strictly AFTER the action.
        let revoked_at = base_issued + Duration::hours(2);
        revocation.revoke(root.vaid_id());

        // A verifier checking NOW (after revoked_at) cannot ask "was this
        // revoked at action_at" -- InMemoryRevocationList::check_lineage
        // (revocation.rs:248-258) is a plain set-membership query with no
        // timestamp on the revocation entry at all. It returns Revoked
        // unconditionally, regardless of when the action happened.
        let assembled = assemble_lineage(&root, &lineage_store);
        let rev_status_checked_now = match &assembled {
            LineageAssembly::Complete(c) => revocation.check_lineage(c),
            LineageAssembly::Incomplete => RevocationStatus::Unavailable,
        };
        assert_eq!(rev_status_checked_now, RevocationStatus::Revoked);
        let verdict_checked_now = verify_vaid_standing(&kernel_pub, &root, rev_status_checked_now);

        // Deliberately NOT the generic interop_outcome mapping for this case.
        // interop_outcome would read VaidVerdict::Revoked as authority
        // REVOKED, which is what a naive "check now" verifier computes but
        // is not something the evidence actually settles: VAID records no
        // revocation timestamp today (revocation.rs:181-184, 219-222), so
        // this check cannot establish whether the revocation preceded or
        // followed the action. That is exactly the open question Section 7
        // names. Authority here is INSUFFICIENT_EVIDENCE with reason
        // "revocation_order_unknown", not REVOKED.
        let (verification_outcome, _generic_authority, _generic_reason) =
            interop_outcome(verdict_checked_now, pop_ok_at_action_time);
        let authority_assessment = "INSUFFICIENT_EVIDENCE";
        let reason = Some("revocation_order_unknown");

        write_vector(
            "revoked_after_action",
            json!({
                "_comment": "The action is taken and signed WHILE the VAID is \
                             still clean; revocation is recorded strictly \
                             afterward. This is the ordering gap named in \
                             DIGIEMU-VAID-INT-001-v0.1.md Section 4/7: \
                             InMemoryRevocationList carries no timestamp on a \
                             revocation entry (revocation.rs:181-184, \
                             219-222), so a verifier checking after revoked_at \
                             gets RevocationStatus::Revoked/VaidVerdict::Revoked \
                             REGARDLESS of whether the action it is being asked \
                             about happened before or after that revocation. \
                             VAID provides no mechanism to recover 'was this \
                             VAID revoked AT action_at' from this check alone.",
                "scenario": "revoked-after-action",
                "vaid_document": vaid_to_json(&root),
                "kernel_public_key_hex": to_hex(&kernel_pub),
                "holder_public_key_hex": to_hex(holder_kp.public_key().as_ref()),
                "action_at": action_at.to_rfc3339(),
                "revoked_at": revoked_at.to_rfc3339(),
                "request": { "payload": payload, "signature_hex": to_hex(signature.as_ref()) },
                "pop_signature_verifies_at_action_time": pop_ok_at_action_time,
                "revocation_status_if_checked_after_revoked_at": format!("{rev_status_checked_now:?}"),
                "vaid_verdict_if_checked_after_revoked_at": verdict_label(verdict_checked_now),
                "expected": {
                    "verification_outcome": verification_outcome,
                    "authority_assessment": authority_assessment,
                    "reason": reason,
                    "note": "VAID records no revocation timestamp today, so this check cannot establish whether the revocation happened before or after the action -- a naive 'check revocation now' verifier would read VaidVerdict::Revoked as authority REVOKED, but that is not something the evidence settles here: authority was VALID at the moment the action was actually taken, and the current revocation seam has no way to recover that. This IS the gap Section 7's open question on independent revocation ordering is about, stated plainly rather than resolved.",
                },
            }),
        );
    }

    eprintln!("done.");
}
