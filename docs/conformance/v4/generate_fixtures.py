"""Deterministic fixture generator for the VAID interop vector pack.

Regenerates every fixture in this pack using ONLY the public
solara-associates/vaid repository's own `vaid_mint` / `vaid_pop` Python
packages (installed editable from a clean clone of origin/main at commit
abafcd9), and ONLY fixed, published or locally-declared seeds -- never a
random key or the wall clock.

Determinism strategy: the real `ReferenceIssuer` / `MintService` code paths
are exercised unmodified EXCEPT for two injection points inside
`vaid_mint.issuer` that are inherently non-deterministic in the library
(`uuid.uuid4()` for vaid_id/agent_id, and `datetime.now(timezone.utc)` for
issued_at) -- both are deterministic in every other respect (fixed Ed25519
seeds, fixed trust_domain, fixed tenant_id, fixed scope/capability sets,
fixed PoP nonces and timestamps), so the resulting signed bytes are fully
reproducible from the committed inputs in this file.

Run twice and diff the output directory to confirm byte-identical fixtures;
see MANIFEST.md for the exact command and SHA-256 of every file produced.
"""
from __future__ import annotations

import datetime as dt_module
import json
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import vaid_mint.document as document_mod
import vaid_mint.issuer as issuer_mod
import vaid_mint.mint as mint_mod
from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, build_mint_pop_payload
from vaid_mint.document import prefix_entry
from vaid_mint.error import UnauthorizedError
from vaid_mint.mint_types import MintPop
from vaid_mint.verify import verify_vaid_authenticity, verify_vaid_standing
from vaid_pop import RequestSigner, canonical_request_signing_bytes

OUT = Path(__file__).parent / "fixtures-out"

# Published test-only kernel seed for the vaid.example trust domain --
# docs/a2a/v1/vectors/generate_vectors.py:41 in solara-associates/vaid.
KERNEL_SEED = bytes([0x42]) * 32
TRUST_DOMAIN = "vaid.example"
TENANT_ID = "interop-vectors-synthetic"

# Fixed, locally-declared holder seeds -- one per holder key needed across
# the scenarios below. Not published elsewhere; declared here so anyone can
# reproduce the exact same keys and signatures byte-for-byte. Never reuse
# these seeds for anything outside this interop vector pack.
HOLDER_SEEDS = {
    "single_hop": bytes([0x01]) * 32,
    "one_hop_parent": bytes([0x02]) * 32,
    "one_hop_child": bytes([0x03]) * 32,
    "scope_widened_parent": bytes([0x04]) * 32,
    "scope_widened_attempt": bytes([0x05]) * 32,
    "expired_badge": bytes([0x09]) * 32,
    "revoked_before_action": bytes([0x0b]) * 32,
    "incomplete_chain_parent": bytes([0x0d]) * 32,
    "incomplete_chain_child": bytes([0x0e]) * 32,
}


def holder_key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(HOLDER_SEEDS[name])


# ---------------------------------------------------------------------------
# Determinism shims for vaid_mint.issuer -- see module docstring.
# ---------------------------------------------------------------------------


class _DeterministicIds:
    """Deterministic UUID5 generator scoped to one scenario. Resetting the
    counter at the start of each scenario and calling mint operations in a
    fixed order makes every id reproducible run-to-run."""

    def __init__(self, scenario: str):
        self._scenario = scenario
        self._n = 0

    def uuid4(self):  # name matches the uuid module's call site: uuid.uuid4()
        self._n += 1
        return uuid.uuid5(uuid.NAMESPACE_URL, f"vaid-interop-vectors:{self._scenario}:{self._n}")


def _fixed_datetime(iso: str):
    fixed_instant = dt_module.datetime.fromisoformat(iso.replace("Z", "+00:00"))

    class _FixedDateTime(dt_module.datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed_instant

    return _FixedDateTime


def deterministic_mint(scenario: str, issued_at_iso: str):
    """Patch vaid_mint.issuer's uuid and datetime for the duration of one
    scenario's mint calls. Caller must call .restore() when done."""
    orig_uuid, orig_datetime = issuer_mod.uuid, issuer_mod.datetime
    orig_mint_datetime = mint_mod.datetime
    fixed_dt = _fixed_datetime(issued_at_iso)
    issuer_mod.uuid = _DeterministicIds(scenario)
    issuer_mod.datetime = fixed_dt
    mint_mod.datetime = fixed_dt

    class _Ctx:
        def restore(self_inner):
            issuer_mod.uuid = orig_uuid
            issuer_mod.datetime = orig_datetime
            mint_mod.datetime = orig_mint_datetime

    return _Ctx()


# ---------------------------------------------------------------------------
# Scenario builders
# ---------------------------------------------------------------------------

ISSUED_AT = "2026-12-07T00:00:00Z"

# Positive-control badges must stand for live runs anywhere in
# 2026-12-07T00:00:00Z .. 2026-12-19T00:00:00Z (the window Habiru's team was
# given for v3). 288h (12 days) from ISSUED_AT lands expires_at exactly at
# 2026-12-19T00:00:00Z, so the whole window is covered (is_expired is a
# strict now > expires_at, so the badge still stands AT expires_at). Was
# 168h in v2; the only reason to grow it is to span this window -- it
# changes no other behaviour (mint_child's expiry clamp still applies
# unchanged, see issuer.py vaid#79).
VAID_TTL_HOURS = 288

# The single fixed "verification instant" used for every is_expired check in this
# generator (vaid_mint.document.is_expired reads the wall clock; patched here to a
# constant so expiry verdicts do not depend on when this script happens to run).
# Equal to ISSUED_AT so the non-expired scenarios (minted at ISSUED_AT, TTL
# VAID_TTL_HOURS) are correctly not-yet-expired, and the expired_badge scenario
# (minted in 2020) is correctly expired against this same fixed point.
VERIFY_NOW = ISSUED_AT


def new_issuer_and_mint(max_delegation_depth=None, assume_nothing_revoked=False):
    issuer = ReferenceIssuer.from_seed(KERNEL_SEED, VAID_TTL_HOURS, TRUST_DOMAIN)
    if assume_nothing_revoked:
        # Vouching posture, named explicitly (ReferenceIssuer.assuming_nothing_revoked):
        # needed so the positive-control scenarios can reach RevocationStatus.NOT_REVOKED
        # rather than the (correct, fail-closed) default UNAVAILABLE of an issuer whose
        # revocation store has never been populated.
        issuer = issuer.assuming_nothing_revoked()
    audit = InMemoryAudit()
    svc = MintService(issuer, audit, max_delegation_depth=max_delegation_depth)
    return issuer, svc


def pop_for(seed: VaidSeed, registered_key: bytes, signing_key: Ed25519PrivateKey, nonce: str, issued_at: str) -> MintPop:
    payload = build_mint_pop_payload(seed, public_key_der=registered_key, nonce=nonce, issued_at=issued_at)
    digest = canonical_request_signing_bytes(payload)
    return MintPop(nonce=nonce, issued_at=issued_at, signature=signing_key.sign(digest))


def scenario_valid_single_hop():
    ctx = deterministic_mint("valid_single_hop", ISSUED_AT)
    try:
        issuer, svc = new_issuer_and_mint(assume_nothing_revoked=True)
        k = holder_key("single_hop")
        pub = k.public_key().public_bytes_raw()
        seed = VaidSeed(
            agent_class="root-agent",
            version="v4",
            tenant_id=TENANT_ID,
            scope_boundary=[prefix_entry("interop.synthetic.task")],
            capability_set=["execute"],
            public_key_der=pub,
        )
        pop = pop_for(seed, pub, k, "mint-nonce-single-hop-0001", ISSUED_AT)
        vaid = svc.mint_root(seed, pop)

        signer = RequestSigner(vaid=vaid, private_key=k)
        headers = signer.sign_headers(
            "POST",
            "/interop/synthetic/task/execute",
            b'{"action":"execute_task"}',
            now=dt_module.datetime.fromisoformat("2026-12-07T00:05:00+00:00"),
            nonce="request-nonce-single-hop-0001",
        )
        assert verify_vaid_authenticity(issuer.kernel_public_key(), vaid)
        verdict = verify_vaid_standing(issuer.kernel_public_key(), vaid, issuer.revocation_status(vaid))
        return {
            "case": "valid_single_hop",
            "description": "A root agent VAID, no delegation, a validly signed request. The positive control.",
            "kernel_public_key_hex": issuer.kernel_public_key().hex(),
            "vaid_document": vaid,
            "request": {
                "method": "POST",
                "path": "/interop/synthetic/task/execute",
                "body_hex": b'{"action":"execute_task"}'.hex(),
                "holder_public_key_hex": pub.hex(),
                "headers": headers,
            },
            "pop_verified": True,
            "verification_outcome": "PASS",
            "verdict_code": verdict.code,
            "authority_assessment": "VALID",
            "reason": None,
        }
    finally:
        ctx.restore()


def scenario_valid_one_hop_delegation():
    # v4: scenario tag changed from "valid_one_hop_delegation" to
    # "valid_one_hop_delegation_v4" so the deterministic UUID5 ids below are
    # a fresh root/child pair, not the v1-v3 root that revocation-list.json
    # happens to revoke (see CHANGES.md v3 -> v4). The "case" field below is
    # unchanged -- only the ids used to derive vaid_id/agent_id move.
    ctx = deterministic_mint("valid_one_hop_delegation_v4", ISSUED_AT)
    try:
        issuer, svc = new_issuer_and_mint(max_delegation_depth=1, assume_nothing_revoked=True)
        pk = holder_key("one_hop_parent")
        p_pub = pk.public_key().public_bytes_raw()
        parent_seed = VaidSeed(
            agent_class="root-agent",
            version="v4",
            tenant_id=TENANT_ID,
            scope_boundary=[prefix_entry("interop.synthetic")],
            capability_set=["execute", "delegate"],
            public_key_der=p_pub,
        )
        parent_pop = pop_for(parent_seed, p_pub, pk, "mint-nonce-one-hop-parent-0001", ISSUED_AT)
        parent = svc.mint_root(parent_seed, parent_pop)

        ck = holder_key("one_hop_child")
        c_pub = ck.public_key().public_bytes_raw()
        child_seed = VaidSeed(
            agent_class="sub-agent",
            version="v4",
            tenant_id=TENANT_ID,
            parent_vaid=parent["vaid_id"],
            scope_boundary=[prefix_entry("interop.synthetic.task")],
            capability_set=["execute"],
            public_key_der=c_pub,
        )
        child_pop = pop_for(child_seed, c_pub, ck, "mint-nonce-one-hop-child-0001", ISSUED_AT)
        child = svc.mint_child(child_seed, parent, child_pop).vaid

        # v4: the child now signs and presents a request, the same
        # request-signing scheme valid_single_hop uses, over the child's own
        # (narrower) badge -- v1-v3 shipped no request for this vector.
        signer = RequestSigner(vaid=child, private_key=ck)
        headers = signer.sign_headers(
            "POST",
            "/interop/synthetic/task/execute",
            b'{"action":"execute_task"}',
            now=dt_module.datetime.fromisoformat("2026-12-07T00:15:00+00:00"),
            nonce="request-nonce-one-hop-delegation-0001",
        )

        assert verify_vaid_authenticity(issuer.kernel_public_key(), child)
        verdict = verify_vaid_standing(issuer.kernel_public_key(), child, issuer.revocation_status(child))
        return {
            "case": "valid_one_hop_delegation",
            "description": "A root delegates one level (depth 1, the shipped default) to a sub-agent whose scope and capabilities are checked-narrower; the sub-agent's request verifies.",
            "kernel_public_key_hex": issuer.kernel_public_key().hex(),
            "root_vaid_document": parent,
            "child_vaid_document": child,
            "request": {
                "method": "POST",
                "path": "/interop/synthetic/task/execute",
                "body_hex": b'{"action":"execute_task"}'.hex(),
                "holder_public_key_hex": c_pub.hex(),
                "headers": headers,
            },
            "pop_verified": True,
            "verification_outcome": "PASS",
            "verdict_code": verdict.code,
            "authority_assessment": "VALID",
            "reason": None,
        }
    finally:
        ctx.restore()


def scenario_scope_widened_on_delegation():
    ctx = deterministic_mint("scope_widened_on_delegation", ISSUED_AT)
    try:
        issuer, svc = new_issuer_and_mint(max_delegation_depth=1)
        pk = holder_key("scope_widened_parent")
        p_pub = pk.public_key().public_bytes_raw()
        parent_seed = VaidSeed(
            agent_class="root-agent",
            version="v4",
            tenant_id=TENANT_ID,
            scope_boundary=[prefix_entry("interop.synthetic.task")],
            capability_set=["execute"],
            public_key_der=p_pub,
        )
        parent_pop = pop_for(parent_seed, p_pub, pk, "mint-nonce-scope-widened-parent-0001", ISSUED_AT)
        parent = svc.mint_root(parent_seed, parent_pop)

        ck = holder_key("scope_widened_attempt")
        c_pub = ck.public_key().public_bytes_raw()
        child_seed = VaidSeed(
            agent_class="sub-agent",
            version="v4",
            tenant_id=TENANT_ID,
            parent_vaid=parent["vaid_id"],
            scope_boundary=[prefix_entry("interop.synthetic")],  # WIDER than parent's
            capability_set=["execute"],
            public_key_der=c_pub,
        )
        child_pop = pop_for(child_seed, c_pub, ck, "mint-nonce-scope-widened-attempt-0001", ISSUED_AT)
        refusal = None
        try:
            svc.mint_child(child_seed, parent, child_pop)
        except UnauthorizedError as exc:
            refusal = str(exc)

        assert refusal is not None, "expected mint_child to refuse the widened scope"
        return {
            "case": "scope_widened_on_delegation",
            "description": "An attempted delegation whose requested scope is not contained by the parent's. No child VAID is ever issued -- mint_child refuses before any key work.",
            "kernel_public_key_hex": issuer.kernel_public_key().hex(),
            "root_vaid_document": parent,
            "child_vaid_document": None,
            "mint_child_refusal": refusal,
            "verification_outcome": "FAIL",
            "authority_assessment": "NOT_AUTHORISED",
            "reason": "scope_widened",
        }
    finally:
        ctx.restore()


def scenario_expired_badge():
    ctx = deterministic_mint("expired_badge", "2020-01-01T00:00:00Z")
    try:
        issuer, svc = new_issuer_and_mint(assume_nothing_revoked=True)
        k = holder_key("expired_badge")
        pub = k.public_key().public_bytes_raw()
        seed = VaidSeed(
            agent_class="root-agent",
            version="v4",
            tenant_id=TENANT_ID,
            scope_boundary=[prefix_entry("interop.synthetic.task")],
            capability_set=["execute"],
            public_key_der=pub,
        )
        pop = pop_for(seed, pub, k, "mint-nonce-expired-badge-0001", "2020-01-01T00:00:00Z")
        vaid = svc.mint_root(seed, pop)  # expires_at = 2020-01-08T00:00:00Z (VAID_TTL_HOURS)

        signer = RequestSigner(vaid=vaid, private_key=k)
        headers = signer.sign_headers(
            "POST",
            "/interop/synthetic/task/execute",
            b'{"action":"execute_task"}',
            now=dt_module.datetime.fromisoformat("2026-12-07T00:00:00+00:00"),
            nonce="request-nonce-expired-badge-0001",
        )
        assert verify_vaid_authenticity(issuer.kernel_public_key(), vaid)
        return {
            "case": "expired_badge",
            "description": "A validly signed root VAID presented after its own expires_at. The request's own signature still verifies; only the badge is expired.",
            "kernel_public_key_hex": issuer.kernel_public_key().hex(),
            "vaid_document": vaid,
            "request": {
                "method": "POST",
                "path": "/interop/synthetic/task/execute",
                "body_hex": b'{"action":"execute_task"}'.hex(),
                "holder_public_key_hex": pub.hex(),
                "headers": headers,
                "note": "signed well after the badge's own expires_at; the request signature itself verifies, the badge does not stand",
            },
            "pop_verified": True,
            "verification_outcome": "PASS",
            "authority_assessment": "NOT_AUTHORISED",
            "reason": "expired",
        }
    finally:
        ctx.restore()


def scenario_revoked_before_action():
    name = "revoked_before_action"
    ctx = deterministic_mint(name, ISSUED_AT)
    try:
        issuer, svc = new_issuer_and_mint(assume_nothing_revoked=True)
        k = holder_key(name)
        pub = k.public_key().public_bytes_raw()
        seed = VaidSeed(
            agent_class="root-agent",
            version="v4",
            tenant_id=TENANT_ID,
            scope_boundary=[prefix_entry("interop.synthetic.task")],
            capability_set=["execute"],
            public_key_der=pub,
        )
        pop = pop_for(seed, pub, k, f"mint-nonce-{name}-0001", ISSUED_AT)
        vaid = svc.mint_root(seed, pop)

        issuer.revoke(vaid["vaid_id"])
        signer = RequestSigner(vaid=vaid, private_key=k)
        headers = signer.sign_headers(
            "POST",
            "/interop/synthetic/task/execute",
            b'{"action":"execute_task"}',
            now=dt_module.datetime.fromisoformat("2026-12-07T00:10:00+00:00"),
            nonce=f"request-nonce-{name}-0001",
        )

        status = issuer.revocation_status(vaid)
        assert status.name == "REVOKED"

        assert verify_vaid_authenticity(issuer.kernel_public_key(), vaid)
        return {
            "case": name,
            "description": "The VAID is revoked, then a request is signed with it.",
            "kernel_public_key_hex": issuer.kernel_public_key().hex(),
            "vaid_document": vaid,
            "request": {
                "method": "POST",
                "path": "/interop/synthetic/task/execute",
                "body_hex": b'{"action":"execute_task"}'.hex(),
                "holder_public_key_hex": pub.hex(),
                "headers": headers,
            },
            "revoked_at_check": "before the request was signed",
            "revocation_status_observed": status.name,
            "pop_verified": True,
            "verification_outcome": "PASS",
            "authority_assessment": "REVOKED",
            "reason": None,
        }
    finally:
        ctx.restore()


def scenario_incomplete_chain():
    """A genuine one-hop delegation, minted normally, where the vector pack
    deliberately ships only the CHILD document and withholds the root.

    A verifier handed only this file cannot resolve the child's parent_vaid:
    lineage assembly is Incomplete under spec R.4.2, which the RevocationCheck
    seam MUST report as Unavailable under R.4.3, and verification MUST fail
    closed under R.4.5 -- regardless of what revocation-list.json says, since
    the check is never reached with a complete lineage.

    root_vaid_document is included for provenance (so this file's own
    kernel_signature chain can be audited) but is clearly marked as NOT part
    of what the verifier is given to resolve lineage from; see README.md.
    """
    ctx = deterministic_mint("incomplete_chain", ISSUED_AT)
    try:
        issuer, svc = new_issuer_and_mint(max_delegation_depth=1, assume_nothing_revoked=True)
        pk = holder_key("incomplete_chain_parent")
        p_pub = pk.public_key().public_bytes_raw()
        parent_seed = VaidSeed(
            agent_class="root-agent",
            version="v4",
            tenant_id=TENANT_ID,
            scope_boundary=[prefix_entry("interop.synthetic")],
            capability_set=["execute", "delegate"],
            public_key_der=p_pub,
        )
        parent_pop = pop_for(parent_seed, p_pub, pk, "mint-nonce-incomplete-chain-parent-0001", ISSUED_AT)
        parent = svc.mint_root(parent_seed, parent_pop)

        ck = holder_key("incomplete_chain_child")
        c_pub = ck.public_key().public_bytes_raw()
        child_seed = VaidSeed(
            agent_class="sub-agent",
            version="v4",
            tenant_id=TENANT_ID,
            parent_vaid=parent["vaid_id"],
            scope_boundary=[prefix_entry("interop.synthetic.task")],
            capability_set=["execute"],
            public_key_der=c_pub,
        )
        child_pop = pop_for(child_seed, c_pub, ck, "mint-nonce-incomplete-chain-child-0001", ISSUED_AT)
        child = svc.mint_child(child_seed, parent, child_pop).vaid

        assert verify_vaid_authenticity(issuer.kernel_public_key(), child)
        return {
            "case": "incomplete_chain",
            "description": "A genuine one-hop delegation; the pack deliberately withholds the root so a verifier cannot resolve the child's parent_vaid. Lineage assembly is Incomplete (R.4.2); the correct result is Unavailable (R.4.3), fail closed (R.4.5).",
            "kernel_public_key_hex": issuer.kernel_public_key().hex(),
            "child_vaid_document": child,
            "root_vaid_document_withheld": True,
            "root_vaid_id_referenced_by_child": parent["vaid_id"],
            "note": "root_vaid_document is NOT included in this fixture on purpose. A verifier resolving lineage from only the document(s) in this pack cannot complete the child's ancestry, so lineage assembly is Incomplete and the RevocationCheck seam must return Unavailable, independent of revocation-list.json's contents.",
            "verification_outcome": "FAIL",
            "authority_assessment": "UNAVAILABLE",
            "reason": "incomplete_lineage",
        }
    finally:
        ctx.restore()


def main():
    import shutil

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    orig_document_datetime = document_mod.datetime
    document_mod.datetime = _fixed_datetime(VERIFY_NOW)

    scenarios = [
        scenario_valid_single_hop(),
        scenario_valid_one_hop_delegation(),
        scenario_scope_widened_on_delegation(),
        scenario_expired_badge(),
        scenario_revoked_before_action(),
        scenario_incomplete_chain(),
    ]

    document_mod.datetime = orig_document_datetime

    for s in scenarios:
        path = OUT / f"{s['case']}.json"
        path.write_text(json.dumps(s, indent=2, sort_keys=False) + "\n")
        print(f"wrote {path.name}")


if __name__ == "__main__":
    main()
