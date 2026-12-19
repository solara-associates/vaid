#!/usr/bin/env python3
"""Runnable end-to-end worked example: WAG x VAID composition for WIMSE.

    .venv/bin/python demo.py

Walks every unit in order and prints what it proves at each step:
Unit 2 (WAG grant) -> Unit 3 (compose with VAID delegation) ->
Unit 4 (evidence receipt) -> Unit 5 (withdrawal: cascade revocation,
fail-closed on state loss).

Everything here runs locally and hermetically: a local/dev SVID (see
``devpki.py``), an in-process WAG Authorization Server stub (see ``wag.py``),
and an in-process VAID mint/issuer with an explicit, durable (for the life of
this process) revocation backend. No network call, no real SPIRE, no real
AS. See each module's docstring for exactly what is stubbed.
"""

from __future__ import annotations

import os

from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, prefix_entry
from vaid_mint.error import UnauthorizedError
from vaid_mint.revocation import InMemoryLineageStore, InMemoryRevocationList, RevocationBackend, RevocationStatus
from vaid_mint.verify import ExpectedCaller, VaidVerdict, verify_vaid_standing_bound

from wag_vaid_interop.compose import delegate_to_wag_actor, mint_delegator_root
from wag_vaid_interop.devpki import issue_dev_svid
from wag_vaid_interop.evidence import emit_receipt
from wag_vaid_interop.holder import make_mint_pop, make_svid_possession, operating_keypair
from wag_vaid_interop.realsvid import load_real_svid, real_svid_available
from wag_vaid_interop.wag import WipRegistry, WorkloadIdentityProvider, verify_wag

#: Set WAG_REAL_SPIRE_DIR=spire/out (after running spire/run_real_spire.sh,
#: which requires Docker) to mint Agent A's root VAID over a real
#: SPIRE-issued SVID instead of the local in-process CA stub in devpki.py.
#: Unset (the default) keeps this demo hermetic.
REAL_SPIRE_DIR = os.environ.get("WAG_REAL_SPIRE_DIR")


def banner(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    trust_domain = "wag-vaid-interop.test"
    tenant_id = "acme"

    # --- Unit 2: WAG grant -------------------------------------------------
    banner("Unit 2 — WAG grant: Agent B authenticates as a workload")
    wip = WorkloadIdentityProvider(issuer="https://wip.acme-platform.example")
    registry = WipRegistry()
    registry.register(wip)
    relying_party_audience = "https://relying-party.example/mcp"

    wag_assertion = wip.issue_wag(
        agent_sub="agent-b-0001",
        audience=relying_party_audience,
        scope="act-on-request",
        nickname="Agent B (actor)",
    )
    print(f"WIP {wip.issuer!r} issued a WAG assertion for sub=agent-b-0001")

    actor = verify_wag(registry, wag_assertion, audience=relying_party_audience)
    print(f"Relying party verified it: AgentRecord(iss={actor.iss!r}, sub={actor.sub!r})")

    # --- Unit 3: compose with VAID -----------------------------------------
    banner("Unit 3 — Compose: Agent A delegates a narrower VAID to actor B")

    if REAL_SPIRE_DIR:
        svid = load_real_svid(REAL_SPIRE_DIR)
        trust_domain = svid.trust_domain
        print(f"Agent A's SVID: {svid.spiffe_id!r} (REAL SPIRE: spire/run_real_spire.sh, {REAL_SPIRE_DIR})")
    else:
        svid = issue_dev_svid(trust_domain, "agent/a")
        print(f"Agent A's dev SVID: {svid.spiffe_id!r} (local CA, not a running SPIRE)")

    audit = InMemoryAudit()
    issuer = ReferenceIssuer.ephemeral(1, trust_domain)
    revoked = InMemoryRevocationList.assume_nothing_revoked()
    lineage = InMemoryLineageStore()
    issuer.with_revocation_backend(RevocationBackend(check=revoked, lineage=lineage))
    mint = MintService(issuer, audit)

    a_key, a_pub = operating_keypair()
    root_seed = VaidSeed(
        agent_class="delegator",
        version="1.0.0",
        tenant_id=tenant_id,
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read", "write"],
        public_key_der=a_pub,
    )
    root_pop = make_mint_pop(root_seed, a_pub, a_key)
    svid_possession = make_svid_possession(svid.leaf_key, a_pub)

    root_result = mint_delegator_root(
        mint,
        audit,
        trust_bundle_der=svid.trust_bundle_der,
        trust_domain=trust_domain,
        seed=root_seed,
        svid_leaf_der=svid.leaf_der,
        svid_possession=svid_possession,
        pop=root_pop,
    )
    root = root_result.vaid
    print(f"Agent A's root VAID minted: vaid_id={root['vaid_id']} scope={root['scope_boundary']}")

    b_key, b_pub = operating_keypair()
    child_seed = VaidSeed(
        agent_class="actor",
        version="1.0.0",
        tenant_id=tenant_id,
        parent_vaid=root["vaid_id"],
        scope_boundary=[prefix_entry("data.acme.sub")],  # strictly narrower than A's
        capability_set=["read"],  # strictly narrower than A's
        public_key_der=b_pub,
    )
    child_pop = make_mint_pop(child_seed, b_pub, b_key)

    result = delegate_to_wag_actor(
        mint,
        audit,
        root=root,
        root_spiffe_id=root_result.spiffe_id,
        actor=actor,
        child_seed=child_seed,
        child_pop=child_pop,
    )
    print(
        f"Agent B's child VAID minted: vaid_id={result.child_vaid['vaid_id']} "
        f"scope={result.child_vaid['scope_boundary']} "
        f"act={result.act_claim.as_claim()}"
    )
    print(
        f"Relying party can see: child {result.child_vaid['vaid_id']} was authorised by "
        f"root {result.root_vaid['vaid_id']} (SPIFFE {result.root_spiffe_id}), "
        f"acting as WAG identity {result.act_claim.iss}/{result.act_claim.sub}, "
        f"with scope {result.child_vaid['scope_boundary']} strictly inside "
        f"{result.root_vaid['scope_boundary']}."
    )

    # Prove the "no wider than A's" bound is enforced, not merely asserted.
    banner("Unit 3 (continued) — a wider child is refused, by the unmodified mint")
    c_key, c_pub = operating_keypair()
    too_wide_seed = VaidSeed(
        agent_class="actor",
        version="1.0.0",
        tenant_id=tenant_id,
        parent_vaid=root["vaid_id"],
        scope_boundary=[prefix_entry("data")],  # WIDER than A's "data.acme"
        capability_set=["read"],
        public_key_der=c_pub,
    )
    too_wide_pop = make_mint_pop(too_wide_seed, c_pub, c_key)
    try:
        mint.mint_child(too_wide_seed, root, too_wide_pop)
        raise SystemExit("FAIL: a wider child must have been refused")
    except UnauthorizedError as exc:
        print(f"Refused as expected: {exc}")

    expected_caller = ExpectedCaller(tenant_id=tenant_id)
    verdict = verify_vaid_standing_bound(
        issuer.kernel_public_key(), result.child_vaid, issuer.revocation_status(result.child_vaid), expected_caller
    )
    print(f"Verifier reads B's VAID standing right now: {verdict.code!r} (expect valid)")
    assert verdict is VaidVerdict.VALID

    # --- Unit 4: evidence layer ---------------------------------------------
    banner("Unit 4 — Evidence: an execution-provenance receipt, nti.wimse.interop/1-shaped")
    receipt = emit_receipt(
        child_vaid=result.child_vaid,
        act_claim=result.act_claim.as_claim(),
        verdict_code=verdict.code,
        revoked_at=None,
        submission_sealed=True,
    )
    print(
        f"Receipt: signer_id={receipt.signer_id} attempt_id={receipt.attempt_id} "
        f"receipt_id={receipt.receipt_id} receiver_observation={receipt.receiver_observation}"
    )

    # --- Unit 5: withdrawal ---------------------------------------------------
    banner("Unit 5 — Withdrawal: revoke A's root, show B's chain fails closed")
    revoked.revoke(root["vaid_id"])
    revoked_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    print(f"Revoked root {root['vaid_id']} at revoked_at={revoked_at}")

    post_revocation_status = issuer.revocation_status(result.child_vaid)
    post_revocation_verdict = verify_vaid_standing_bound(
        issuer.kernel_public_key(), result.child_vaid, post_revocation_status, expected_caller
    )
    print(
        f"B's child is unchanged bytes, but standing now reads: "
        f"{post_revocation_verdict.code!r} (expect revoked — cascade through the lineage, "
        "not a re-signature of the child)"
    )
    assert post_revocation_verdict is VaidVerdict.REVOKED

    # A SEPARATE receipt for this later observation — never a rewrite of the
    # Unit 4 receipt. Its receiver_observation.revoked_at is the concrete
    # withdrawal binding: VAID's own revocation timestamp, carried into the
    # confirmed receipt schema.
    post_revocation_receipt = emit_receipt(
        child_vaid=result.child_vaid,
        act_claim=result.act_claim.as_claim(),
        verdict_code=post_revocation_verdict.code,
        revoked_at=revoked_at,
        submission_sealed=True,
        attempt_id=receipt.attempt_id,
    )
    print(
        f"Receipt (later observation, same attempt_id={post_revocation_receipt.attempt_id}): "
        f"receiver_observation={post_revocation_receipt.receiver_observation}"
    )
    print(
        f"First receipt's receiver_observation.recorded_at="
        f"{receipt.receiver_observation['recorded_at']} predates this one's "
        f"receiver_observation.revoked_at={post_revocation_receipt.receiver_observation['revoked_at']}: "
        "the first receipt outlived the authority it was recorded under. A verifier MUST "
        "re-check standing at use time; receiver_observation alone, from an earlier receipt, "
        "is not proof of current standing."
    )
    assert receipt.receiver_observation["recorded_at"] <= post_revocation_receipt.receiver_observation["revoked_at"]

    banner("Unit 5 (continued) — fail-closed when standing state is itself lost")
    lineage.clear()  # models a resolver restart: parent_vaid can no longer be resolved
    lost_state_status = issuer.revocation_status(result.child_vaid)
    lost_state_verdict = verify_vaid_standing_bound(
        issuer.kernel_public_key(), result.child_vaid, lost_state_status, expected_caller
    )
    print(
        f"With the lineage resolver's state lost, standing reads: "
        f"{lost_state_verdict.code!r} (expect indeterminate — NEVER valid when the "
        "observation window is unsealed, even though the document's bytes still verify)"
    )
    assert lost_state_status is RevocationStatus.UNAVAILABLE
    assert lost_state_verdict is VaidVerdict.INDETERMINATE
    assert not lost_state_verdict.is_valid()

    # submission_sealed=False: the observer's view of revocation/lineage
    # state is itself unavailable, so revoked_at cannot be known EITHER —
    # unsealed means "I don't know," not "not revoked."
    unsealed_receipt = emit_receipt(
        child_vaid=result.child_vaid,
        act_claim=result.act_claim.as_claim(),
        verdict_code=lost_state_verdict.code,
        revoked_at=None,
        submission_sealed=False,
        attempt_id=receipt.attempt_id,
    )
    print(
        f"Receipt (lineage state lost): receiver_observation={unsealed_receipt.receiver_observation}"
    )
    print(
        "receiver_observation.submission_sealed=False, receiver_observation.revoked_at=None: "
        "unsealed means the revocation question itself is unanswerable right now, not that "
        "the VAID is known-not-revoked — the same fail-closed property Unit 5's INDETERMINATE "
        "verdict carries, now visible in the receipt."
    )
    assert unsealed_receipt.receiver_observation["submission_sealed"] is False
    assert unsealed_receipt.receiver_observation["revoked_at"] is None

    print("\nAll assertions held.")


if __name__ == "__main__":
    main()
