"""Verifiable checks over the same path ``demo.py`` narrates: run with
``pytest``. One behaviour per test, so a regression names what broke instead
of a wall of print output."""

from __future__ import annotations

import pytest
from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, prefix_entry
from vaid_mint.error import UnauthorizedError
from vaid_mint.revocation import InMemoryLineageStore, InMemoryRevocationList, RevocationBackend, RevocationStatus
from vaid_mint.verify import ExpectedCaller, VaidVerdict, verify_vaid_standing_bound

from wag_vaid_interop.compose import delegate_to_wag_actor, mint_delegator_root
from wag_vaid_interop.devpki import issue_dev_svid
from wag_vaid_interop.evidence import emit_receipt
from wag_vaid_interop.holder import make_mint_pop, make_svid_possession, operating_keypair
from wag_vaid_interop.wag import WipRegistry, WorkloadIdentityProvider, verify_wag

TRUST_DOMAIN = "wag-vaid-interop.test"
TENANT_ID = "acme"
AUDIENCE = "https://relying-party.example/mcp"


class Harness:
    def __init__(self) -> None:
        self.audit = InMemoryAudit()
        self.issuer = ReferenceIssuer.ephemeral(1, TRUST_DOMAIN)
        self.revoked = InMemoryRevocationList.assume_nothing_revoked()
        self.lineage = InMemoryLineageStore()
        self.issuer.with_revocation_backend(RevocationBackend(check=self.revoked, lineage=self.lineage))
        self.mint = MintService(self.issuer, self.audit)

        self.wip = WorkloadIdentityProvider(issuer="https://wip.acme-platform.example")
        self.registry = WipRegistry()
        self.registry.register(self.wip)

    def authenticate_actor(self, sub: str = "agent-b-0001"):
        assertion = self.wip.issue_wag(agent_sub=sub, audience=AUDIENCE)
        return verify_wag(self.registry, assertion, audience=AUDIENCE)

    def mint_root(self):
        svid = issue_dev_svid(TRUST_DOMAIN, "agent/a")
        a_key, a_pub = operating_keypair()
        root_seed = VaidSeed(
            agent_class="delegator",
            version="1.0.0",
            tenant_id=TENANT_ID,
            scope_boundary=[prefix_entry("data.acme")],
            capability_set=["read", "write"],
            public_key_der=a_pub,
        )
        pop = make_mint_pop(root_seed, a_pub, a_key)
        possession = make_svid_possession(svid.leaf_key, a_pub)
        return mint_delegator_root(
            self.mint,
            self.audit,
            trust_bundle_der=svid.trust_bundle_der,
            trust_domain=TRUST_DOMAIN,
            seed=root_seed,
            svid_leaf_der=svid.leaf_der,
            svid_possession=possession,
            pop=pop,
        )

    def delegate(self, root_result, actor, scope_prefix: str, capability_set: list[str]):
        key, pub = operating_keypair()
        seed = VaidSeed(
            agent_class="actor",
            version="1.0.0",
            tenant_id=TENANT_ID,
            parent_vaid=root_result.vaid["vaid_id"],
            scope_boundary=[prefix_entry(scope_prefix)],
            capability_set=capability_set,
            public_key_der=pub,
        )
        pop = make_mint_pop(seed, pub, key)
        return delegate_to_wag_actor(
            self.mint,
            self.audit,
            root=root_result.vaid,
            root_spiffe_id=root_result.spiffe_id,
            actor=actor,
            child_seed=seed,
            child_pop=pop,
        )

    def standing(self, vaid: dict) -> VaidVerdict:
        status = self.issuer.revocation_status(vaid)
        return verify_vaid_standing_bound(
            self.issuer.kernel_public_key(), vaid, status, ExpectedCaller(tenant_id=TENANT_ID)
        )


def test_wag_grant_round_trips_iss_and_sub():
    h = Harness()
    actor = h.authenticate_actor(sub="agent-b-0001")
    assert actor.iss == "https://wip.acme-platform.example"
    assert actor.sub == "agent-b-0001"


def test_delegated_child_narrower_than_parent_verifies_valid():
    h = Harness()
    actor = h.authenticate_actor()
    root_result = h.mint_root()
    delegation = h.delegate(root_result, actor, "data.acme.sub", ["read"])

    assert delegation.child_vaid["parent_vaid"] == root_result.vaid["vaid_id"]
    assert delegation.act_claim.as_claim() == {
        "act": {"sub": actor.sub, "iss": actor.iss}
    }
    assert h.standing(delegation.child_vaid) is VaidVerdict.VALID


def test_delegated_child_wider_than_parent_is_refused():
    h = Harness()
    actor = h.authenticate_actor()
    root_result = h.mint_root()
    with pytest.raises(UnauthorizedError):
        h.delegate(root_result, actor, "data", ["read", "write"])  # wider than "data.acme"


def test_revoking_root_cascades_to_child_as_revoked_not_valid():
    h = Harness()
    actor = h.authenticate_actor()
    root_result = h.mint_root()
    delegation = h.delegate(root_result, actor, "data.acme.sub", ["read"])

    assert h.standing(delegation.child_vaid) is VaidVerdict.VALID
    h.revoked.revoke(root_result.vaid["vaid_id"])
    assert h.standing(delegation.child_vaid) is VaidVerdict.REVOKED


def test_lost_lineage_state_fails_closed_to_indeterminate_never_valid():
    h = Harness()
    actor = h.authenticate_actor()
    root_result = h.mint_root()
    delegation = h.delegate(root_result, actor, "data.acme.sub", ["read"])

    h.lineage.clear()  # models a resolver restart losing in-memory ancestry
    status = h.issuer.revocation_status(delegation.child_vaid)
    verdict = h.standing(delegation.child_vaid)

    assert status is RevocationStatus.UNAVAILABLE
    assert verdict is VaidVerdict.INDETERMINATE
    assert not verdict.is_valid()


def test_receipt_recorded_before_revocation_is_a_stale_witness():
    """The receipt is a separate layer: emitting and later revoking must not
    mutate each other. recorded_at precedes revocation here by construction
    (revocation happens strictly after); a verifier trusting the receipt alone,
    without re-checking standing, would wrongly treat the child as still valid."""
    h = Harness()
    actor = h.authenticate_actor()
    root_result = h.mint_root()
    delegation = h.delegate(root_result, actor, "data.acme.sub", ["read"])

    verdict_before = h.standing(delegation.child_vaid)
    receipt = emit_receipt(
        child_vaid=delegation.child_vaid,
        act_claim=delegation.act_claim.as_claim(),
        verdict_code=verdict_before.code,
        revoked_at=None,
    )
    assert receipt.signer_id == delegation.child_vaid["vaid_id"]
    assert receipt.receiver_observation["verdict"] == "valid"
    assert receipt.receiver_observation["revoked_at"] is None

    h.revoked.revoke(root_result.vaid["vaid_id"])
    verdict_after = h.standing(delegation.child_vaid)
    assert verdict_after is VaidVerdict.REVOKED
    # The receipt object itself is untouched by the later revocation.
    assert receipt.receiver_observation["verdict"] == "valid"
    assert receipt.receiver_observation["revoked_at"] is None


def test_receipt_after_revocation_carries_revoked_at_in_receiver_observation():
    """The receipt schema carries revoked_at INSIDE receiver_observation, not
    as a bolt-on field. A later observation, as a separate receipt, must show
    it populated."""
    h = Harness()
    actor = h.authenticate_actor()
    root_result = h.mint_root()
    delegation = h.delegate(root_result, actor, "data.acme.sub", ["read"])

    h.revoked.revoke(root_result.vaid["vaid_id"])
    revoked_at = "2026-12-18T00:00:00Z"
    verdict_after = h.standing(delegation.child_vaid)
    assert verdict_after is VaidVerdict.REVOKED

    receipt = emit_receipt(
        child_vaid=delegation.child_vaid,
        act_claim=delegation.act_claim.as_claim(),
        verdict_code=verdict_after.code,
        revoked_at=revoked_at,
    )
    assert receipt.receiver_observation["revoked_at"] == revoked_at
    assert receipt.receiver_observation["submission_sealed"] is True


def test_receipt_under_unavailable_state_leaves_revoked_at_unknown():
    """submission_sealed=False (state unavailable) must leave revoked_at
    unknown (None), never a stale/incorrect value - unsealed means "I don't
    know," matching VaidVerdict.INDETERMINATE's fail-closed read."""
    h = Harness()
    actor = h.authenticate_actor()
    root_result = h.mint_root()
    delegation = h.delegate(root_result, actor, "data.acme.sub", ["read"])

    h.lineage.clear()
    status = h.issuer.revocation_status(delegation.child_vaid)
    verdict = h.standing(delegation.child_vaid)
    assert status is RevocationStatus.UNAVAILABLE
    assert verdict is VaidVerdict.INDETERMINATE

    receipt = emit_receipt(
        child_vaid=delegation.child_vaid,
        act_claim=delegation.act_claim.as_claim(),
        verdict_code=verdict.code,
        revoked_at=None,
        submission_sealed=False,
    )
    assert receipt.receiver_observation["submission_sealed"] is False
    assert receipt.receiver_observation["revoked_at"] is None
