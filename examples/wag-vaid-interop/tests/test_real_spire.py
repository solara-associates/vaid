"""The same composition as test_demo.py's Harness, but Agent A's root VAID
is minted over a REAL SPIRE-issued SVID rather than
``devpki``'s local-CA stub.

Skipped (not failed) unless ``spire/run_real_spire.sh`` has already been run
(it requires Docker; stands up a real SPIRE server + agent and fetches a
real X.509-SVID through the Workload API, writing it to ``spire/out/``) -
see that script and ``README.md``. Running the fast hermetic suite
(``test_demo.py``) never requires Docker; this file is the one place real
SPIRE is exercised.
"""

from __future__ import annotations

import os

import pytest
from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, prefix_entry
from vaid_mint.revocation import InMemoryLineageStore, InMemoryRevocationList, RevocationBackend
from vaid_mint.verify import ExpectedCaller, VaidVerdict, verify_vaid_standing_bound

from wag_vaid_interop.compose import delegate_to_wag_actor, mint_delegator_root
from wag_vaid_interop.holder import make_mint_pop, make_svid_possession, operating_keypair
from wag_vaid_interop.realsvid import load_real_svid, real_svid_available
from wag_vaid_interop.wag import WipRegistry, WorkloadIdentityProvider, verify_wag

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "spire", "out")
TENANT_ID = "acme"
AUDIENCE = "https://relying-party.example/mcp"

pytestmark = pytest.mark.skipif(
    not real_svid_available(OUT_DIR),
    reason="no real SVID in spire/out/ - run spire/run_real_spire.sh first (requires Docker)",
)


def test_root_vaid_minted_over_real_spire_svid_composes_and_verifies():
    svid = load_real_svid(OUT_DIR)
    assert svid.spiffe_id.startswith("spiffe://")
    assert svid.trust_domain in svid.spiffe_id

    audit = InMemoryAudit()
    issuer = ReferenceIssuer.ephemeral(1, svid.trust_domain)
    revoked = InMemoryRevocationList.assume_nothing_revoked()
    lineage = InMemoryLineageStore()
    issuer.with_revocation_backend(RevocationBackend(check=revoked, lineage=lineage))
    mint = MintService(issuer, audit)

    wip = WorkloadIdentityProvider(issuer="https://wip.acme-platform.example")
    registry = WipRegistry()
    registry.register(wip)
    wag_assertion = wip.issue_wag(agent_sub="agent-b-0001", audience=AUDIENCE)
    actor = verify_wag(registry, wag_assertion, audience=AUDIENCE)

    a_key, a_pub = operating_keypair()
    root_seed = VaidSeed(
        agent_class="delegator",
        version="1.0.0",
        tenant_id=TENANT_ID,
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
        trust_domain=svid.trust_domain,
        seed=root_seed,
        svid_leaf_der=svid.leaf_der,
        svid_possession=svid_possession,
        pop=root_pop,
    )
    assert root_result.spiffe_id == svid.spiffe_id
    assert issuer.verify_vaid(root_result.vaid)

    b_key, b_pub = operating_keypair()
    child_seed = VaidSeed(
        agent_class="actor",
        version="1.0.0",
        tenant_id=TENANT_ID,
        parent_vaid=root_result.vaid["vaid_id"],
        scope_boundary=[prefix_entry("data.acme.sub")],
        capability_set=["read"],
        public_key_der=b_pub,
    )
    child_pop = make_mint_pop(child_seed, b_pub, b_key)

    delegation = delegate_to_wag_actor(
        mint,
        audit,
        root=root_result.vaid,
        root_spiffe_id=root_result.spiffe_id,
        actor=actor,
        child_seed=child_seed,
        child_pop=child_pop,
    )

    verdict = verify_vaid_standing_bound(
        issuer.kernel_public_key(),
        delegation.child_vaid,
        issuer.revocation_status(delegation.child_vaid),
        ExpectedCaller(tenant_id=TENANT_ID),
    )
    assert verdict is VaidVerdict.VALID

    revoked.revoke(root_result.vaid["vaid_id"])
    verdict_after = verify_vaid_standing_bound(
        issuer.kernel_public_key(),
        delegation.child_vaid,
        issuer.revocation_status(delegation.child_vaid),
        ExpectedCaller(tenant_id=TENANT_ID),
    )
    assert verdict_after is VaidVerdict.REVOKED
