"""Integration tests: :class:`vaid_entra.EntraMint` end to end, and proof
that ordinary vaid_mint delegation (``mint_child``) is unaffected by a root
minted over an Entra identity."""

from __future__ import annotations

import pytest
from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, prefix_entry
from vaid_mint.error import IdentityError

from vaid_entra import EntraMint, EntraPresentation

from helpers import make_id_token, make_mint_pop, operating_keypair, seed_with_operating_key


def build_mint(tenant_id: str = "acme"):
    audit = InMemoryAudit()
    issuer = ReferenceIssuer.ephemeral(1, "vaid.example").assuming_nothing_revoked()
    mint_service = MintService(issuer, audit)
    return EntraMint(mint_service, audit), mint_service, audit, issuer


def test_valid_entra_token_mints_and_verifies_and_binds_identity(entra_tenant, client_id):
    mint, mint_service, audit, issuer = build_mint()
    operating_key, operating_pub = operating_keypair()
    seed = seed_with_operating_key(operating_pub)
    pop = make_mint_pop(seed, operating_pub, operating_key)
    id_token = make_id_token(entra_tenant, client_id=client_id, oid="user-oid-1", appid=client_id)
    presentation = EntraPresentation(
        id_token=id_token,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id=entra_tenant["tenant_id"],
    )

    result = mint.mint_root_with_entra_token(seed, presentation, pop)

    assert issuer.verify_vaid(result.vaid)
    assert result.entra_tenant_id == entra_tenant["tenant_id"]
    assert result.entra_oid == "user-oid-1"
    assert result.entra_appid == client_id
    # The signed document is unmodified vaid_mint shape - no Entra-specific field.
    assert "entra_tenant_id" not in result.vaid
    assert "entra_oid" not in result.vaid
    assert "external_identity" not in result.vaid

    # The binding is recorded in the audit trail, alongside the ordinary
    # vaid_minted record the unmodified mint_root call itself wrote.
    event_types = [e.event_type for e in audit.entries]
    assert "vaid_minted" in event_types
    assert "vaid_minted_with_external_identity" in event_types
    binding_event = next(
        e for e in audit.entries if e.event_type == "vaid_minted_with_external_identity"
    )
    assert binding_event.details["entra_tenant_id"] == entra_tenant["tenant_id"]
    assert binding_event.details["entra_oid"] == "user-oid-1"
    assert binding_event.details["vaid_id"] == result.vaid["vaid_id"]
    assert binding_event.details["binding"] == "by_reference"


def test_invalid_entra_token_mints_nothing(entra_tenant, client_id):
    mint, mint_service, audit, issuer = build_mint()
    operating_key, operating_pub = operating_keypair()
    seed = seed_with_operating_key(operating_pub)
    pop = make_mint_pop(seed, operating_pub, operating_key)
    id_token = make_id_token(entra_tenant, client_id=client_id)
    presentation = EntraPresentation(
        id_token=id_token,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id="some-other-tenant-id",  # mismatch -> door refuses
    )

    with pytest.raises(IdentityError):
        mint.mint_root_with_entra_token(seed, presentation, pop)

    # Nothing was minted and nothing was audited - the refusal happened before
    # the mint was ever reached.
    assert audit.is_empty()


def test_generate_and_discard_mint_is_refused(entra_tenant, client_id):
    """There is no generate-and-discard Entra mint - a BYO operating key is
    always required, same rule vaid-spiffe enforces for the same reason."""
    mint, mint_service, audit, issuer = build_mint()
    seed = VaidSeed(
        agent_class="runner",
        version="1.0.0",
        tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=None,
    )
    id_token = make_id_token(entra_tenant, client_id=client_id)
    presentation = EntraPresentation(
        id_token=id_token,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id=entra_tenant["tenant_id"],
    )

    with pytest.raises(IdentityError):
        mint.mint_root_with_entra_token(seed, presentation, pop=None)

    assert audit.is_empty()


def test_bad_possession_proof_mints_nothing(entra_tenant, client_id):
    """A valid Entra token does not substitute for proving possession of the
    VAID's own operating key - the ordinary vaid_mint PoP still gates the
    mint (module docstring: no second proof needed because this one is
    already unconditional for a BYO-key root)."""
    mint, mint_service, audit, issuer = build_mint()
    operating_key, operating_pub = operating_keypair()
    _, wrong_pub = operating_keypair()
    seed = seed_with_operating_key(operating_pub)
    # PoP signed with a DIFFERENT key than the one in the seed.
    bad_pop = make_mint_pop(seed, wrong_pub, operating_key)
    id_token = make_id_token(entra_tenant, client_id=client_id)
    presentation = EntraPresentation(
        id_token=id_token,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id=entra_tenant["tenant_id"],
    )

    with pytest.raises(Exception):
        mint.mint_root_with_entra_token(seed, presentation, bad_pop)

    assert audit.is_empty()


def test_entra_rooted_vaid_still_attenuates_normally(entra_tenant, client_id):
    """A VAID minted over an Entra identity delegates exactly like any other
    root - vaid_mint's attenuation machinery is untouched by this adapter."""
    mint, mint_service, audit, issuer = build_mint()
    operating_key, operating_pub = operating_keypair()
    seed = seed_with_operating_key(operating_pub)
    pop = make_mint_pop(seed, operating_pub, operating_key)
    id_token = make_id_token(entra_tenant, client_id=client_id)
    presentation = EntraPresentation(
        id_token=id_token,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id=entra_tenant["tenant_id"],
    )
    root_result = mint.mint_root_with_entra_token(seed, presentation, pop)

    child_key, child_pub = operating_keypair()
    child_seed = VaidSeed(
        agent_class="worker",
        version="1.0.0",
        tenant_id="acme",
        parent_vaid=root_result.vaid["vaid_id"],
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=child_pub,
    )
    child_pop = make_mint_pop(child_seed, child_pub, child_key)
    child_response = mint_service.mint_child(child_seed, root_result.vaid, child_pop)

    assert issuer.verify_vaid(child_response.vaid)
    assert child_response.vaid["parent_vaid"] == root_result.vaid["vaid_id"]
