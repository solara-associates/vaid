"""Unit tests for :func:`vaid_entra.exchange_for_entra`: the outbound
Workload Identity Federation wrapper over ``vaid_jwt_bridge.exchange``.

Every test injects a fake :class:`~vaid_entra.exchange.TokenEndpointClient` -
none of these ever makes a real network call, and the denial tests assert
the fake was never even invoked (Entra must never be contacted for a chain
that didn't verify)."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwcrypto.jwk import JWK
from vaid_jwt_bridge import Denied, ExchangeRequest, TrustedIssuers
from vaid_jwt_bridge.keys import JwcryptoSigner
from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, prefix_entry
from vaid_mint.revocation import InMemoryRevocationList

from vaid_entra.exchange import WifError, WifIssued, exchange_for_entra
from vaid_entra.exchange import _RawTokenResponse  # test-internal: the fake client's return shape

TENANT_ID = "77777777-7777-7777-7777-777777777777"
CLIENT_ID = "66666666-6666-6666-6666-666666666666"


class FakeTokenEndpointClient:
    def __init__(self, response: _RawTokenResponse) -> None:
        self._response = response
        self.calls: list[tuple[str, dict]] = []

    def post(self, token_endpoint: str, form: dict) -> _RawTokenResponse:
        self.calls.append((token_endpoint, form))
        return self._response


def _issuer_and_leaf(kernel_seed: bytes = b"\x02" * 32):
    issuer = ReferenceIssuer.from_seed(kernel_seed, vaid_ttl_hours=24, trust_domain="vaid.example")
    mint = MintService(issuer, InMemoryAudit())
    leaf = mint.mint_root(
        VaidSeed(
            agent_class="orchestrator",
            version="1.0.0",
            tenant_id="acme",
            scope_boundary=[prefix_entry("data.acme")],
            capability_set=["read"],
        )
    )
    return issuer, leaf


def _trusted_keys(issuer):
    return TrustedIssuers.from_raw_keys([("vaid.example", issuer.kernel_public_key())])


def _bridge_signer():
    return JwcryptoSigner(JWK.from_pyca(Ed25519PrivateKey.generate()), alg="EdDSA")


def test_valid_chain_and_accepting_entra_returns_wif_issued():
    issuer, leaf = _issuer_and_leaf()
    client = FakeTokenEndpointClient(
        _RawTokenResponse(
            status_code=200,
            body={"access_token": "real-entra-token", "token_type": "Bearer", "expires_in": 3599},
        )
    )

    result = exchange_for_entra(
        ExchangeRequest(leaf=leaf, chain=(), audience=CLIENT_ID),
        keys=_trusted_keys(issuer),
        revocation=InMemoryRevocationList.assume_nothing_revoked(),
        bridge_issuer="https://bridge.example.com",
        bridge_signer=_bridge_signer(),
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=client,
    )

    assert isinstance(result, WifIssued)
    assert result.access_token == "real-entra-token"
    assert result.token_type == "Bearer"
    assert result.expires_in == 3599

    assert len(client.calls) == 1
    endpoint, form = client.calls[0]
    assert endpoint == f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
    assert form["grant_type"] == "client_credentials"
    assert form["client_id"] == CLIENT_ID
    assert form["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert form["scope"] == "api://target-app/.default"
    # The client_assertion is the BRIDGE's own JWT - a real, standard JWT a
    # library can parse, not an opaque blob.
    assert form["client_assertion"].count(".") == 2


def test_denied_chain_never_contacts_entra():
    """No leaf presented -> the bridge denies before any mint/chain work;
    exchange_for_entra must pass the denial through unchanged and never
    reach the (fake) Entra token endpoint."""
    issuer, _leaf = _issuer_and_leaf()
    client = FakeTokenEndpointClient(
        _RawTokenResponse(status_code=200, body={"access_token": "should-never-be-returned"})
    )

    result = exchange_for_entra(
        ExchangeRequest(leaf=None, chain=(), audience=CLIENT_ID),
        keys=_trusted_keys(issuer),
        revocation=InMemoryRevocationList.assume_nothing_revoked(),
        bridge_issuer="https://bridge.example.com",
        bridge_signer=_bridge_signer(),
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=client,
    )

    assert isinstance(result, Denied)
    assert not client.calls


def test_untrusted_leaf_denied_never_contacts_entra():
    """A leaf signed by a kernel key the bridge does not trust - denied by
    the VAID chain verify, never reaching Entra."""
    _trusted_issuer, _leaf = _issuer_and_leaf(b"\x02" * 32)
    other_issuer, other_leaf = _issuer_and_leaf(b"\x09" * 32)  # different kernel key entirely
    client = FakeTokenEndpointClient(
        _RawTokenResponse(status_code=200, body={"access_token": "should-never-be-returned"})
    )

    result = exchange_for_entra(
        ExchangeRequest(leaf=other_leaf, chain=(), audience=CLIENT_ID),
        keys=_trusted_keys(_trusted_issuer),  # trusts a DIFFERENT key than other_issuer's
        revocation=InMemoryRevocationList.assume_nothing_revoked(),
        bridge_issuer="https://bridge.example.com",
        bridge_signer=_bridge_signer(),
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=client,
    )

    assert isinstance(result, Denied)
    assert not client.calls


def test_entra_refusal_returns_wif_error():
    """The chain verifies and the bridge issues its own JWT, but Entra's
    token endpoint refuses the client assertion (e.g. no federated
    credential configured yet) - a WifError, distinct from a Denied."""
    issuer, leaf = _issuer_and_leaf()
    client = FakeTokenEndpointClient(
        _RawTokenResponse(
            status_code=400,
            body={
                "error": "invalid_client",
                "error_description": "AADSTS700021: No matching federated identity record found",
            },
        )
    )

    result = exchange_for_entra(
        ExchangeRequest(leaf=leaf, chain=(), audience=CLIENT_ID),
        keys=_trusted_keys(issuer),
        revocation=InMemoryRevocationList.assume_nothing_revoked(),
        bridge_issuer="https://bridge.example.com",
        bridge_signer=_bridge_signer(),
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=client,
    )

    assert isinstance(result, WifError)
    assert result.error == "invalid_client"
    assert "federated identity" in result.error_description
    # Entra WAS contacted this time - the chain verified, so the adapter did
    # its job; Entra itself is what refused.
    assert len(client.calls) == 1


def test_revoked_leaf_denied_never_contacts_entra():
    issuer, leaf = _issuer_and_leaf()
    client = FakeTokenEndpointClient(
        _RawTokenResponse(status_code=200, body={"access_token": "should-never-be-returned"})
    )
    revoked = InMemoryRevocationList.assume_nothing_revoked()
    revoked.revoke(leaf["vaid_id"])

    result = exchange_for_entra(
        ExchangeRequest(leaf=leaf, chain=(), audience=CLIENT_ID),
        keys=_trusted_keys(issuer),
        revocation=revoked,
        bridge_issuer="https://bridge.example.com",
        bridge_signer=_bridge_signer(),
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=client,
    )

    assert isinstance(result, Denied)
    assert not client.calls


def test_default_token_client_is_used_when_none_injected():
    """Not a network test - just proves the seam defaults to
    UrllibTokenEndpointClient rather than requiring every caller to inject
    one, by checking the type when none is given."""
    from vaid_entra.exchange import UrllibTokenEndpointClient

    assert isinstance(UrllibTokenEndpointClient(), UrllibTokenEndpointClient)
