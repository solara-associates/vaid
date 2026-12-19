"""Offline quickstart: mint a VAID over an Entra ID token with no live Entra
tenant, then exchange a VAID chain for a simulated Entra access token.

Generates a throwaway RSA key standing in for an Entra tenant's signing
key, and a fake Entra token endpoint for the outbound half - no network, no
live Entra tenant.

Run with:  python examples/quickstart.py
"""

from __future__ import annotations

import datetime
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from jwt.algorithms import RSAAlgorithm
from jwcrypto.jwk import JWK
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, build_mint_pop_payload, prefix_entry
from vaid_mint.mint_types import MintPop
from vaid_mint.revocation import InMemoryRevocationList
from vaid_pop import canonical_request_signing_bytes, utc_whole_second_rfc3339
from vaid_jwt_bridge import ExchangeRequest, TrustedIssuers
from vaid_jwt_bridge.keys import JwcryptoSigner

from vaid_entra import EntraMint, EntraPresentation, exchange_for_entra
from vaid_entra.exchange import _RawTokenResponse

TENANT_ID = "quickstart-tenant-id"
CLIENT_ID = "quickstart-client-id"


def make_entra_tenant():
    """Stand-in for a real Entra tenant: an RSA key and the JWKS a verifier
    would fetch for it."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "quickstart-kid"
    jwk = RSAAlgorithm(RSAAlgorithm.SHA256).to_jwk(private_key.public_key(), as_dict=True)
    jwk["kid"] = kid
    jwk["use"] = "sig"
    issuer = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
    return private_key, kid, {"keys": [jwk]}, issuer


def make_id_token(private_key, kid: str, issuer: str) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    claims = {
        "iss": issuer,
        "aud": CLIENT_ID,
        "tid": TENANT_ID,
        "oid": "quickstart-user-oid",
        "appid": CLIENT_ID,
        "iat": int(now.timestamp()),
        "nbf": int((now - datetime.timedelta(minutes=5)).timestamp()),
        "exp": int((now + datetime.timedelta(hours=1)).timestamp()),
    }
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": kid})


def part_a_inbound() -> dict:
    """Entra ID token -> root VAID."""
    private_key, kid, jwks, issuer = make_entra_tenant()
    id_token = make_id_token(private_key, kid, issuer)

    mint_issuer = ReferenceIssuer.ephemeral(1, "vaid.example").assuming_nothing_revoked()
    audit = InMemoryAudit()
    entra_mint = EntraMint(MintService(mint_issuer, audit), audit)

    operating_key = ed25519.Ed25519PrivateKey.generate()
    operating_pub = operating_key.public_key().public_bytes_raw()
    seed = VaidSeed(
        agent_class="orchestrator",
        version="1.0.0",
        tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=operating_pub,
    )
    nonce = uuid.uuid4().hex
    issued_at = utc_whole_second_rfc3339()
    pop_payload = build_mint_pop_payload(seed, public_key_der=operating_pub, nonce=nonce, issued_at=issued_at)
    pop = MintPop(nonce=nonce, issued_at=issued_at, signature=operating_key.sign(canonical_request_signing_bytes(pop_payload)))

    presentation = EntraPresentation(
        id_token=id_token, jwks=jwks, expected_issuer=issuer,
        expected_audience=CLIENT_ID, expected_tenant_id=TENANT_ID,
    )
    result = entra_mint.mint_root_with_entra_token(seed, presentation, pop)

    assert mint_issuer.verify_vaid(result.vaid)
    print(f"minted vaid_id:    {result.vaid['vaid_id']}")
    print(f"entra tenant_id:   {result.entra_tenant_id}")
    print(f"entra oid:         {result.entra_oid}")
    print(f"audit events:      {[e.event_type for e in audit.entries]}")
    return result.vaid


class _FakeEntraTokenEndpoint:
    """Stands in for Entra's token endpoint until a real federated identity
    credential is configured (DESIGN-s1026.md S1b) - never used outside
    this quickstart/tests."""

    def post(self, token_endpoint: str, form: dict) -> _RawTokenResponse:
        print(f"(simulated) POST {token_endpoint} client_assertion=<bridge JWT, {len(form['client_assertion'])} bytes>")
        return _RawTokenResponse(
            status_code=200,
            body={"access_token": "simulated-entra-access-token", "token_type": "Bearer", "expires_in": 3599},
        )


def part_b_outbound(leaf: dict) -> None:
    """VAID chain -> (simulated) Entra access token via WIF."""
    kernel_seed = b"\x07" * 32
    bridge_issuer = ReferenceIssuer.from_seed(kernel_seed, vaid_ttl_hours=24, trust_domain="vaid.example")
    # NOTE: `leaf` above was minted under a DIFFERENT (ephemeral) kernel key
    # than `bridge_issuer`'s, so for this standalone snippet we mint a fresh
    # leaf under the bridge's own trusted key rather than reusing part A's.
    bridge_mint = MintService(bridge_issuer, InMemoryAudit())
    bridge_leaf = bridge_mint.mint_root(
        VaidSeed(
            agent_class="orchestrator", version="1.0.0", tenant_id="acme",
            scope_boundary=[prefix_entry("data.acme")], capability_set=["read"],
        )
    )
    trusted_keys = TrustedIssuers.from_raw_keys([("vaid.example", bridge_issuer.kernel_public_key())])
    bridge_signer = JwcryptoSigner(JWK.from_pyca(Ed25519PrivateKey.generate()), alg="EdDSA")

    result = exchange_for_entra(
        ExchangeRequest(leaf=bridge_leaf, chain=(), audience=CLIENT_ID),
        keys=trusted_keys,
        revocation=InMemoryRevocationList.assume_nothing_revoked(),
        bridge_issuer="https://bridge.example.com",
        bridge_signer=bridge_signer,
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=_FakeEntraTokenEndpoint(),
    )
    print(f"outbound result:   {result}")


def main() -> None:
    leaf = part_a_inbound()
    part_b_outbound(leaf)


if __name__ == "__main__":
    main()
