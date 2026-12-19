"""Packaged conformance check - the firewall, shipped in the wheel.

This package implements no new cryptographic primitive of its own (minting
defers entirely to ``vaid_mint``, ID-token verification defers to PyJWT, the
outbound chain-verify-then-issue defers entirely to ``vaid_jwt_bridge``), so
there is no byte-identity vector to pin the way ``vaid-mint-conformance``
does. What is worth proving from a clean, wheel-only install is that both
documented bind-by-reference doors actually run end to end, and that their
fail-closed checks actually fail closed - the same reasoning
``vaid-spiffe``'s packaged conformance check uses for the same shape of
package.

A consumer who has only ``pip install vaid-entra`` can run::

    python -m vaid_entra.conformance     # exit 0 = PASS, 1 = BLOCKER
    vaid-entra-conformance                # same, via the console entry point

This generates its own throwaway RSA "Entra tenant" and ID tokens in-process
(no live Entra tenant, no network) and checks:

1. A valid Entra ID token mints a VAID that verifies under ``vaid_mint`` and
   carries the correct tenant/object-id binding.
2. An ID token for the wrong tenant is refused, and nothing is minted.
3. An expired ID token is refused, and nothing is minted.
4. A valid VAID chain, exchanged against a fake Entra token endpoint that
   accepts the bridge's client assertion, returns a genuine (here,
   simulated) Entra access token.
5. An invalid VAID chain (no leaf) is refused by the outbound door before
   anything is ever sent to the (fake) Entra token endpoint.
"""

from __future__ import annotations

import datetime
import uuid
import sys

import jwt
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from jwt.algorithms import RSAAlgorithm
from vaid_pop import canonical_request_signing_bytes, utc_whole_second_rfc3339

from vaid_jwt_bridge import Denied, ExchangeRequest, TrustedIssuers
from vaid_jwt_bridge.keys import JwcryptoSigner
from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, build_mint_pop_payload, prefix_entry
from vaid_mint.error import IdentityError
from vaid_mint.mint_types import MintPop
from vaid_mint.revocation import InMemoryRevocationList

from vaid_entra.exchange import WifIssued, _RawTokenResponse, exchange_for_entra
from vaid_entra.mint import EntraMint, EntraPresentation

TENANT_ID = "99999999-9999-9999-9999-999999999999"
CLIENT_ID = "88888888-8888-8888-8888-888888888888"


class ConformanceError(Exception):
    pass


def _make_entra_tenant(tenant_id: str):
    """A throwaway RSA key standing in for an Entra tenant's signing key,
    plus the JWKS a verifier would fetch for it. Generated in-process - no
    live Entra tenant, no network."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "conformance-kid"
    jwk = RSAAlgorithm(RSAAlgorithm.SHA256).to_jwk(private_key.public_key(), as_dict=True)
    jwk["kid"] = kid
    jwk["use"] = "sig"
    return {
        "tenant_id": tenant_id,
        "private_key": private_key,
        "kid": kid,
        "jwks": {"keys": [jwk]},
        "issuer": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
    }


def _make_id_token(tenant, *, client_id: str, oid: str = "conformance-oid", now=None, exp_delta=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    exp_delta = exp_delta if exp_delta is not None else datetime.timedelta(hours=1)
    claims = {
        "iss": tenant["issuer"],
        "aud": client_id,
        "tid": tenant["tenant_id"],
        "oid": oid,
        "exp": int((now + exp_delta).timestamp()),
        "iat": int(now.timestamp()),
        "nbf": int((now - datetime.timedelta(minutes=5)).timestamp()),
    }
    return jwt.encode(claims, tenant["private_key"], algorithm="RS256", headers={"kid": tenant["kid"]})


def _operating_keypair():
    key = ed25519.Ed25519PrivateKey.generate()
    return key, key.public_key().public_bytes_raw()


def _mint_pop(seed: VaidSeed, operating_pub: bytes, operating_key) -> MintPop:
    nonce = uuid.uuid4().hex
    issued_at = utc_whole_second_rfc3339()
    payload = build_mint_pop_payload(
        seed, public_key_der=operating_pub, nonce=nonce, issued_at=issued_at
    )
    digest = canonical_request_signing_bytes(payload)
    return MintPop(nonce=nonce, issued_at=issued_at, signature=operating_key.sign(digest))


def _build_mint():
    audit = InMemoryAudit()
    issuer = ReferenceIssuer.ephemeral(1, "vaid.example").assuming_nothing_revoked()
    mint = EntraMint(MintService(issuer, audit), audit)
    return mint, audit, issuer


class _FixedResponseClient:
    """A fake :class:`~vaid_entra.exchange.TokenEndpointClient` for
    conformance checks 4-5 - never makes a real network call, and check 5
    asserts it is never even invoked."""

    def __init__(self, response: _RawTokenResponse) -> None:
        self._response = response
        self.calls: list[tuple[str, dict]] = []

    def post(self, token_endpoint: str, form: dict) -> _RawTokenResponse:
        self.calls.append((token_endpoint, form))
        return self._response


def run() -> list[str]:
    """Run every check; return the list of checks that passed, or raise
    :class:`ConformanceError` naming the first one that didn't."""
    passed: list[str] = []
    tenant = _make_entra_tenant(TENANT_ID)

    # (1) Valid ID token mints, verifies, carries the right tenant/oid.
    mint, audit, issuer = _build_mint()
    operating_key, operating_pub = _operating_keypair()
    seed = VaidSeed(
        agent_class="runner",
        version="1.0.0",
        tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=operating_pub,
    )
    pop = _mint_pop(seed, operating_pub, operating_key)
    id_token = _make_id_token(tenant, client_id=CLIENT_ID, oid="conformance-oid")
    presentation = EntraPresentation(
        id_token=id_token,
        jwks=tenant["jwks"],
        expected_issuer=tenant["issuer"],
        expected_audience=CLIENT_ID,
        expected_tenant_id=TENANT_ID,
    )
    result = mint.mint_root_with_entra_token(seed, presentation, pop)
    if not issuer.verify_vaid(result.vaid):
        raise ConformanceError("a VAID minted over a valid Entra ID token did not verify")
    if result.entra_tenant_id != TENANT_ID or result.entra_oid != "conformance-oid":
        raise ConformanceError("minted VAID carried the wrong Entra identity binding")
    passed.append("valid Entra ID token mints, verifies, and carries the correct tenant/oid")

    # (2) Wrong tenant is refused, nothing minted.
    mint2, audit2, _ = _build_mint()
    operating_key2, operating_pub2 = _operating_keypair()
    seed2 = VaidSeed(
        agent_class="runner",
        version="1.0.0",
        tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=operating_pub2,
    )
    pop2 = _mint_pop(seed2, operating_pub2, operating_key2)
    id_token2 = _make_id_token(tenant, client_id=CLIENT_ID)
    presentation2 = EntraPresentation(
        id_token=id_token2,
        jwks=tenant["jwks"],
        expected_issuer=tenant["issuer"],
        expected_audience=CLIENT_ID,
        expected_tenant_id="a-different-tenant-id",  # mismatch -> door refuses
    )
    try:
        mint2.mint_root_with_entra_token(seed2, presentation2, pop2)
    except IdentityError:
        pass
    else:
        raise ConformanceError("an ID token for the wrong tenant minted a VAID")
    if not audit2.is_empty():
        raise ConformanceError("a refused Entra mint still wrote an audit record")
    passed.append("ID token for the wrong tenant is refused, nothing minted")

    # (3) Expired ID token is refused, nothing minted.
    mint3, audit3, _ = _build_mint()
    operating_key3, operating_pub3 = _operating_keypair()
    seed3 = VaidSeed(
        agent_class="runner",
        version="1.0.0",
        tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=operating_pub3,
    )
    pop3 = _mint_pop(seed3, operating_pub3, operating_key3)
    expired_token = _make_id_token(
        tenant,
        client_id=CLIENT_ID,
        now=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2),
        exp_delta=datetime.timedelta(hours=1),
    )
    presentation3 = EntraPresentation(
        id_token=expired_token,
        jwks=tenant["jwks"],
        expected_issuer=tenant["issuer"],
        expected_audience=CLIENT_ID,
        expected_tenant_id=TENANT_ID,
    )
    try:
        mint3.mint_root_with_entra_token(seed3, presentation3, pop3)
    except IdentityError:
        pass
    else:
        raise ConformanceError("an expired ID token minted a VAID")
    if not audit3.is_empty():
        raise ConformanceError("a refused Entra mint (expired token) still wrote an audit record")
    passed.append("expired ID token is refused, nothing minted")

    # (4) Valid chain, fake Entra token endpoint accepts -> WifIssued.
    kernel_seed = b"\x01" * 32
    vaid_issuer = ReferenceIssuer.from_seed(kernel_seed, vaid_ttl_hours=24, trust_domain="vaid.example")
    bridge_mint = MintService(vaid_issuer, InMemoryAudit())
    leaf = bridge_mint.mint_root(
        VaidSeed(
            agent_class="orchestrator",
            version="1.0.0",
            tenant_id="acme",
            scope_boundary=[prefix_entry("data.acme")],
            capability_set=["read"],
        )
    )
    trusted_keys = TrustedIssuers.from_raw_keys([("vaid.example", vaid_issuer.kernel_public_key())])
    revocation = InMemoryRevocationList.assume_nothing_revoked()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from jwcrypto.jwk import JWK

    bridge_signer = JwcryptoSigner(JWK.from_pyca(Ed25519PrivateKey.generate()), alg="EdDSA")
    fake_client = _FixedResponseClient(
        _RawTokenResponse(
            status_code=200,
            body={"access_token": "fake-entra-access-token", "token_type": "Bearer", "expires_in": 3600},
        )
    )
    outcome = exchange_for_entra(
        ExchangeRequest(leaf=leaf, chain=(), audience=CLIENT_ID),
        keys=trusted_keys,
        revocation=revocation,
        bridge_issuer="https://bridge.example.com",
        bridge_signer=bridge_signer,
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=fake_client,
    )
    if not isinstance(outcome, WifIssued) or outcome.access_token != "fake-entra-access-token":
        raise ConformanceError("a valid chain + accepting Entra endpoint did not yield WifIssued")
    if len(fake_client.calls) != 1:
        raise ConformanceError("exchange_for_entra did not call the token endpoint exactly once")
    passed.append("valid VAID chain + accepting Entra endpoint yields a real Entra access token")

    # (5) Invalid chain (no leaf) refused before Entra is ever contacted.
    fake_client2 = _FixedResponseClient(
        _RawTokenResponse(status_code=200, body={"access_token": "should-never-be-returned"})
    )
    outcome2 = exchange_for_entra(
        ExchangeRequest(leaf=None, chain=(), audience=CLIENT_ID),
        keys=trusted_keys,
        revocation=revocation,
        bridge_issuer="https://bridge.example.com",
        bridge_signer=bridge_signer,
        entra_tenant_id=TENANT_ID,
        entra_client_id=CLIENT_ID,
        scope="api://target-app/.default",
        token_client=fake_client2,
    )
    if not isinstance(outcome2, Denied):
        raise ConformanceError("an invalid chain (no leaf) did not come back Denied")
    if fake_client2.calls:
        raise ConformanceError("the Entra token endpoint was contacted for a chain that never verified")
    passed.append("invalid VAID chain (no leaf) is refused before Entra is ever contacted")

    return passed


def main() -> int:
    try:
        checks = run()
    except ConformanceError as exc:
        print(f"VAID-ENTRA FIREWALL: FAIL - BLOCKER\n{exc}")
        return 1
    print(f"VAID-ENTRA FIREWALL: PASS - {len(checks)} check(s)")
    for c in checks:
        print(f" - {c}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
