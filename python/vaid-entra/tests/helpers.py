"""Holder-side + Entra-side test fixtures: an in-process RSA "Entra tenant"
(key, JWKS, ID-token minting) and the VAID operating-key PoP. No live Entra
tenant and no network - every credential here is generated in-process."""

from __future__ import annotations

import datetime
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from jwt.algorithms import RSAAlgorithm
from vaid_pop import canonical_request_signing_bytes, utc_whole_second_rfc3339

from vaid_mint import VaidSeed, build_mint_pop_payload, prefix_entry
from vaid_mint.mint_types import MintPop

DEFAULT_TENANT_ID = "11111111-1111-1111-1111-111111111111"
DEFAULT_CLIENT_ID = "22222222-2222-2222-2222-222222222222"
DEFAULT_ISSUER = f"https://login.microsoftonline.com/{DEFAULT_TENANT_ID}/v2.0"


def make_entra_tenant(*, tenant_id: str = DEFAULT_TENANT_ID, kid: str = "test-kid-1"):
    """A throwaway RSA key standing in for an Entra tenant's signing key,
    plus the JWKS a verifier would fetch for it."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    alg = RSAAlgorithm(RSAAlgorithm.SHA256)
    jwk = alg.to_jwk(private_key.public_key(), as_dict=True)
    jwk["kid"] = kid
    jwk["use"] = "sig"
    return {
        "tenant_id": tenant_id,
        "private_key": private_key,
        "kid": kid,
        "jwks": {"keys": [jwk]},
        "issuer": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
    }


def make_id_token(
    tenant,
    *,
    client_id: str = DEFAULT_CLIENT_ID,
    oid: str = "33333333-3333-3333-3333-333333333333",
    appid: str | None = None,
    tid: str | None = None,
    issuer: str | None = None,
    audience: str | None = None,
    now: datetime.datetime | None = None,
    exp_delta: datetime.timedelta = datetime.timedelta(hours=1),
    nbf_delta: datetime.timedelta = datetime.timedelta(minutes=-5),
    omit_tid: bool = False,
    omit_oid: bool = False,
) -> str:
    """A compact-serialized Entra-shaped ID token, signed by ``tenant``'s
    key. Every field defaults to a valid token for ``tenant``; individual
    tests override one field at a time to exercise a specific refusal."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    claims: dict = {
        "iss": issuer if issuer is not None else tenant["issuer"],
        "aud": audience if audience is not None else client_id,
        "exp": int((now + exp_delta).timestamp()),
        "iat": int(now.timestamp()),
        "nbf": int((now + nbf_delta).timestamp()),
    }
    if not omit_tid:
        claims["tid"] = tid if tid is not None else tenant["tenant_id"]
    if not omit_oid:
        claims["oid"] = oid
    if appid is not None:
        claims["appid"] = appid
    return jwt.encode(
        claims, tenant["private_key"], algorithm="RS256", headers={"kid": tenant["kid"]}
    )


def operating_keypair():
    key = ed25519.Ed25519PrivateKey.generate()
    return key, key.public_key().public_bytes_raw()


def seed_with_operating_key(
    operating_public_key_der: bytes, *, tenant_id: str = "acme"
) -> VaidSeed:
    return VaidSeed(
        agent_class="runner",
        version="1.0.0",
        tenant_id=tenant_id,
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=operating_public_key_der,
    )


def make_mint_pop(seed: VaidSeed, operating_public_key_der: bytes, operating_key) -> MintPop:
    nonce = uuid.uuid4().hex
    issued_at = utc_whole_second_rfc3339()
    payload = build_mint_pop_payload(
        seed, public_key_der=operating_public_key_der, nonce=nonce, issued_at=issued_at
    )
    digest = canonical_request_signing_bytes(payload)
    return MintPop(nonce=nonce, issued_at=issued_at, signature=operating_key.sign(digest))
