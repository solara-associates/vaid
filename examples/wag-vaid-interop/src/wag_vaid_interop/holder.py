"""Holder-side utilities: build a VAID operating keypair and its mint
proof-of-possession, and an SVID possession proof. Same construction the
``vaid_spiffe`` package's own test suite uses (its helpers are test-only and
not exported), reproduced here against the packages' public API so this
harness does not depend on another package's test internals."""

from __future__ import annotations

import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from vaid_mint import VaidSeed, build_mint_pop_payload
from vaid_mint.mint_types import MintPop
from vaid_pop import canonical_request_signing_bytes, utc_whole_second_rfc3339
from vaid_spiffe.possession import SvidPossession, build_svid_possession_payload, canonical_svid_possession_bytes


def operating_keypair() -> tuple[ed25519.Ed25519PrivateKey, bytes]:
    key = ed25519.Ed25519PrivateKey.generate()
    return key, key.public_key().public_bytes_raw()


def make_mint_pop(seed: VaidSeed, operating_public_key_der: bytes, operating_key) -> MintPop:
    nonce = uuid.uuid4().hex
    issued_at = utc_whole_second_rfc3339()
    payload = build_mint_pop_payload(
        seed, public_key_der=operating_public_key_der, nonce=nonce, issued_at=issued_at
    )
    digest = canonical_request_signing_bytes(payload)
    return MintPop(nonce=nonce, issued_at=issued_at, signature=operating_key.sign(digest))


def make_svid_possession(svid_leaf_key, operating_public_key_der: bytes) -> SvidPossession:
    """``svid_leaf_key`` here is always the EC P-256 key from
    :mod:`wag_vaid_interop.devpki` — this harness never exercises the Ed25519/
    RSA possession branches ``vaid_spiffe`` also supports."""
    nonce = uuid.uuid4().hex
    issued_at = utc_whole_second_rfc3339()
    payload = build_svid_possession_payload(
        operating_public_key_der=operating_public_key_der, nonce=nonce, issued_at=issued_at
    )
    signature = svid_leaf_key.sign(canonical_svid_possession_bytes(payload), ec.ECDSA(hashes.SHA256()))
    return SvidPossession(nonce=nonce, issued_at=issued_at, signature=signature)
